"""An agent asks a user for authorization (``agent-ciba.json``)."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

import pytest

pytest.importorskip("cryptography", reason="needs cryptography")

from conftest import FakeResponse, FakeSession, load_vector, transport_error  # noqa: E402
from lumoauth import (  # noqa: E402
    BackchannelAuthorization,
    ClientAssertionSigner,
    LumoAuthAgent,
    LumoAuthApiError,
    LumoAuthApprovalDeniedError,
    LumoAuthApprovalTimeoutError,
    LumoAuthNetworkError,
    LumoAuthValidationError,
    UserAuthorization,
    UserAuthorizationPending,
)
from lumoauth._jose import split_jws  # noqa: E402

VECTOR = load_vector("agent-ciba.json")
START = VECTOR["start_case"]
BASE = "https://app.lumoauth.dev"
ORG = "acme"
API = f"{BASE}/orgs/{ORG}/api/v1"
TOKEN_URL = f"{API}/oauth/token"
START_URL = f"{API}/oauth/bc-authorize"
REQUEST_ID = START["answer"]["auth_req_id"]
TOKEN_ANSWER = next(case["body"] for case in VECTOR["poll_cases"] if case["poll"] == "the token answer")
FORMS = {form["credential"]: form for form in VECTOR["poll_forms"]}


def _agent(session: FakeSession, **options: Any) -> LumoAuthAgent:
    options.setdefault("client_secret", "AGENT_SECRET")
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_report_bot", **options)
    token_type = "DPoP" if options.get("dpop") else "Bearer"
    session.queue(FakeResponse(200, {"access_token": "AGENT_ACCESS_TOKEN", "token_type": token_type, "expires_in": 3600}))
    agent.authenticate()
    session.calls.clear()
    return agent


def _answer(case: Dict[str, Any]) -> FakeResponse:
    return FakeResponse(case["status"], case["body"])


class Time:
    def __init__(self) -> None:
        self.now = 0.0
        self.waits: List[float] = []

    def sleep(self, seconds: float) -> None:
        self.waits.append(seconds)
        self.now += seconds

    def clock(self) -> float:
        return self.now


# ── Start ────────────────────────────────────────────────────────────


def test_start_case(fake_session):
    agent = _agent(fake_session)
    fake_session.queue(FakeResponse(200, START["answer"]))
    started = agent.start_user_authorization(**START["input"])
    method, url, kwargs = fake_session.last
    assert (method, url) == ("POST", START_URL)
    assert kwargs["headers"]["Authorization"] == START["authorization_header"]
    form = dict(kwargs["data"])
    assert json.loads(form.pop("authorization_details")) == START["input"]["authorization_details"]
    expected = dict(START["form"])
    expected.pop("authorization_details")
    assert form == expected
    assert not {"client_id", "client_secret", "agent_id", "scope"} & set(kwargs["data"])
    assert isinstance(started, BackchannelAuthorization)
    assert {
        "auth_req_id": started.auth_req_id,
        "expires_in": started.expires_in,
        "interval": started.interval,
    } == START["result"]


def test_start_sends_only_what_was_given(fake_session):
    agent = _agent(fake_session)
    fake_session.queue(FakeResponse(200, {"auth_req_id": "r1"}))
    started = agent.start_user_authorization([{"type": "email_access"}], id_token_hint="ID.TOKEN")
    assert fake_session.last[2]["data"] == {
        "id_token_hint": "ID.TOKEN",
        "authorization_details": '{"type":"email_access"}',
    }
    # The defaults of an answer that names neither value.
    assert (started.interval, started.expires_in) == (5, 300)


def test_start_signs_in_first(fake_session):
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_report_bot", client_secret="AGENT_SECRET")
    fake_session.queue(
        FakeResponse(200, {"access_token": "AGENT_ACCESS_TOKEN", "expires_in": 3600}),
        FakeResponse(200, START["answer"]),
    )
    agent.start_user_authorization(**START["input"])
    assert [url for _m, url, _k in fake_session.calls] == [TOKEN_URL, START_URL]


def test_start_with_a_bound_token_sends_a_proof_with_ath(fake_session):
    agent = _agent(fake_session, dpop=True)
    fake_session.queue(FakeResponse(200, START["answer"]))
    agent.start_user_authorization(**START["input"])
    headers = fake_session.last[2]["headers"]
    assert headers["Authorization"] == "DPoP AGENT_ACCESS_TOKEN"
    _header, claims, _input, _signature = split_jws(headers["DPoP"])
    assert claims["htu"] == START_URL and claims["htm"] == "POST" and claims["ath"]


@pytest.mark.parametrize("case", VECTOR["invalid_start_inputs"], ids=lambda c: c["why"])
def test_invalid_start_inputs_make_no_request(fake_session, case):
    agent = _agent(fake_session)
    arguments = {name: value for name, value in case.items() if name != "why"}
    arguments.setdefault("authorization_details", {"type": "email_access"})
    with pytest.raises(LumoAuthValidationError):
        agent.start_user_authorization(**arguments)
    with pytest.raises(LumoAuthValidationError):
        agent.require_user_authorization(**arguments)
    assert fake_session.calls == []


@pytest.mark.parametrize(
    "extra",
    [{"binding_message": "x" * 256}, {"requested_expiry": 0}, {"requested_ttl": "300"}, {"requested_expiry": True}],
)
def test_more_invalid_start_inputs(fake_session, extra):
    agent = _agent(fake_session)
    with pytest.raises(LumoAuthValidationError):
        agent.start_user_authorization({"type": "email_access"}, login_hint="ada@acme.com", **extra)
    assert fake_session.calls == []


def test_a_start_answer_without_a_request_id_raises(fake_session):
    agent = _agent(fake_session)
    fake_session.queue(FakeResponse(200, {"expires_in": 300}))
    with pytest.raises(LumoAuthValidationError):
        agent.start_user_authorization({"type": "email_access"}, login_hint="ada@acme.com")


# ── Poll ─────────────────────────────────────────────────────────────


def test_poll_form_with_a_client_secret(fake_session):
    agent = _agent(fake_session)
    fake_session.queue(FakeResponse(200, TOKEN_ANSWER))
    agent.poll_user_authorization(REQUEST_ID)
    method, url, kwargs = fake_session.last
    assert (method, url) == ("POST", TOKEN_URL)
    assert kwargs["data"] == FORMS["client_secret"]["form"]
    assert "Authorization" not in kwargs["headers"]


def test_poll_form_with_a_private_key(fake_session):
    agent = _agent(fake_session, client_secret=None, private_key=ClientAssertionSigner.generate(), dpop=True)
    fake_session.queue(
        FakeResponse(400, {"error": "authorization_pending"}),
        FakeResponse(200, TOKEN_ANSWER),
    )
    assert isinstance(agent.poll_user_authorization(REQUEST_ID), UserAuthorizationPending)
    assert isinstance(agent.poll_user_authorization(REQUEST_ID), UserAuthorization)
    expected = dict(FORMS["private_key_jwt"]["form"])
    expected.pop("client_assertion")
    assertions = []
    for _m, url, kwargs in fake_session.calls:
        assert url == TOKEN_URL
        form = dict(kwargs["data"])
        assertions.append(form.pop("client_assertion"))
        assert form == expected
        assert "Authorization" not in kwargs["headers"]
        _header, claims, _input, _signature = split_jws(kwargs["headers"]["DPoP"])
        assert claims["htu"] == TOKEN_URL and "ath" not in claims
    # A new assertion for each request.
    assert len(set(assertions)) == 2


@pytest.mark.parametrize("case", VECTOR["poll_cases"], ids=lambda c: str(c["body"].get("error", c["status"])) + c["poll"][:12])
def test_poll_cases(fake_session, case):
    agent = _agent(fake_session)
    fake_session.queue(_answer(case))
    expected = case["poll"]
    if expected.startswith("pending"):
        answer = agent.poll_user_authorization(REQUEST_ID)
        assert isinstance(answer, UserAuthorizationPending)
        assert answer.slow_down is ("slow_down" in expected)
        assert answer.description == case["body"].get("error_description")
    elif expected == "the token answer":
        answer = agent.poll_user_authorization(REQUEST_ID)
        assert isinstance(answer, UserAuthorization)
        body = case["body"]
        assert answer.access_token == body["access_token"]
        assert answer.token_type == body["token_type"]
        assert answer.expires_in == body["expires_in"]
        assert list(answer.authorization_details) == body["authorization_details"]
        assert answer.jit_request_id == body["jit_request_id"]
        assert answer.task_id == body["task_id"]
        assert body["access_token"] not in repr(answer)
    else:
        error = {
            "raise LumoAuthApprovalDeniedError": LumoAuthApprovalDeniedError,
            "raise LumoAuthApprovalTimeoutError": LumoAuthApprovalTimeoutError,
            "raise LumoAuthApiError": LumoAuthApiError,
            "raise LumoAuthValidationError": LumoAuthValidationError,
        }[expected]
        with pytest.raises(error) as raised:
            agent.poll_user_authorization(REQUEST_ID)
        if error is LumoAuthApiError:
            assert not isinstance(raised.value, (LumoAuthApprovalDeniedError, LumoAuthApprovalTimeoutError))
    assert len(fake_session.calls) == 1


def test_poll_accepts_the_start_answer(fake_session):
    agent = _agent(fake_session)
    fake_session.queue(FakeResponse(200, TOKEN_ANSWER))
    agent.poll_user_authorization(BackchannelAuthorization(auth_req_id=REQUEST_ID, expires_in=300, interval=5))
    assert fake_session.last[2]["data"]["auth_req_id"] == REQUEST_ID
    with pytest.raises(LumoAuthValidationError):
        agent.poll_user_authorization("")


# ── Start and wait ───────────────────────────────────────────────────


def _require(agent: LumoAuthAgent, time: Time, **options: Any) -> UserAuthorization:
    return agent.require_user_authorization(**START["input"], sleep=time.sleep, clock=time.clock, **options)


def test_require_returns_only_the_token_answer(fake_session):
    agent, time, seen = _agent(fake_session), Time(), []
    pending, slow_down = VECTOR["poll_cases"][0], VECTOR["poll_cases"][1]
    fake_session.queue(
        FakeResponse(200, START["answer"]),
        _answer(pending),
        _answer(slow_down),
        FakeResponse(200, TOKEN_ANSWER),
    )
    grant = _require(agent, time, on_pending=seen.append)
    assert grant.access_token == TOKEN_ANSWER["access_token"]
    assert time.waits == [5, 5, 10]
    assert seen == ["Waiting for the user.", None]
    # It does not poll again after a token answer.
    assert len(fake_session.calls) == 4
    # One trace for the whole call.
    ids = {kwargs["headers"]["traceparent"].split("-")[1] for _m, _u, kwargs in fake_session.calls}
    assert len(ids) == 1


@pytest.mark.parametrize(
    "case",
    [case for case in VECTOR["poll_cases"] if case["require"].startswith("raise")],
    ids=lambda c: str(c["body"].get("error", "no token")),
)
def test_require_raises_for_every_other_outcome(fake_session, case):
    agent, time = _agent(fake_session), Time()
    fake_session.queue(FakeResponse(200, START["answer"]), _answer(case))
    error = {
        "raise LumoAuthApprovalDeniedError": LumoAuthApprovalDeniedError,
        "raise LumoAuthApprovalTimeoutError": LumoAuthApprovalTimeoutError,
        "raise LumoAuthApiError": LumoAuthApiError,
        "raise LumoAuthValidationError": LumoAuthValidationError,
    }[case["require"]]
    with pytest.raises(error):
        _require(agent, time)
    assert len(fake_session.calls) == 2


def test_require_raises_when_the_time_of_the_request_has_passed(fake_session):
    agent, time = _agent(fake_session), Time()
    fake_session.queue(FakeResponse(200, {"auth_req_id": REQUEST_ID, "expires_in": 12, "interval": 5}))
    fake_session.queue(*[FakeResponse(400, {"error": "authorization_pending"}) for _ in range(5)])
    with pytest.raises(LumoAuthApprovalTimeoutError):
        _require(agent, time)
    assert time.waits == [5, 5]


@pytest.mark.parametrize("failure", ["transport", 500, 503])
def test_require_never_reads_a_failed_call_as_an_approval(fake_session, failure):
    agent, time = _agent(fake_session), Time()
    fake_session.queue(
        FakeResponse(200, START["answer"]),
        transport_error() if failure == "transport" else FakeResponse(failure, {"error": "server_error"}),
    )
    with pytest.raises((LumoAuthNetworkError, LumoAuthApiError)):
        _require(agent, time)


def test_no_secret_in_an_error_text(fake_session):
    agent = _agent(fake_session)
    fake_session.queue(FakeResponse(400, {"error": "access_denied", "error_description": "The user said no."}))
    with pytest.raises(LumoAuthApprovalDeniedError) as raised:
        agent.poll_user_authorization(REQUEST_ID)
    text = str(raised.value) + repr(raised.value)
    assert "AGENT_SECRET" not in text and "AGENT_ACCESS_TOKEN" not in text
    assert "The user said no." in str(raised.value)
