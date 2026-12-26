"""The permission that an API names in a 403, and the person behind a delegation session."""

from __future__ import annotations

import base64
import json
from typing import Any, Dict, List

import pytest
from conftest import FakeResponse, FakeSession

from lumoauth import DelegationChain, JITContext, LumoAuthAgent
from lumoauth.errors import LumoAuthConfigError, LumoAuthError, LumoAuthValidationError

BASE = "https://auth.example.com"
API = "https://api.example.com/reports/1"
ORIGINS = ["https://api.example.com"]
READ = {"type": "file_access", "actions": ["read"], "identifier": "report"}


@pytest.fixture()
def agent(fake_session: FakeSession) -> LumoAuthAgent:
    made = LumoAuthAgent(base_url=BASE, org_id="acme", client_id="agt_1", client_secret="s")
    fake_session.queue(FakeResponse(200, {"access_token": "agent-token", "expires_in": 3600}))
    made.authenticate()
    fake_session.calls.clear()
    return made


def context(agent: LumoAuthAgent) -> JITContext:
    made = JITContext(agent)
    made.task_id = "task-1"
    return made


def refusal(details: Any) -> FakeResponse:
    header = base64.b64encode(json.dumps(details).encode()).decode()
    return FakeResponse(403, {"error": "x"}, headers={"Insufficient-Authorization-Details": header})


def queue_approval(session: FakeSession, details: Any) -> None:
    session.queue(
        refusal(details),
        FakeResponse(200, {"request_id": "jit_1", "status": "approved"}),
        FakeResponse(200, {"access_token": "jit-token", "expires_in": 300}),
        FakeResponse(200, {"done": True}),
    )


def urls(session: FakeSession) -> List[str]:
    return [url for _method, url, _kwargs in session.calls]


# ── call_with_escalation ───────────────────────────────────────────────


def test_without_the_option_nothing_is_requested(agent: LumoAuthAgent, fake_session: FakeSession) -> None:
    queue_approval(fake_session, READ)
    with pytest.raises(LumoAuthConfigError, match="allowed_details or allow_details"):
        context(agent).call_with_escalation("GET", API, allowed_origins=ORIGINS)
    assert urls(fake_session) == [API]


def test_a_call_that_needs_no_permission_works_without_the_option(
    agent: LumoAuthAgent, fake_session: FakeSession
) -> None:
    fake_session.queue(FakeResponse(200, {"a": 1}), FakeResponse(403, {"error": "x"}))
    jit = context(agent)
    assert jit.call_with_escalation("GET", API, allowed_origins=ORIGINS).json() == {"a": 1}
    assert jit.call_with_escalation("GET", API, allowed_origins=ORIGINS).status_code == 403


def test_an_allowed_permission_is_requested_and_the_call_repeated(
    agent: LumoAuthAgent, fake_session: FakeSession
) -> None:
    queue_approval(fake_session, READ)
    allowed = [{"type": "other"}, {"type": "file_access", "actions": ["read", "list"], "identifier": "report"}]
    answer = context(agent).call_with_escalation("GET", API, allowed_origins=ORIGINS, allowed_details=allowed)
    assert answer.json() == {"done": True}
    asked = fake_session.calls[1][2]["json"]
    assert "https://api.example.com" in asked["justification"]
    assert fake_session.calls[0][2]["allow_redirects"] is False
    assert fake_session.last[1] == API
    assert fake_session.last[2]["headers"]["Authorization"] == "Bearer jit-token"
    assert fake_session.last[2]["allow_redirects"] is False


ALLOWED = [{"type": "file_access", "actions": ["read"], "identifier": "report"}]


@pytest.mark.parametrize(
    "asked",
    [
        {"type": "payments", "actions": ["transfer"], "identifier": "*"},
        {"type": "file_access", "actions": ["read", "delete"], "identifier": "report"},
        {"type": "file_access", "actions": ["read"], "identifier": "*"},
        {"type": "file_access", "actions": ["read"]},
        {"type": "file_access", "identifier": "report"},
        {"type": "file_access", "actions": "read", "identifier": "report"},
        {"type": "file_access", "actions": [], "identifier": "report"},
        {"type": "file_access", "actions": None, "identifier": "report"},
        {"type": "file_access", "actions": ["read", 5], "identifier": "report"},
        {"type": "file_access", "actions": ["read"], "identifier": ["report"]},
        {**READ, "locations": ["https://other.example"]},
        {**READ, "max_amount": 5000},
        {**READ, "note": None},
        {**READ, "Actions": ["delete"]},
        {**READ, "type": "FILE_ACCESS"},
        {**READ, "actions": ["READ"]},
        {"type": ["file_access"], "actions": ["read"], "identifier": "report"},
        {"actions": ["read"], "identifier": "report"},
        {},
    ],
)
def test_a_permission_outside_the_list_is_not_requested(
    agent: LumoAuthAgent, fake_session: FakeSession, asked: Dict[str, Any]
) -> None:
    queue_approval(fake_session, asked)
    answer = context(agent).call_with_escalation("GET", API, allowed_origins=ORIGINS, allowed_details=ALLOWED)
    assert answer.status_code == 403
    assert urls(fake_session) == [API]


LIMITED = {
    "type": "payment",
    "actions": ["pay", "refund"],
    "locations": ["https://shop.example"],
    "identifier": "order-1",
    "currencies": ["EUR", "USD"],
    "limit": {"amount": 1, "final": True},
}
WITHIN = {**LIMITED, "actions": ["pay"], "currencies": ["EUR"]}


def ask(agent: LumoAuthAgent, session: FakeSession, asked: Any, allowed: Any) -> int:
    queue_approval(session, asked)
    return context(agent).call_with_escalation("GET", API, allowed_origins=ORIGINS, allowed_details=allowed).status_code


@pytest.mark.parametrize("asked", [WITHIN, LIMITED])
def test_a_request_within_the_entry_is_allowed(agent: LumoAuthAgent, fake_session: FakeSession, asked: Any) -> None:
    assert ask(agent, fake_session, asked, [LIMITED]) == 200


@pytest.mark.parametrize("name", [name for name in LIMITED])
def test_a_request_that_omits_a_limited_member_is_refused(
    agent: LumoAuthAgent, fake_session: FakeSession, name: str
) -> None:
    asked = {key: value for key, value in WITHIN.items() if key != name}
    assert ask(agent, fake_session, asked, [LIMITED]) == 403


@pytest.mark.parametrize(
    "change",
    [
        {"currencies": ["EUR", "GBP"]},
        {"currencies": []},
        {"currencies": "EUR"},
        {"limit": {"amount": True, "final": True}},
        {"limit": {"amount": 1, "final": 1}},
        {"limit": {"amount": 1}},
        {"limit": {"amount": 1, "final": True, "extra": 0}},
        {"unnamed": "x"},
    ],
)
def test_a_request_with_another_value_is_refused(
    agent: LumoAuthAgent, fake_session: FakeSession, change: Dict[str, Any]
) -> None:
    assert ask(agent, fake_session, {**WITHIN, **change}, [LIMITED]) == 403


def test_a_member_that_the_entry_does_not_name_is_refused(agent: LumoAuthAgent, fake_session: FakeSession) -> None:
    assert ask(agent, fake_session, READ, [{"type": "file_access"}]) == 403


def test_two_entries_are_not_combined(agent: LumoAuthAgent, fake_session: FakeSession) -> None:
    entries = [{**READ, "actions": ["read"]}, {**READ, "actions": ["delete"]}]
    assert ask(agent, fake_session, {**READ, "actions": ["read", "delete"]}, entries) == 403


def test_the_two_options_exclude_each_other(agent: LumoAuthAgent, fake_session: FakeSession) -> None:
    for options in ({"allowed_details": [], "allow_details": lambda d, o: True}, {"allow_details": [READ]}):
        with pytest.raises(LumoAuthValidationError):
            context(agent).call_with_escalation("GET", API, allowed_origins=ORIGINS, **options)
    assert fake_session.calls == []


def test_an_empty_list_allows_nothing(agent: LumoAuthAgent, fake_session: FakeSession) -> None:
    queue_approval(fake_session, READ)
    answer = context(agent).call_with_escalation("GET", API, allowed_origins=ORIGINS, allowed_details=[])
    assert answer.status_code == 403 and len(fake_session.calls) == 1


def test_a_function_decides_with_the_details_and_the_origin(agent: LumoAuthAgent, fake_session: FakeSession) -> None:
    seen: List[Any] = []

    def allow(details: Any, origin: str) -> bool:
        seen.append((details, origin))
        return True

    queue_approval(fake_session, READ)
    answer = context(agent).call_with_escalation("GET", API, allowed_origins=ORIGINS, allow_details=allow)
    assert answer.status_code == 200
    assert seen == [(READ, "https://api.example.com")]


@pytest.mark.parametrize("result", [False, None, 1, "yes", {"allowed": True}])
def test_only_true_allows(agent: LumoAuthAgent, fake_session: FakeSession, result: Any) -> None:
    queue_approval(fake_session, READ)
    answer = context(agent).call_with_escalation("GET", API, allowed_origins=ORIGINS, allow_details=lambda d, o: result)
    assert answer.status_code == 403 and len(fake_session.calls) == 1


@pytest.mark.parametrize("malformed", ["file_access", {"type": "file_access"}, [{}], [{"type": ""}], ["file_access"]])
def test_a_malformed_list_is_refused_before_the_call(
    agent: LumoAuthAgent, fake_session: FakeSession, malformed: Any
) -> None:
    with pytest.raises(LumoAuthError):
        context(agent).call_with_escalation("GET", API, allowed_origins=ORIGINS, allowed_details=malformed)
    assert fake_session.calls == []


@pytest.mark.parametrize(
    "url",
    ["http://api.example.com/x", "http://127.0.0.1.example.com/x", "ftp://api.example.com/x", "https:///x",
     "http://localhost\\@api.example.com/x", "https://user@api.example.com/x"],
)
def test_an_address_that_is_not_https_is_refused(agent: LumoAuthAgent, fake_session: FakeSession, url: str) -> None:
    with pytest.raises(LumoAuthValidationError):
        context(agent).call_with_escalation("GET", url, allowed_details=ALLOWED)
    assert fake_session.calls == []


@pytest.mark.parametrize("url", ["http://localhost:8080/x", "http://127.0.0.1/x", "http://[::1]:9/x", "/orgs/acme/x"])
def test_loopback_and_a_path_of_lumoauth_are_allowed(
    agent: LumoAuthAgent, fake_session: FakeSession, url: str
) -> None:
    assert context(agent).call_with_escalation(
        "GET", url, allowed_origins=["http://localhost:8080", "http://127.0.0.1", "http://[::1]:9"]
    ).status_code == 200


def test_a_bound_jit_token_is_sent_with_a_proof(fake_session: FakeSession) -> None:
    pytest.importorskip("cryptography")
    from test_jit_dpop import bound_token

    made = LumoAuthAgent(base_url=BASE, org_id="acme", client_id="agt_1", client_secret="s", dpop=True)
    fake_session.queue(
        FakeResponse(200, {"access_token": bound_token(made.dpop, "agent"), "token_type": "DPoP", "expires_in": 3600})
    )
    made.authenticate()
    fake_session.queue(
        refusal(READ),
        FakeResponse(200, {"request_id": "jit_1", "status": "approved"}),
        FakeResponse(200, {"access_token": bound_token(made.dpop, "jit"), "expires_in": 300}),
    )
    context(made).call_with_escalation("GET", API, allowed_origins=ORIGINS, allowed_details=ALLOWED)
    headers = fake_session.last[2]["headers"]
    assert fake_session.last[1] == API
    assert headers["Authorization"].startswith("DPoP ") and headers["DPoP"]


# ── A session that gets another person ─────────────────────────────────


def delegated(name: str, **members: Any) -> FakeResponse:
    return FakeResponse(200, {"access_token": f"delegated-{name}", **members})


def bearer(session: FakeSession) -> str:
    return session.last[2]["headers"]["Authorization"]


def test_a_new_user_token_drops_the_delegated_token(agent: LumoAuthAgent, fake_session: FakeSession) -> None:
    chain = DelegationChain(agent)
    chain.set_user_token("s", "alice")
    fake_session.queue(delegated("alice"), FakeResponse(200, {}))
    chain.request("s", "GET", "/orgs/acme/x")
    assert bearer(fake_session) == "Bearer delegated-alice"
    chain.set_user_token("s", "bob")
    fake_session.queue(delegated("bob"), FakeResponse(200, {}))
    chain.request("s", "GET", "/orgs/acme/x")
    assert bearer(fake_session) == "Bearer delegated-bob"


def test_a_new_consent_drops_the_delegated_token(agent: LumoAuthAgent, fake_session: FakeSession) -> None:
    chain = DelegationChain(
        agent, redirect_uri="https://app.example/cb", app_client_id="app", app_client_secret="app-secret"
    )
    for name in ("alice", "bob"):
        chain.get_consent_url("s", state="state-1")
        fake_session.queue(
            FakeResponse(200, {"access_token": name, "expires_in": 3600}), delegated(name), FakeResponse(200, {})
        )
        chain.handle_consent_callback("s", "code", state="state-1")
        chain.request("s", "GET", "/orgs/acme/x")
        assert bearer(fake_session) == f"Bearer delegated-{name}"


def test_an_expired_delegated_token_is_replaced_with_the_same_scopes(
    agent: LumoAuthAgent, fake_session: FakeSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    chain = DelegationChain(agent)
    chain.set_user_token("s", "alice")
    fake_session.queue(delegated("one", expires_in=60))
    chain.exchange("s", ["files:read"], resource="https://api.example.com")
    fake_session.queue(FakeResponse(200, {}))
    chain.request("s", "GET", "/orgs/acme/x")
    assert bearer(fake_session) == "Bearer delegated-one"

    import time

    later = time.time() + 61
    monkeypatch.setattr("lumoauth.delegation.time.time", lambda: later)
    fake_session.calls.clear()
    fake_session.queue(delegated("two", expires_in=60), FakeResponse(200, {}))
    chain.request("s", "GET", "/orgs/acme/x")
    assert bearer(fake_session) == "Bearer delegated-two"
    body = fake_session.calls[0][2]["data"]
    assert body["scope"] == "files:read" and body["resource"] == "https://api.example.com"


def test_an_exchange_that_ends_after_a_change_of_person_is_not_kept(
    agent: LumoAuthAgent, fake_session: FakeSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    chain = DelegationChain(agent)
    chain.set_user_token("s", "alice")
    fake_session.queue(delegated("alice"))
    real = fake_session.request

    def request(method: str, url: str, **kwargs: Any) -> Any:
        answer = real(method, url, **kwargs)
        chain.set_user_token("s", "bob")
        return answer

    monkeypatch.setattr(fake_session, "request", request)
    chain.exchange("s")
    monkeypatch.setattr(fake_session, "request", real)
    fake_session.queue(delegated("bob"), FakeResponse(200, {}))
    chain.request("s", "GET", "/orgs/acme/x")
    assert bearer(fake_session) == "Bearer delegated-bob"
