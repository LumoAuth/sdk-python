"""Agent enrollment by code, against ``sdk-contract/vectors/agent-enrollment.json``."""

from __future__ import annotations

import json
import logging
import os
import stat
from pathlib import Path
from typing import Any, Dict, List

import pytest

pytest.importorskip("cryptography", reason="needs cryptography")

from conftest import FakeResponse, FakeSession, load_vector, transport_error  # noqa: E402
from lumoauth import (  # noqa: E402
    ClientAssertionSigner,
    EnrollmentCode,
    EnrollmentPending,
    EnrollmentResult,
    LumoAuth,
    LumoAuthAgent,
    errors,
)
from lumoauth import enrollment as store  # noqa: E402
from lumoauth._jose import b64url_decode, jwk_thumbprint, split_jws  # noqa: E402
from lumoauth.errors import (  # noqa: E402
    LumoAuthApiError,
    LumoAuthApprovalDeniedError,
    LumoAuthApprovalTimeoutError,
    LumoAuthConfigError,
    LumoAuthValidationError,
)

VECTOR = load_vector("agent-enrollment.json")
START = VECTOR["start_request"]
BASE = "https://app.lumoauth.dev"
ORG = "acme"
START_URL = f"{BASE}/orgs/{ORG}/api/v1/agents/enrollments"
POLL_URL = f"{START_URL}/token"
TOKEN_URL = f"{BASE}/orgs/{ORG}/api/v1/oauth/token"
RESULT = next(c["body"] for c in VECTOR["poll_cases"] if c.get("status") == 200 and c["body"].get("agent_id"))
CODE = START["answer"]["enrollment_code"]

posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")


class Clock:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: List[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class FixedKey:
    """Stands for a signer whose public key is the key of the vector."""

    def public_jwk(self) -> Dict[str, Any]:
        return dict(START["public_jwk"])


def _client() -> LumoAuth:
    return LumoAuth(base_url=BASE, org_id=ORG, api_key="lmk_should_not_be_sent")


def _home() -> Path:
    return Path(os.environ["LUMOAUTH_HOME"])


def _answers(session: FakeSession, *polls: Any, start: Dict[str, Any] | None = None) -> None:
    """Queue a start answer whose fingerprint is computed when the request arrives."""
    session.queue(_StartAnswer(start or {}))
    session.queue(*polls)


class _StartAnswer(FakeResponse):
    """A 201 answer that names the fingerprint of the key that the request sent."""

    def __init__(self, change: Dict[str, Any]) -> None:
        super().__init__(201, dict(START["answer"]))
        self._change = change
        self.resolved = False


@pytest.fixture()
def session(fake_session: FakeSession) -> FakeSession:
    original = fake_session.request

    sent: Dict[str, str] = {}

    def request(method: str, url: str, **kwargs: Any) -> Any:
        answer = original(method, url, **kwargs)
        if isinstance(answer, _StartAnswer) and not answer.resolved:
            sent["kid"] = kwargs["json"]["jwks"]["keys"][0]["kid"]
            payload = dict(START["answer"], key_fingerprint=store.key_fingerprint(sent["kid"]))
            payload.update(answer._change)
            answer._payload = payload
            answer.text = json.dumps(payload)
            answer.resolved = True
        elif url.endswith("/agents/enrollments/token"):
            payload = getattr(answer, "_payload", None)
            if isinstance(payload, dict) and payload.get("key_id") == START["thumbprint"]:
                # LumoAuth names the key that the start request registered.
                answer._payload = dict(payload, key_id=sent["kid"])
                answer.text = json.dumps(answer._payload)
        return answer

    fake_session.request = request  # type: ignore[method-assign]
    return fake_session


def _pending() -> FakeResponse:
    return FakeResponse(400, {"error": "authorization_pending"})


def _enroll(clock: Clock | None = None, **options: Any) -> LumoAuthAgent:
    clock = clock or Clock()
    options.setdefault("base_url", BASE)
    options.setdefault("org_id", ORG)
    options.setdefault("on_code", lambda code: None)
    capabilities = options.pop("capabilities", ["invoices:read"])
    return LumoAuthAgent.enroll(capabilities, sleep=clock.sleep, clock=clock, **options)


# ── The start request ─────────────────────────────────────────────────


def test_the_fingerprint_of_the_vector_key():
    assert jwk_thumbprint(START["public_jwk"]) == START["thumbprint"]
    assert store.key_fingerprint(START["thumbprint"]) == START["fingerprint"]


def test_start_request_body_and_answer(fake_session):
    fake_session.queue(FakeResponse(201, START["answer"]))
    start = _client().agents.start_enrollment(key=FixedKey(), **START["input"])  # type: ignore[arg-type]

    method, url, kwargs = fake_session.calls[0]
    assert (method, url) == ("POST", START_URL)
    assert kwargs["json"] == START["body"]
    # No credential: no Authorization header and no API key.
    assert "Authorization" not in kwargs["headers"] and "X-API-Key" not in kwargs["headers"]

    assert start.shown == EnrollmentCode(**START["shown"])
    assert start.enrollment_code == CODE and start.interval == 5 and start.pre_ticked == 1
    # The enrollment code is in no debug representation.
    assert CODE not in repr(start) and CODE not in repr(start.shown)


def test_a_generated_key_is_sent_without_private_members(fake_session):
    signer = ClientAssertionSigner.generate("ES256")
    kid = jwk_thumbprint(signer.public_jwk())
    fake_session.queue(FakeResponse(201, dict(START["answer"], key_fingerprint=store.key_fingerprint(kid))))
    _client().agents.start_enrollment(["invoices:read"], key=signer)
    body = fake_session.calls[0][2]["json"]
    (jwk,) = body["jwks"]["keys"]
    assert set(jwk) == {"kty", "crv", "x", "y", "kid", "use", "alg"}
    assert jwk["kid"] == kid and jwk["alg"] == "ES256" and jwk["use"] == "sig"
    assert body["host"] == "other" and body["delegation"] is False
    assert " on " in body["name"] and len(body["name"]) <= 100 and body["host_label"]


def test_the_names_are_cut_to_one_hundred_characters(fake_session):
    fake_session.queue(FakeResponse(201, START["answer"]))
    _client().agents.start_enrollment(["a:b"], key=FixedKey(), name="n" * 150, host_label="h" * 150)  # type: ignore[arg-type]
    body = fake_session.calls[0][2]["json"]
    assert body["name"] == "n" * 100 and body["host_label"] == "h" * 100


@pytest.mark.parametrize(
    "capabilities",
    [
        [],
        ["invoices:read"] * 2,
        [f"r{i}:read" for i in range(201)],
        ["invoices.read"],
        [{"scope": "invoices:read"}, "invoices:read"],
        [{"risk": "read"}],
        "invoices:read",
        [7],
    ],
    ids=["empty", "repeated", "too many", "dot form", "repeated object", "no scope", "a string", "a number"],
)
def test_bad_capabilities_raise_before_any_request(capabilities, fake_session):
    with pytest.raises(LumoAuthValidationError):
        _client().agents.start_enrollment(capabilities, key=FixedKey())  # type: ignore[arg-type]
    with pytest.raises(LumoAuthValidationError):
        _enroll(capabilities=capabilities)
    assert fake_session.calls == []


def test_a_key_that_is_not_p256_is_refused(fake_session):
    with pytest.raises(LumoAuthValidationError):
        _client().agents.start_enrollment(["a:b"], key=ClientAssertionSigner.generate("ES384"))
    assert fake_session.calls == []


def test_fingerprint_mismatch_stops_before_the_poll(session):
    mismatch = VECTOR["fingerprint_mismatch"]["answer_key_fingerprint"]
    _answers(session, FakeResponse(200, RESULT), start={"key_fingerprint": mismatch})
    shown: List[EnrollmentCode] = []
    with pytest.raises(LumoAuthValidationError) as caught:
        _enroll(on_code=shown.append)
    assert len(session.calls) == 1, "no poll"
    assert shown == [], "the code is not shown"
    assert CODE not in str(caught.value)
    assert not list(_home().rglob("*.json")) and not list(_home().rglob("*.pem"))


# ── One poll ──────────────────────────────────────────────────────────


@pytest.mark.parametrize("case", VECTOR["poll_cases"], ids=lambda c: c["action"])
def test_poll_cases(case, fake_session):
    if case.get("transport_error"):
        fake_session.queue(transport_error())
    else:
        fake_session.queue(FakeResponse(case["status"], case["body"]))
    client = _client()
    action = case["action"]
    if action.startswith("raise "):
        expected = getattr(errors, action.split()[1].rstrip(","))
        with pytest.raises(expected) as caught:
            client.agents.poll_enrollment(CODE)
        assert CODE not in str(caught.value) and CODE not in repr(caught.value)
    elif case.get("transport_error"):
        with pytest.raises(errors.LumoAuthNetworkError) as caught:
            client.agents.poll_enrollment(CODE)
        assert CODE not in str(caught.value)
    elif case.get("status") == 200:
        result = client.agents.poll_enrollment(CODE)
        assert isinstance(result, EnrollmentResult)
        assert result.agent_id == RESULT["agent_id"] and result.issuer == RESULT["issuer"]
        assert result.capabilities == tuple(RESULT["capabilities"])
    else:
        result = client.agents.poll_enrollment(CODE)
        assert isinstance(result, EnrollmentPending)
        assert result.slow_down is (case["body"]["error"] == "slow_down")
    method, url, kwargs = fake_session.calls[0]
    assert (method, url) == ("POST", POLL_URL)
    assert kwargs["json"] == {"enrollment_code": CODE}
    assert "Authorization" not in kwargs["headers"] and "X-API-Key" not in kwargs["headers"]


def test_a_server_message_that_repeats_the_code_is_cleaned(fake_session):
    fake_session.queue(FakeResponse(400, {"error": "invalid_request", "error_description": f"bad code {CODE}"}))
    with pytest.raises(LumoAuthApiError) as caught:
        _client().agents.poll_enrollment(CODE)
    assert CODE not in str(caught.value)


# ── The whole flow ────────────────────────────────────────────────────


def test_enroll_runs_the_flow_and_stores_two_files(session, caplog, capsys):
    clock = Clock()
    _answers(
        session,
        _pending(),
        transport_error(),
        FakeResponse(400, {"error": "slow_down"}),
        _pending(),
        FakeResponse(200, RESULT),
    )
    with caplog.at_level(logging.DEBUG):
        agent = _enroll(clock, on_code=None, name="invoice-bot on build-7", host_label="build-7")

    # Polls no faster than the interval, and 5 seconds more after slow_down.
    assert clock.sleeps == [5, 5, 5, 10, 10]
    assert [url for _m, url, _k in session.calls] == [START_URL] + [POLL_URL] * 5

    # The link, the code and the fingerprint on standard error, in three lines.
    lines = capsys.readouterr().err.splitlines()
    kid = session.calls[0][2]["json"]["jwks"]["keys"][0]["kid"]
    assert lines == [
        f"Open this link to approve the agent: {START['answer']['verification_uri_complete']}",
        f"Code: {START['answer']['user_code']}",
        f"Key fingerprint: {store.key_fingerprint(kid)}. Approve only when the page shows the same fingerprint.",
    ]

    json_path = _home() / "agents" / "app.lumoauth.dev" / "acme" / "default.json"
    key_path = json_path.with_name("default.key.pem")
    document = json.loads(json_path.read_text())
    expected = dict(VECTOR["stored_enrollment"], key_id=kid)
    enrolled_at = document.pop("enrolled_at")
    expected.pop("enrolled_at")
    assert document == expected
    assert len(enrolled_at) == 20 and enrolled_at.endswith("Z")
    pem = key_path.read_text()
    assert pem.startswith("-----BEGIN PRIVATE KEY-----")

    # Nothing secret in the log, on the terminal, in the JSON file or in a repr.
    body = pem.splitlines()[1]
    for text in (caplog.text, "\n".join(lines), json_path.read_text(), repr(agent), repr(agent.enrollment)):
        assert CODE not in text and body not in text

    # The agent is ready: it is the enrolled agent, with DPoP.
    assert agent.client_id == RESULT["agent_id"]
    assert agent.enrollment is not None and agent.enrollment.path == str(json_path)
    assert agent.dpop is not None and agent.issuer == RESULT["issuer"]


@posix_only
def test_the_files_are_created_with_their_final_mode(session, monkeypatch):
    opened: List[tuple] = []
    real_open = os.open

    def recording_open(path: Any, flags: int, mode: int = 0o777, **kwargs: Any) -> int:
        if flags & os.O_CREAT:
            opened.append((os.path.basename(str(path)), flags, mode))
        return real_open(path, flags, mode, **kwargs)

    monkeypatch.setattr(os, "open", recording_open)
    order: List[str] = []
    real_link = os.link

    def recording_link(source: Any, target: Any, **kwargs: Any) -> None:
        order.append(os.path.basename(str(target)))
        real_link(source, target, **kwargs)

    monkeypatch.setattr(os, "link", recording_link)
    real_replace = os.replace

    def recording_replace(source: Any, target: Any, **kwargs: Any) -> None:
        order.append(os.path.basename(str(target)))
        real_replace(source, target, **kwargs)

    monkeypatch.setattr(os, "replace", recording_replace)

    old_umask = os.umask(0)  # a wide umask must not widen the files
    try:
        _answers(session, FakeResponse(200, RESULT))
        _enroll()
    finally:
        os.umask(old_umask)

    directory = _home() / "agents" / "app.lumoauth.dev" / "acme"
    for path in (directory, directory.parent, directory.parent.parent):
        assert stat.S_IMODE(path.stat().st_mode) == 0o700, path
    for name in ("default.json", "default.key.pem"):
        assert stat.S_IMODE((directory / name).stat().st_mode) == 0o600
    # Every file was created exclusively, with mode 0600, under a temporary name.
    assert opened and all(mode == 0o600 and flags & os.O_EXCL for _name, flags, mode in opened)
    assert all(name.startswith(".") and name.endswith(".tmp") for name, _f, _m in opened)
    # The key file gets its name before the JSON file, and no temporary file stays.
    assert order == ["default.key.pem", "default.json"]
    assert sorted(p.name for p in directory.iterdir()) == ["default.json", "default.key.pem"]


def test_a_stored_enrollment_is_loaded_without_a_request(session):
    _answers(session, FakeResponse(200, RESULT))
    first = _enroll()
    session.calls.clear()

    again = _enroll(capabilities=None)
    plain = LumoAuthAgent(base_url=BASE, org_id=ORG)
    assert session.calls == [], "loading makes no request"
    for agent in (again, plain):
        assert agent.client_id == RESULT["agent_id"]
        assert agent.enrollment == first.enrollment
        assert agent.dpop is not None


def test_enroll_does_not_use_another_credential_of_the_environment(session, monkeypatch):
    monkeypatch.setenv("LUMOAUTH_AGENT_CLIENT_ID", "agt_other")
    monkeypatch.setenv("LUMOAUTH_AGENT_CLIENT_SECRET", "secret-of-another-agent")
    _answers(session, FakeResponse(200, RESULT))
    agent = _enroll()
    assert agent.client_id == RESULT["agent_id"] and agent.client_secret == ""
    # The plain constructor keeps the credential of the environment.
    assert LumoAuthAgent(base_url=BASE, org_id=ORG).client_id == "agt_other"


def test_the_enrolled_agent_signs_in_with_the_stored_key_and_dpop(session):
    _answers(session, FakeResponse(200, RESULT))
    _enroll()
    kid = session.calls[0][2]["json"]["jwks"]["keys"][0]["kid"]
    session.calls.clear()

    agent = LumoAuthAgent(base_url=BASE, org_id=ORG)
    session.queue(FakeResponse(200, {"access_token": "at-1", "token_type": "DPoP", "expires_in": 600}))
    agent.authenticate()
    method, url, kwargs = session.calls[0]
    assert (method, url) == ("POST", TOKEN_URL)
    form = kwargs["data"]
    assert form["client_id"] == RESULT["agent_id"] and "client_secret" not in form
    header, claims, _input, _signature = split_jws(form["client_assertion"])
    assert header["kid"] == kid and header["typ"] == "client-authentication+jwt" and header["alg"] == "ES256"
    assert claims["aud"] == RESULT["issuer"] and claims["iss"] == claims["sub"] == RESULT["agent_id"]
    assert claims["exp"] - claims["iat"] == 60
    # A DPoP proof with a key that is not the enrollment key.
    proof_header = json.loads(b64url_decode(kwargs["headers"]["DPoP"].split(".")[0]))
    assert proof_header["typ"] == "dpop+jwt" and jwk_thumbprint(proof_header["jwk"]) != kid


def test_enroll_never_overwrites_without_replace(session):
    _answers(session, FakeResponse(200, RESULT))
    _enroll()
    key_path = _home() / "agents" / "app.lumoauth.dev" / "acme" / "default.key.pem"
    first_key = key_path.read_text()
    session.calls.clear()

    # replace=True runs the flow again and stores the new key.
    _answers(session, FakeResponse(200, dict(RESULT, agent_id="agt_second", client_id="agt_second")))
    agent = _enroll(replace=True)
    assert agent.client_id == "agt_second"
    assert key_path.read_text() != first_key
    assert len(session.calls) == 2

    # A second writer that did not see the file cannot replace it.
    result = store.parse_result(RESULT)
    with pytest.raises(LumoAuthConfigError, match="replace=True"):
        store.save_enrollment(
            result, "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n", key_id="k",
            base_url=BASE, org_id=ORG, custom_domain=None, profile="default",
        )
    assert json.loads(key_path.with_name("default.json").read_text())["agent_id"] == "agt_second"


@pytest.mark.parametrize(
    "error, expected",
    [("access_denied", LumoAuthApprovalDeniedError), ("expired_token", LumoAuthApprovalTimeoutError)],
)
def test_a_refused_or_expired_enrollment_stores_nothing(error, expected, session):
    _answers(session, _pending(), FakeResponse(400, {"error": error}))
    with pytest.raises(expected) as caught:
        _enroll()
    assert CODE not in str(caught.value)
    assert not list(_home().rglob("*.json")) and not list(_home().rglob("*.pem"))


def test_the_wait_ends_when_the_code_expired(session):
    clock = Clock()
    _answers(session, *[_pending() for _ in range(10)], start={"expires_in": 20, "interval": 5})
    with pytest.raises(LumoAuthApprovalTimeoutError):
        _enroll(clock)
    assert clock.sleeps == [5, 5, 5, 5]
    assert len(session.calls) == 5


def test_transport_errors_are_polled_again_until_the_time_is_over(session):
    clock = Clock()
    _answers(session, *[transport_error() for _ in range(10)], start={"expires_in": 15, "interval": 5})
    with pytest.raises(LumoAuthApprovalTimeoutError):
        _enroll(clock)
    assert len(session.calls) == 4


def test_an_incomplete_result_stores_nothing(session):
    incomplete = next(c["body"] for c in VECTOR["poll_cases"] if c.get("status") == 200 and not c["body"]["agent_id"])
    _answers(session, FakeResponse(200, incomplete))
    with pytest.raises(LumoAuthValidationError):
        _enroll()
    assert not list(_home().rglob("*.json")) and not list(_home().rglob("*.pem"))


def test_a_result_for_another_key_stores_nothing(session):
    _answers(session, FakeResponse(200, dict(RESULT, key_id="another-key")))
    with pytest.raises(LumoAuthValidationError):
        _enroll()
    assert not list(_home().rglob("*.json"))


def test_enroll_needs_an_organization(fake_session):
    with pytest.raises(LumoAuthConfigError, match="LUMOAUTH_ORG_ID"):
        LumoAuthAgent.enroll(["invoices:read"])
    assert fake_session.calls == []


@posix_only
def test_a_directory_that_cannot_be_written_stops_before_the_request(fake_session, tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root writes everywhere")
    locked = tmp_path / "locked"
    locked.mkdir(mode=0o500)
    with pytest.raises(LumoAuthConfigError, match="LUMOAUTH_HOME"):
        _enroll(home=str(locked))
    assert fake_session.calls == []


def test_enroll_tells_how_to_install_cryptography(monkeypatch, fake_session):
    from lumoauth import _jose

    def missing(feature: str, extra: str = "dpop") -> None:
        raise LumoAuthConfigError(f'{feature} needs the cryptography package: pip install "lumoauth[{extra}]"')

    monkeypatch.setattr(_jose, "require_cryptography", missing)
    with pytest.raises(LumoAuthConfigError, match=r'pip install "lumoauth\[dpop\]"'):
        _enroll()
    assert fake_session.calls == []


# ── Where the files are ───────────────────────────────────────────────


@pytest.mark.parametrize("case", VECTOR["store_paths"], ids=lambda c: c["json"])
def test_store_paths(case):
    json_path, key_path = store.store_paths(
        base_url=case.get("base_url") or "",
        org_id=case.get("org_id"),
        custom_domain=case.get("custom_domain"),
        profile=case["profile"],
        home=case["home"],
    )
    assert (json_path, key_path) == (case["json"], case["key"])


@pytest.mark.parametrize("profile", VECTOR["invalid_profiles"])
def test_invalid_profiles(profile, fake_session, monkeypatch):
    with pytest.raises(LumoAuthConfigError):
        store.check_profile(profile)
    with pytest.raises(LumoAuthConfigError):
        LumoAuthAgent(base_url=BASE, org_id=ORG, profile=profile)
    with pytest.raises(LumoAuthConfigError):
        _enroll(profile=profile)
    if profile:
        monkeypatch.setenv("LUMOAUTH_AGENT_PROFILE", profile)
        with pytest.raises(LumoAuthConfigError):
            LumoAuthAgent(base_url=BASE, org_id=ORG)
    assert fake_session.calls == []


def test_the_profile_and_the_home_come_from_the_environment(session, monkeypatch, tmp_path):
    monkeypatch.setenv("LUMOAUTH_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("LUMOAUTH_AGENT_PROFILE", "billing")
    _answers(session, FakeResponse(200, RESULT))
    agent = _enroll()
    assert agent.enrollment.path == str(tmp_path / "state" / "agents" / "app.lumoauth.dev" / "acme" / "billing.json")
    # Another profile of the same organization is a separate enrollment.
    assert LumoAuthAgent(base_url=BASE, org_id=ORG, profile="default").enrollment is None


# ── Loading ───────────────────────────────────────────────────────────


@pytest.fixture()
def enrolled(session) -> Path:
    """An enrollment on disk. Returns the path of its JSON file."""
    _answers(session, FakeResponse(200, RESULT))
    agent = _enroll()
    session.calls.clear()
    return Path(agent.enrollment.path)


def test_without_an_organization_the_one_stored_enrollment_is_used(enrolled, fake_session):
    agent = LumoAuthAgent()
    assert agent.client_id == RESULT["agent_id"]
    assert agent.org_id == ORG and agent.base_url == BASE
    assert fake_session.calls == []


def test_more_than_one_match_names_them_all(enrolled, session):
    _answers(session, FakeResponse(200, dict(RESULT, issuer=f"{BASE}/orgs/other/api/v1")))
    _enroll(org_id="other")
    with pytest.raises(LumoAuthConfigError) as caught:
        LumoAuthAgent()
    message = str(caught.value)
    assert str(enrolled) in message and "LUMOAUTH_ORG_ID" in message
    assert os.path.join("other", "default.json") in message
    # With the organization the choice is clear.
    assert LumoAuthAgent(org_id="other").org_id == "other"


def test_another_client_id_is_refused(enrolled):
    with pytest.raises(LumoAuthConfigError, match="client ID"):
        LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_other")
    assert LumoAuthAgent(base_url=BASE, org_id=ORG, client_id=RESULT["agent_id"]).enrollment is not None


@posix_only
@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o620, 0o660])
def test_a_key_file_that_others_can_read_is_refused(mode, enrolled):
    key_path = enrolled.with_name("default.key.pem")
    secret_line = key_path.read_text().splitlines()[1]
    os.chmod(key_path, mode)
    with pytest.raises(LumoAuthConfigError) as caught:
        LumoAuthAgent(base_url=BASE, org_id=ORG)
    message = str(caught.value)
    assert str(key_path) in message and "chmod 600" in message
    assert secret_line not in message
    os.chmod(key_path, 0o600)
    assert LumoAuthAgent(base_url=BASE, org_id=ORG).enrollment is not None


@posix_only
def test_a_key_file_of_another_user_is_refused(enrolled, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: os.getuid() + 1)
    with pytest.raises(LumoAuthConfigError, match="another user"):
        LumoAuthAgent(base_url=BASE, org_id=ORG)


def _rewrite(path: Path, **change: Any) -> None:
    document = json.loads(path.read_text())
    document.update(change)
    path.write_text(json.dumps(document))


@pytest.mark.parametrize(
    "change",
    [
        {"version": 2},
        {"version": "1"},
        {"key_file": "../default.key.pem"},
        {"key_file": "sub/default.key.pem"},
        {"key_file": "/etc/passwd"},
        {"key_id": "another-key"},
        {"agent_id": ""},
        {"issuer": "https://app.lumoauth.dev/orgs/other/api/v1"},
        {"org_id": "other"},
    ],
    ids=lambda c: f"{next(iter(c))}={next(iter(c.values()))!r}",
)
def test_a_stored_enrollment_that_cannot_be_trusted_is_refused(change, enrolled):
    _rewrite(enrolled, **change)
    with pytest.raises(LumoAuthConfigError) as caught:
        LumoAuthAgent(base_url=BASE, org_id=ORG)
    assert str(enrolled.parent) in str(caught.value)


def test_unreadable_json_and_a_missing_key_are_refused(enrolled):
    key_path = enrolled.with_name("default.key.pem")
    pem = key_path.read_text()

    enrolled.write_text("{not json")
    with pytest.raises(LumoAuthConfigError, match="cannot be read"):
        LumoAuthAgent(base_url=BASE, org_id=ORG)

    enrolled.write_text(json.dumps(dict(VECTOR["stored_enrollment"], key_id="k")))
    key_path.unlink()
    with pytest.raises(LumoAuthConfigError) as caught:
        LumoAuthAgent(base_url=BASE, org_id=ORG)
    assert str(key_path) in str(caught.value)

    # A key file that holds no key: the message names the path and not the content.
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT, 0o600)
    os.write(fd, b"-----BEGIN PRIVATE KEY-----\nTk9UIEEgS0VZ\n-----END PRIVATE KEY-----\n")
    os.close(fd)
    with pytest.raises(LumoAuthConfigError) as caught:
        LumoAuthAgent(base_url=BASE, org_id=ORG)
    assert "Tk9UIEEgS0VZ" not in str(caught.value) and str(key_path) in str(caught.value)
    assert pem.splitlines()[1] not in str(caught.value)


def test_no_fallback_to_another_credential_when_the_enrollment_is_broken(enrolled, monkeypatch):
    """A broken enrollment is an error. A client ID alone does not hide it."""
    _rewrite(enrolled, version=7)
    monkeypatch.setenv("LUMOAUTH_AGENT_CLIENT_ID", RESULT["agent_id"])
    with pytest.raises(LumoAuthConfigError):
        LumoAuthAgent(base_url=BASE, org_id=ORG)


def test_an_explicit_credential_wins_over_the_stored_enrollment(enrolled, fake_session):
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_secret", client_secret="s")
    assert agent.enrollment is None and agent.client_id == "agt_secret" and agent.dpop is None


def test_no_credential_and_no_enrollment_raises_at_the_first_token(fake_session):
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG)  # no error here, and no request
    assert agent.enrollment is None
    with pytest.raises(LumoAuthConfigError) as caught:
        agent.is_allowed("invoices:read")
    message = str(caught.value)
    for part in ("LUMOAUTH_AGENT_CLIENT_SECRET", "LUMOAUTH_AGENT_PRIVATE_KEY", "LumoAuthAgent.enroll", "default.json"):
        assert part in message
    assert "AGENT_CLIENT_SECRET" not in message.replace("LUMOAUTH_AGENT_CLIENT_SECRET", "")
    assert fake_session.calls == [], "no enrollment starts by itself"


def test_a_custom_domain_stores_below_its_host(session):
    domain_result = dict(RESULT, issuer="https://auth.acme.com", token_endpoint="https://auth.acme.com/api/v1/oauth/token")
    _answers(session, FakeResponse(200, domain_result))
    agent = _enroll(base_url=None, org_id=None, custom_domain="auth.acme.com")
    assert session.calls[0][1] == "https://auth.acme.com/api/v1/agents/enrollments"
    path = _home() / "agents" / "auth.acme.com" / "_" / "default.json"
    document = json.loads(path.read_text())
    assert document["org_id"] is None and document["custom_domain"] == "https://auth.acme.com"
    assert document["base_url"] == "https://auth.acme.com"
    assert agent.custom_domain == "https://auth.acme.com"
    assert LumoAuthAgent(custom_domain="auth.acme.com").client_id == RESULT["agent_id"]
