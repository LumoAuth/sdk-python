"""W3C Trace Context on the requests of the SDK (``trace-context.json``)."""

from __future__ import annotations

import re
import sys
import types
from typing import Any, Dict, List, Optional

import pytest

from conftest import FakeResponse, FakeSession, load_vector, transport_error
from lumoauth import (
    JITContext,
    LumoAuth,
    LumoAuthAgent,
    is_valid_traceparent,
    new_traceparent,
    require_approval,
    trace_id_of,
)
from lumoauth import trace

VECTOR = load_vector("trace-context.json")
STARTED = re.compile(VECTOR["started"]["pattern"])
BASE = "https://app.lumoauth.dev"
ORG = "acme"


def _sent(session: FakeSession) -> List[str]:
    return [kwargs["headers"]["traceparent"] for _m, _u, kwargs in session.calls]


def _trace_ids(session: FakeSession) -> List[str]:
    return [value.split("-")[1] for value in _sent(session)]


class _Span:
    def __init__(self, trace_id: str, span_id: str, sampled: bool) -> None:
        self._context = types.SimpleNamespace(
            trace_id=int(trace_id, 16), span_id=int(span_id, 16), trace_flags=1 if sampled else 0
        )

    def get_span_context(self) -> Any:
        return self._context


@pytest.fixture()
def otel(monkeypatch):
    """A stand-in for ``opentelemetry.trace`` that the application loaded."""

    def install(span: Optional[Dict[str, Any]]) -> None:
        module = types.ModuleType("opentelemetry.trace")
        current = _Span(span["trace_id"], span["span_id"], span["sampled"]) if span else _Span("0", "0", False)
        module.get_current_span = lambda: current  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "opentelemetry.trace", module)

    return install


@pytest.fixture(autouse=True)
def no_opentelemetry(monkeypatch):
    """By default the tests run as a process without the OpenTelemetry API."""
    monkeypatch.delitem(sys.modules, "opentelemetry.trace", raising=False)
    monkeypatch.setattr(trace, "_otel_import_tried", True)


# ── The value ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("case", VECTOR["valid"], ids=lambda c: c["value"].strip())
def test_valid_values(case):
    assert is_valid_traceparent(case["value"]) is True
    assert trace_id_of(case["value"]) == case["trace_id"]
    assert trace.normalize_traceparent(case["value"]) == case.get("sent_as", case["value"])


@pytest.mark.parametrize("value", VECTOR["invalid"] + [None, 7, b"00-aa"], ids=repr)
def test_invalid_values(value):
    assert is_valid_traceparent(value) is False
    assert trace_id_of(value) is None


@pytest.mark.parametrize("case", VECTOR["from_span"], ids=lambda c: str(c["header"]))
def test_the_header_of_a_span(case):
    built = trace.traceparent_from_span(case["trace_id"], case["span_id"], case["sampled"])
    assert built == case["header"]
    as_numbers = trace.traceparent_from_span(int(case["trace_id"], 16), int(case["span_id"], 16), case["sampled"])
    assert as_numbers == case["header"]


def test_a_started_trace():
    first, second = new_traceparent(), new_traceparent()
    assert STARTED.fullmatch(first) and STARTED.fullmatch(second)
    assert trace_id_of(first) != trace_id_of(second)
    assert is_valid_traceparent(first)


# ── The source ────────────────────────────────────────────────────────


@pytest.mark.parametrize("case", VECTOR["precedence_cases"], ids=lambda c: c["sent_trace_id"])
def test_precedence(case, fake_session, otel):
    if case["span"]:
        otel(case["span"])
    provider = (lambda: case["provider"]) if case["provider"] else None
    client = LumoAuth(base_url=BASE, org_id=ORG, api_key="lmk_x", traceparent_provider=provider)
    fake_session.queue(FakeResponse(200, {"allowed": True}))
    client.agents.ask("invoices:read", traceparent=case["call_argument"])
    (sent,) = _sent(fake_session)
    assert is_valid_traceparent(sent), "an invalid value is never sent"
    if case["sent_trace_id"] == "new":
        assert STARTED.fullmatch(sent)
    else:
        assert trace_id_of(sent) == case["sent_trace_id"]


def test_the_span_header_is_built_by_the_sdk(fake_session, otel):
    otel({"trace_id": "4bf92f3577b34da6a3ce929d0e0e4736", "span_id": "00f067aa0ba902b7", "sampled": True})
    fake_session.queue(FakeResponse(200, {"allowed": True}))
    LumoAuth(base_url=BASE, org_id=ORG, api_key="lmk_x").permissions.check("a.b")
    assert _sent(fake_session) == ["00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"]


def test_a_broken_tracing_api_never_stops_a_call(fake_session, monkeypatch):
    module = types.ModuleType("opentelemetry.trace")

    def broken() -> Any:
        raise RuntimeError("tracing is broken")

    module.get_current_span = broken  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "opentelemetry.trace", module)
    fake_session.queue(FakeResponse(200, {"allowed": True}))
    assert LumoAuth(base_url=BASE, org_id=ORG, api_key="lmk_x").permissions.check("a.b") is True
    assert STARTED.fullmatch(_sent(fake_session)[0])


def test_a_provider_that_fails_or_gives_an_invalid_value_is_skipped(fake_session):
    def failing() -> str:
        raise RuntimeError("no trace here")

    for provider in (failing, lambda: "not-a-traceparent", lambda: None):
        fake_session.calls.clear()
        fake_session.queue(FakeResponse(200, {"allowed": True}))
        LumoAuth(base_url=BASE, org_id=ORG, api_key="lmk_x", traceparent_provider=provider).permissions.check("a.b")
        assert STARTED.fullmatch(_sent(fake_session)[0])


def test_the_provider_is_called_for_each_request(fake_session):
    values = iter(["00-" + "1" * 32 + "-" + "a" * 16 + "-01", "00-" + "2" * 32 + "-" + "b" * 16 + "-01"])
    client = LumoAuth(base_url=BASE, org_id=ORG, api_key="lmk_x", traceparent_provider=lambda: next(values))
    client.permissions.check("a.b")
    client.permissions.check("a.b")
    assert _trace_ids(fake_session) == ["1" * 32, "2" * 32]


def test_a_header_that_the_caller_set_is_kept(fake_session):
    agent = _agent(fake_session, traceparent_provider=lambda: new_traceparent())
    own = "00-" + "9" * 32 + "-" + "8" * 16 + "-01"
    agent._client._http.request(
        "GET", "https://api.example/x", headers={"Traceparent": own}, raw=True,
        allowed_origins=["https://api.example"],
    )
    headers = fake_session.last[2]["headers"]
    assert headers == {"Traceparent": own, "Authorization": "Bearer at-1"}


# ── Every request, and one trace id for one call ──────────────────────


def _agent(session: FakeSession, **options: Any) -> LumoAuthAgent:
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s", **options)
    session.queue(FakeResponse(200, {"access_token": "at-1", "expires_in": 3600}))
    agent.authenticate()
    return agent


def test_every_request_of_the_agent_carries_the_header(fake_session):
    agent = _agent(fake_session)
    fake_session.queue(
        FakeResponse(200, {"allowed": True}),
        FakeResponse(200, {"identity": {}, "capabilities": [], "workspace": {}}),
        FakeResponse(200, {"budget": {}}),
    )
    agent.is_allowed("invoices:read")
    agent.get_identity()
    agent.report_usage(tokens=10)
    agent.api_request("GET", "/orgs/acme/api/v1/agents/me")
    sent = _sent(fake_session)
    assert len(sent) == 5 and all(STARTED.fullmatch(value) for value in sent)
    # Calls that are not one public call are separate traces.
    assert len(set(_trace_ids(fake_session))) == 5


def test_the_provider_of_the_agent_reaches_every_helper(fake_session):
    value = "00-" + "c" * 32 + "-" + "d" * 16 + "-01"
    agent = _agent(fake_session, traceparent_provider=lambda: value)
    fake_session.queue(
        FakeResponse(200, {"allowed": True}),
        FakeResponse(200, {"task_id": "task_1"}),
        FakeResponse(201, {"approval_token": "apt_1", "status": "pending"}),
        FakeResponse(200, {"status": "approved", "task_id": "t"}),
        FakeResponse(200, {"redeemed": True, "use": 1}),
    )
    agent.is_allowed("invoices:read")
    JITContext(agent).create_task(name="t")
    require_approval(agent, task_id="t", reason="r", on_behalf_of="u", sleep=lambda _s: None)
    assert set(_sent(fake_session)) == {value}


def test_require_uses_one_trace_id_for_the_create_call_and_the_polls(fake_session):
    agent = _agent(fake_session)
    fake_session.calls.clear()
    fake_session.queue(
        FakeResponse(201, {"approval_token": "apt_1", "status": "pending"}),
        FakeResponse(200, {"status": "pending"}),
        transport_error(),
    )
    with pytest.raises(Exception):
        require_approval(agent, task_id="t", reason="r", on_behalf_of="u", sleep=lambda _s: None)
    ids = _trace_ids(fake_session)
    assert len(ids) == 3 and len(set(ids)) == 1
    # Each request has its own parent id.
    assert len({value.split("-")[2] for value in _sent(fake_session)}) == 3

    # The next call is another trace.
    fake_session.calls.clear()
    fake_session.queue(
        FakeResponse(201, {"approval_token": "apt_2", "status": "pending"}),
        FakeResponse(200, {"status": "approved"}),
        FakeResponse(200, {"redeemed": True, "use": 1}),
    )
    agent.approvals.require(task_id="t2", reason="r", on_behalf_of="u", sleep=lambda _s: None)
    again = _trace_ids(fake_session)
    # The create call, the status call and the redemption are one trace.
    assert len(again) == 3 and len(set(again)) == 1 and again[0] != ids[0]


def test_the_jit_context_keeps_one_trace_id(fake_session):
    agent = _agent(fake_session)
    fake_session.calls.clear()
    fake_session.queue(
        FakeResponse(200, {"task_id": "task_1"}),
        FakeResponse(200, {"request_id": "jit_1", "status": "approved"}),
        FakeResponse(200, {"access_token": "jit-token"}),
        FakeResponse(200, {}),
        FakeResponse(200, {}),
    )
    with JITContext(agent) as jit:
        jit.create_task(name="t")
        result = jit.request_permission({"type": "file_access", "actions": ["read"]})
        token = jit.get_token(result["request_id"])
        jit.call(token, "GET", "https://storage.example.com/f")
    ids = _trace_ids(fake_session)
    assert len(ids) == 5 and len(set(ids)) == 1

    # Another context is another trace.
    fake_session.calls.clear()
    fake_session.queue(FakeResponse(200, {"task_id": "task_2"}))
    JITContext(agent).create_task(name="t")
    assert _trace_ids(fake_session)[0] != ids[0]


def test_a_dpop_nonce_retry_keeps_the_trace_id_and_the_proof_does_not_hold_it(fake_session):
    pytest.importorskip("cryptography")
    from lumoauth._jose import split_jws

    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s", dpop=True)
    fake_session.queue(
        FakeResponse(400, {"error": "use_dpop_nonce"}, headers={"DPoP-Nonce": "n1"}),
        FakeResponse(200, {"access_token": "at-1", "token_type": "DPoP", "expires_in": 3600}),
    )
    agent.authenticate()
    ids = _trace_ids(fake_session)
    assert len(ids) == 2 and len(set(ids)) == 1
    for _m, _u, kwargs in fake_session.calls:
        _header, claims, _input, _signature = split_jws(kwargs["headers"]["DPoP"])
        assert "traceparent" not in claims and not any(ids[0] in str(v) for v in claims.values())


def test_enrollment_uses_one_trace_id(fake_session, monkeypatch):
    pytest.importorskip("cryptography")
    from lumoauth import enrollment

    start = load_vector("agent-enrollment.json")["start_request"]["answer"]
    result = {
        "agent_id": "agt_1",
        "issuer": f"{BASE}/orgs/{ORG}/api/v1",
        "token_endpoint": f"{BASE}/orgs/{ORG}/api/v1/oauth/token",
    }
    # The fake server names the fingerprint of whatever key it is sent.
    monkeypatch.setattr(enrollment, "key_fingerprint", lambda _thumbprint: start["key_fingerprint"])
    fake_session.queue(
        FakeResponse(201, start),
        FakeResponse(400, {"error": "authorization_pending"}),
        FakeResponse(200, result),
    )
    monkeypatch.setattr("lumoauth.resources.agents.key_fingerprint", lambda _thumbprint: start["key_fingerprint"])
    LumoAuthAgent.enroll(
        ["invoices:read"], base_url=BASE, org_id=ORG, on_code=lambda code: None, sleep=lambda _s: None
    )
    ids = _trace_ids(fake_session)
    assert len(ids) == 3 and len(set(ids)) == 1


def test_aauth_requests_to_lumoauth_carry_the_header(monkeypatch):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from lumoauth import AAuthClient

    pem = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    seen: List[Dict[str, str]] = []

    def fake_get(url: str, **kwargs: Any) -> FakeResponse:
        seen.append(kwargs.get("headers") or {})
        return FakeResponse(200, {"issuer": f"{BASE}/orgs/{ORG}/api/v1"})

    monkeypatch.setattr("lumoauth.aauth.requests.get", fake_get)
    value = "00-" + "e" * 32 + "-" + "f" * 16 + "-01"
    client = AAuthClient("https://agent.example", pem, base_url=BASE, org_id=ORG, traceparent_provider=lambda: value)
    client.discover_issuer()
    assert seen == [{"traceparent": value}]

    signed = client.sign_request("POST", f"{BASE}/orgs/{ORG}/api/v1/aauth/token", body=b"{}")
    traced = client._traced(dict(signed))
    assert traced["traceparent"] == value
    # The signature does not cover the header.
    assert "traceparent" not in signed.get("Signature-Input", "")
