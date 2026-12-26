"""An agent that authenticates with an API key (``agk_…``).

The key is the credential of every request to LumoAuth: no token request, no
DPoP proof, and the key as ``client_id`` of the CIBA poll (form ``api_key`` of
``agent-ciba.json``). The key never appears in an error, a log or a repr.
"""

from __future__ import annotations

import logging
from typing import Any

import pytest

from conftest import FakeResponse, FakeSession, load_vector, transport_error
from lumoauth import (
    LumoAuthAgent,
    LumoAuthApiError,
    LumoAuthApprovalDeniedError,
    LumoAuthConfigError,
    LumoAuthNetworkError,
    LumoAuthValidationError,
    UserAuthorization,
    UserAuthorizationPending,
    require_approval,
)

CIBA = load_vector("agent-ciba.json")
FORM = next(form for form in CIBA["poll_forms"] if form["credential"] == "api_key")
KEY = FORM["form"]["client_id"]  # agk_3f0c9a
START = CIBA["start_case"]
TOKEN_ANSWER = next(case["body"] for case in CIBA["poll_cases"] if case["poll"] == "the token answer")
BASE = "https://app.lumoauth.dev"
ORG = "acme"
API = f"{BASE}/orgs/{ORG}/api/v1"


def _agent(**options: Any) -> LumoAuthAgent:
    options.setdefault("api_key", KEY)
    return LumoAuthAgent(base_url=BASE, org_id=ORG, **options)


def test_the_key_is_the_credential_and_no_token_is_requested(fake_session):
    agent = _agent()
    assert agent.authentication == "api_key" and agent.dpop is None
    # Ready without a sign-in, and no call hands the key out.
    assert agent.access_token is None and agent.token_type == "Bearer"
    assert agent.authenticate() is True and agent.ensure_authenticated() is True
    assert agent.access_token is None
    assert fake_session.calls == []
    fake_session.queue(FakeResponse(200, {"allowed": True, "audit_id": "9f2c4e6a8b0d1f35"}))
    assert agent.is_allowed("invoices:read") is True
    method, url, kwargs = fake_session.last
    assert url == f"{API}/agents/ask"
    assert kwargs["headers"]["Authorization"] == f"Bearer {KEY}"
    assert "DPoP" not in kwargs["headers"]
    assert len(fake_session.calls) == 1


def test_the_key_from_the_environment(fake_session, monkeypatch):
    monkeypatch.setenv("LUMOAUTH_AGENT_API_KEY", KEY)
    monkeypatch.setenv("LUMOAUTH_ORG_ID", ORG)
    agent = LumoAuthAgent()
    assert agent.authentication == "api_key"
    fake_session.queue(FakeResponse(200, {"identity": {}, "capabilities": [], "workspace": {}}))
    agent.get_identity()
    assert fake_session.last[2]["headers"]["Authorization"] == f"Bearer {KEY}"


def test_another_credential_wins_over_the_key_of_the_environment(monkeypatch):
    monkeypatch.setenv("LUMOAUTH_AGENT_API_KEY", KEY)
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s")
    assert agent.authentication == "client_secret"
    monkeypatch.setenv("LUMOAUTH_AGENT_CLIENT_ID", "agt_1")
    monkeypatch.setenv("LUMOAUTH_AGENT_CLIENT_SECRET", "s")
    assert LumoAuthAgent(base_url=BASE, org_id=ORG).authentication == "client_secret"
    # An explicit key wins over a secret that was left in the environment.
    assert _agent().authentication == "api_key" and _agent().client_secret == ""


@pytest.mark.parametrize(
    "options",
    [{"client_id": "agt_1", "client_secret": "s"}, {"private_key": "signer"}, {"client_secret": "s", "private_key": "signer"}],
    ids=["secret", "private key", "both"],
)
def test_one_credential_method_for_each_agent(options):
    if "private_key" in options:
        pytest.importorskip("cryptography", reason="needs cryptography")
        from lumoauth import ClientAssertionSigner

        options = dict(options, client_id="agt_1", private_key=ClientAssertionSigner.generate())
    with pytest.raises(LumoAuthConfigError) as raised:
        _agent(**options)
    assert KEY not in str(raised.value)


def test_a_key_and_dpop_together_are_refused():
    with pytest.raises(LumoAuthConfigError) as raised:
        _agent(dpop=True)
    assert KEY not in str(raised.value)


@pytest.mark.parametrize("value", ["lmk_org_key_value", "agk_with space", "agk_line\nbreak", 12345, "secret-value"])
def test_a_value_that_is_not_an_agent_key_is_refused_without_showing_it(value):
    with pytest.raises(LumoAuthConfigError) as raised:
        _agent(api_key=value)
    assert str(value) not in str(raised.value) and "LUMOAUTH_AGENT_API_KEY" in str(raised.value)


def test_the_key_is_not_in_a_repr_a_log_or_an_error(fake_session, caplog):
    agent = _agent()
    with caplog.at_level(logging.DEBUG):
        agent.authenticate()
        fake_session.queue(FakeResponse(403, {"error": "access_denied", "error_description": "no"}))
        with pytest.raises(LumoAuthApiError) as raised:
            agent.ask("invoices:read")
        fake_session.queue(transport_error())
        with pytest.raises(LumoAuthNetworkError) as unreachable:
            agent.get_identity()
    shown = repr(agent) + str(agent) + caplog.text + str(raised.value) + repr(raised.value) + str(unreachable.value)
    assert KEY not in shown
    assert "api_key" in repr(agent)


def test_the_repr_of_every_agent_shows_no_secret():
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="THE-SECRET")
    assert "THE-SECRET" not in repr(agent) and "client_secret" in repr(agent)


# ── The key goes to LumoAuth only ────────────────────────────────────


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://api.acme.com/documents/123",
        "http://app.lumoauth.dev/orgs/acme/api/v1/agents/me",
        "https://app.lumoauth.dev:8443/x",
        "https://app.lumoauth.dev.evil.example/x",
        "https://app.lumoauth.dev@evil.example/x",
    ],
)
def test_api_request_does_not_send_the_key_to_another_host(fake_session, endpoint):
    with pytest.raises(LumoAuthConfigError) as raised:
        _agent().api_request("GET", endpoint)
    assert fake_session.calls == [] and KEY not in str(raised.value)


@pytest.mark.parametrize("endpoint", ["@evil.example/x", "evil.example/x", ".evil.example/x", ":8443@evil.example/"])
def test_no_agent_sends_its_credential_to_a_host_named_by_a_path(fake_session, endpoint):
    for agent in (_agent(), LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s")):
        fake_session.queue(FakeResponse(200, {"access_token": "at-1", "expires_in": 3600}))
        with pytest.raises(LumoAuthValidationError):
            agent.api_request("GET", endpoint)
        assert not any("evil" in url for _m, url, _k in fake_session.calls)


def test_api_request_to_lumoauth_carries_the_key(fake_session):
    agent = _agent()
    fake_session.queue(FakeResponse(200, {}), FakeResponse(200, {}))
    agent.api_request("GET", f"/orgs/{ORG}/api/v1/agents/me")
    agent.api_request("GET", f"{API}/agents/me")
    for _m, url, kwargs in fake_session.calls:
        assert url == f"{API}/agents/me" and kwargs["headers"]["Authorization"] == f"Bearer {KEY}"


def test_an_agent_with_a_token_calls_a_host_that_the_caller_lists(fake_session):
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s")
    fake_session.queue(FakeResponse(200, {"access_token": "at-1", "expires_in": 3600}), FakeResponse(200, {}))
    agent.api_request("GET", "https://api.acme.com/documents/123", allowed_origins=["https://api.acme.com"])
    assert fake_session.last[1] == "https://api.acme.com/documents/123"


# ── Agent CIBA with the key ──────────────────────────────────────────


def test_ciba_start_sends_the_key_as_a_bearer_credential(fake_session):
    agent = _agent()
    fake_session.queue(FakeResponse(200, START["answer"]))
    started = agent.start_user_authorization(**START["input"])
    method, url, kwargs = fake_session.last
    assert url == f"{API}/oauth/bc-authorize" and kwargs["headers"]["Authorization"] == f"Bearer {KEY}"
    assert not {"client_id", "client_secret"} & set(kwargs["data"])
    assert started.auth_req_id == START["answer"]["auth_req_id"] and len(fake_session.calls) == 1


def test_ciba_poll_form_with_the_key(fake_session):
    agent = _agent()
    fake_session.queue(FakeResponse(400, {"error": "authorization_pending"}), FakeResponse(200, TOKEN_ANSWER))
    assert isinstance(agent.poll_user_authorization(FORM["form"]["auth_req_id"]), UserAuthorizationPending)
    grant = agent.poll_user_authorization(FORM["form"]["auth_req_id"])
    assert isinstance(grant, UserAuthorization) and grant.access_token == TOKEN_ANSWER["access_token"]
    for method, url, kwargs in fake_session.calls:
        assert (method, url) == ("POST", f"{API}/oauth/token")
        assert kwargs["data"] == FORM["form"]
        assert FORM["authorization_header"] is None and "Authorization" not in kwargs["headers"]
        assert "DPoP" not in kwargs["headers"]


def test_ciba_denial_shows_no_key(fake_session):
    agent = _agent()
    fake_session.queue(FakeResponse(400, {"error": "access_denied"}))
    with pytest.raises(LumoAuthApprovalDeniedError) as raised:
        agent.poll_user_authorization("9d1c5f2e6b")
    assert KEY not in str(raised.value) + repr(raised.value)


# ── The other agent calls ────────────────────────────────────────────


def test_approvals_receipts_and_usage_use_the_key(fake_session):
    agent = _agent(report_usage_automatically=True)
    fake_session.queue(
        FakeResponse(201, {"approval_token": "tok_1", "status": "pending"}),
        FakeResponse(200, {"status": "approved"}),
        FakeResponse(200, {"redeemed": True, "use": 1}),
        FakeResponse(200, {"recorded": 1}),
        FakeResponse(200, {"recorded": True, "budget": {}}),
    )
    approval = require_approval(agent, task_id="t", reason="r", sleep=lambda _s: None)
    assert approval.redemption.use == 1
    agent.report_tool_calls([{"tool": "t", "decision": "approved"}])
    agent.track_usage(10)
    agent.flush_usage()
    assert len(fake_session.calls) == 5
    for _m, url, kwargs in fake_session.calls:
        assert url.startswith(API) and kwargs["headers"]["Authorization"] == f"Bearer {KEY}"
        assert "DPoP" not in kwargs["headers"]


# ── The key is never a token to exchange ─────────────────────────────

NEEDS = "a client secret, a private key or an enrollment"


def _exchange_calls(agent: LumoAuthAgent):
    from lumoauth import DelegationChain, JITContext

    return {
        "get_mcp_credential()": lambda: agent.get_mcp_credential("https://mcp.acme.com"),
        "get_mcp_token()": lambda: agent.get_mcp_token("https://mcp.acme.com"),
        "request_workload_grant()": lambda: agent.request_workload_grant("https://auth.tickets.example"),
        "request_transaction_token()": lambda: agent.request_transaction_token("USER_ACCESS_TOKEN"),
        "delegate_on_behalf_of()": lambda: JITContext(agent).delegate_on_behalf_of("USER_ACCESS_TOKEN"),
        "DelegationChain.exchange()": lambda: DelegationChain(agent).exchange("session-1"),
        "DelegationChain.delegate_to_sub_agent()": lambda: DelegationChain(agent).delegate_to_sub_agent(
            "session-1", "SUB_AGENT_TOKEN"
        ),
    }


@pytest.mark.parametrize("call", sorted(_exchange_calls(_agent())))
def test_a_token_exchange_of_an_api_key_agent_raises_before_any_request(fake_session, call):
    with pytest.raises(LumoAuthConfigError) as raised:
        _exchange_calls(_agent())[call]()
    text = str(raised.value)
    assert call in text and NEEDS in text and KEY not in text
    assert fake_session.calls == []


def test_the_same_calls_still_work_for_an_agent_with_a_secret(fake_session):
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s")
    fake_session.queue(
        FakeResponse(200, {"access_token": "at-1", "expires_in": 3600}),
        FakeResponse(200, {"access_token": "mcp-token", "token_type": "Bearer", "expires_in": 300}),
    )
    assert agent.get_mcp_credential("https://mcp.acme.com").access_token == "mcp-token"
    assert fake_session.last[2]["data"]["subject_token"] == "at-1"


# ── Second line of defence: the HTTP layer ───────────────────────────


@pytest.mark.parametrize("member", ["subject_token", "actor_token", "assertion"])
def test_the_http_layer_refuses_the_key_as_a_token_to_exchange(fake_session, member):
    agent = _agent()
    form = {"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange", member: KEY}
    with pytest.raises(LumoAuthConfigError) as raised:
        agent._client._http.call("oauth.token", data=form, auth=False)
    assert member in str(raised.value) and KEY not in str(raised.value)
    assert fake_session.calls == []


def test_the_namespaces_of_the_agent_cannot_exchange_the_key(fake_session):
    agent = _agent()
    calls = [
        lambda: agent.mcp.exchange("https://mcp.acme.com"),
        lambda: agent._client.auth.token_exchange(KEY),
        lambda: agent._client.auth.token_exchange("USER_TOKEN", actor_token=KEY),
        lambda: agent._client.auth.request_workload_grant(KEY, "https://auth.tickets.example"),
        lambda: agent._client.auth.redeem_workload_grant(KEY, "https://api.tickets.example"),
    ]
    for call in calls:
        with pytest.raises(LumoAuthConfigError) as raised:
            call()
        assert KEY not in str(raised.value)
    assert fake_session.calls == []


@pytest.mark.parametrize(
    "headers, data",
    [
        ({"Authorization": f"Bearer {KEY}"}, None),
        ({"authorization": f"DPoP {KEY}"}, None),
        ({"X-API-Key": KEY}, None),
        ({"x-api-key": KEY}, None),
        ({}, {"grant_type": "x", "client_id": KEY}),
        ({"Authorization": "Basic YWdrXzNmMGM5YTpzZWNyZXQ="}, None),  # agk_3f0c9a:secret
    ],
    ids=["bearer", "dpop scheme", "api key header", "lower-case header", "form", "basic"],
)
@pytest.mark.parametrize(
    "url",
    ["https://api.acme.com/x", "http://app.lumoauth.dev/x", "https://app.lumoauth.dev:8443/x", "https://app.lumoauth.dev@evil.example/x"],
)
def test_the_http_layer_sends_no_key_to_another_origin(fake_session, headers, data, url):
    http = _agent()._client._http
    with pytest.raises(LumoAuthConfigError) as raised:
        http.request("POST", url, headers=headers, data=data, auth=False)
    assert KEY not in str(raised.value) and fake_session.calls == []


def test_the_token_of_the_agent_is_not_added_for_another_origin(fake_session):
    # auth=True adds the agent's credential: the key. The request is refused.
    http = _agent()._client._http
    with pytest.raises(LumoAuthConfigError):
        http.request("GET", "https://api.acme.com/documents/1")
    assert fake_session.calls == []


def test_the_jit_context_does_not_send_the_key_to_another_host(fake_session):
    from lumoauth import JITContext

    jit = JITContext(_agent())
    fake_session.queue(FakeResponse(200, {"task_id": "task_1"}))
    assert jit.create_task(name="n", task_type="analysis") == "task_1"   # a JIT route: the key as bearer
    assert fake_session.last[2]["headers"]["Authorization"] == f"Bearer {KEY}"
    before = len(fake_session.calls)
    with pytest.raises(LumoAuthConfigError):
        jit.call_with_escalation("GET", "https://api.acme.com/documents/1", justification="j")
    assert not any("acme.com" in url for _m, url, _k in fake_session.calls[before:])


def test_the_same_origin_with_its_default_port_is_lumoauth(fake_session):
    http = _agent()._client._http
    fake_session.queue(FakeResponse(200, {}))
    http.request("GET", "https://APP.lumoauth.dev:443/orgs/acme/api/v1/agents/me", headers={"Authorization": f"Bearer {KEY}"})
    assert len(fake_session.calls) == 1


def test_a_request_without_a_key_to_another_origin_is_not_affected(fake_session):
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s")
    fake_session.queue(FakeResponse(200, {"access_token": "at-1", "expires_in": 3600}), FakeResponse(200, {}))
    agent.api_request(
        "POST",
        "https://api.acme.com/search",
        data={"query": "agk_ is only a word here"},
        allowed_origins=["https://api.acme.com"],
    )
    assert fake_session.last[1] == "https://api.acme.com/search"


# ── sdk-contract/vectors/agent-api-key.json ──────────────────────────

RULES = load_vector("agent-api-key.json")


@pytest.mark.parametrize("case", RULES["cases"], ids=lambda c: repr(c["key"]))
def test_key_format_cases(case):
    if case["valid"]:
        assert _agent(api_key=case["key"]).authentication == "api_key"
        return
    with pytest.raises(LumoAuthConfigError) as raised:
        _agent(api_key=case["key"])
    if case["key"] != "agk_":  # the message names the prefix
        assert case["key"] not in str(raised.value)


@pytest.mark.parametrize("value", ["agk_", "agk_caf\u00e9", "agk_tab\there", "agk_\x7f", "AGK_upper_prefix"])
def test_the_key_is_agk_and_visible_ascii(value):
    with pytest.raises(LumoAuthConfigError):
        _agent(api_key=value)


def test_no_public_member_of_the_agent_returns_the_key(fake_session):
    agent = _agent()
    agent.authenticate()
    agent.ensure_authenticated()
    public = [name for name in dir(agent) if not name.startswith("_")]
    assert "access_token" in public
    for name in public:
        try:
            value = getattr(agent, name)
        except Exception:  # noqa: BLE001 - a property may raise
            continue
        if not callable(value):
            assert KEY not in repr(value), f"agent.{name} holds the key"
    assert agent.access_token is None
    assert fake_session.calls == []


def test_calls_that_would_return_the_key_as_a_token_raise(fake_session):
    agent = _agent()
    for call in (
        lambda: agent.dpop_headers("GET", "https://api.acme.com/x"),
        lambda: agent._auth_headers(),
    ):
        with pytest.raises(LumoAuthConfigError) as raised:
            call()
        text = str(raised.value)
        assert KEY not in text and "no access token" in text and "ask()" in text
    assert fake_session.calls == []


def test_the_agent_has_no_serialized_form(fake_session):
    import copy
    import json
    import pickle

    for agent in (_agent(), LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s3cret-value")):
        for dump in (pickle.dumps, json.dumps, copy.deepcopy):
            with pytest.raises(TypeError) as raised:
                dump(agent)
            assert KEY not in str(raised.value) and "s3cret-value" not in str(raised.value)
        # A shallow copy in the process still works, and it is the same agent.
        assert copy.copy(agent).authentication == agent.authentication
    assert KEY not in repr(_agent()) + str(_agent())


def test_the_calls_that_work_with_a_key(fake_session):
    """The `work` list of the vector, call by call: each sends the key as a bearer to LumoAuth."""
    from lumoauth import JITContext

    agent = _agent()
    answers = {
        "ask": ({"allowed": True}, lambda: agent.ask("invoices:read")),
        "isAllowed": ({"allowed": True}, lambda: agent.is_allowed("invoices:read")),
        "capabilities": ({"capabilities": ["invoices:read"]}, lambda: agent.get_agent_info()),
        "budget": ({"budget": {}}, lambda: agent.get_budget_status()),
        "approvals.create": (
            {"approval_token": "tok_1", "status": "pending"},
            lambda: agent.approvals.create(task_id="t", reason="r"),
        ),
        "approvals.status": ({"status": "pending"}, lambda: agent.approvals.get_status("tok_1")),
        "approvals.redeem": ({"redeemed": True, "use": 1}, lambda: agent.approvals.redeem("tok_1")),
        "reportToolCalls": ({"recorded": 1}, lambda: agent.report_tool_calls([{"tool": "t", "decision": "allowed"}])),
        "reportUsage": ({"recorded": True}, lambda: agent.report_usage(tokens=10)),
        "jit.createTask": ({"task_id": "task_1"}, lambda: JITContext(agent).create_task(name="n")),
        "jit.request": (
            {"request_id": "req_1", "status": "pending"},
            lambda: agent.jit.request("task_1", {"type": "refunds"}),
        ),
        "jit.redeem with grant_id": ({"redeemed": True, "use": 1}, lambda: agent.jit.redeem(grant_id="g1")),
    }
    listed = [name for name in RULES["calls"]["work"] if name != "agent CIBA start and poll"]
    assert sorted(listed) == sorted(answers), "every call of the vector has a line in this test"
    for name in listed:
        body, call = answers[name]
        fake_session.calls.clear()
        agent._agent_info = None  # the budget is read from the agent info, which is kept
        fake_session.queue(FakeResponse(200, body))
        call()
        assert len(fake_session.calls) == 1, name
        _method, url, kwargs = fake_session.last
        assert url.startswith(BASE + "/"), name
        assert kwargs["headers"]["Authorization"] == f"Bearer {KEY}", name
        assert "DPoP" not in kwargs["headers"], name
    # The agent CIBA start and poll are covered by the tests above.
