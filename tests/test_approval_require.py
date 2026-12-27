"""``approvals.require`` returns only an approval; every yes/no helper fails closed.

The cases come from ``sdk-contract/vectors/approval-require.json``. The module
is skipped when the contract is not checked out next to ``sdk-python``
(``LUMO_SDK_CONTRACT`` overrides).
"""

from __future__ import annotations

import inspect
from typing import Any, Callable, Dict, List

import pytest

from conftest import FakeResponse, FakeSession, load_vector, redeemed, transport_error
from lumoauth import (
    ApprovalResult,
    call_digest,
    JITContext,
    LumoAuth,
    LumoAuthAgent,
    errors,
    request_approval_and_wait,
    require_approval,
    require_capability,
)
from lumoauth.errors import (
    LumoAuthApiError,
    LumoAuthApprovalDeniedError,
    LumoAuthApprovalTimeoutError,
    LumoAuthAuthenticationError,
    LumoAuthNetworkError,
    LumoAuthValidationError,
)

VECTOR = load_vector("approval-require.json")

BASE = "https://app.lumoauth.dev"
ORG = "acme"
CREATE_URL = f"{BASE}/orgs/{ORG}/api/v1/agents/me/approvals"
INTERVAL = 1.5


class Clock:
    """A clock that only the fake sleep moves."""

    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def _queue_case(session: FakeSession, case: Dict[str, Any], redeem: bool = False) -> None:
    """Queue the answers of a case. ``redeem`` adds the redemption that ``require`` makes after an approval."""
    session.queue(FakeResponse(case["create"]["status"], case["create"]["body"]))
    for poll in case["polls"]:
        if poll.get("transport_error"):
            session.queue(transport_error())
        else:
            session.queue(FakeResponse(poll["status"], poll["body"]))
    if redeem and case["polls"] and case["polls"][-1].get("body", {}).get("status") == "approved":
        session.queue(redeemed())


def _arguments(case: Dict[str, Any], clock: Clock) -> Dict[str, Any]:
    # The wait ends right after the listed polls when the case says so.
    timeout = INTERVAL * len(case["polls"]) if case.get("wait_ends") else 90.0
    return dict(
        task_id="wire-0",
        reason="Wire $4,500",
        on_behalf_of="ada@acme.com",
        impact="high",
        poll_interval_s=INTERVAL,
        timeout_s=timeout,
        sleep=clock.sleep,
        clock=clock,
    )


def _client() -> LumoAuth:
    return LumoAuth(base_url=BASE, org_id=ORG, token_provider=lambda: "at-agent")


def _agent(session: FakeSession) -> LumoAuthAgent:
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s")
    session.queue(FakeResponse(200, {"access_token": "at-agent", "expires_in": 3600}))
    agent.authenticate()
    session.calls.clear()
    return agent


def _check(
    case: Dict[str, Any], expected: Dict[str, Any], call: Callable[[], ApprovalResult], session: FakeSession,
    redeemed_by_require: bool = False,
) -> None:
    if "raises" in expected:
        with pytest.raises(getattr(errors, expected["raises"])) as caught:
            call()
        if "reason" in expected:
            assert caught.value.reason == expected["reason"]
        # A more general class would also pass isinstance: the exact class matters.
        if expected["raises"] in ("LumoAuthApprovalDeniedError", "LumoAuthApprovalTimeoutError", "LumoAuthValidationError"):
            assert type(caught.value).__name__ == expected["raises"]
    else:
        result = call()
        want = expected["returns"]
        assert result.status == want["status"]
        if "token" in want:
            assert result.token == want["token"]
        if "task_id" in want:
            assert result.task_id == want["task_id"]
        if "approved" in want:
            assert result.approved is want["approved"]
    # One create call, and never more status calls than the case lists.
    assert session.calls[0][1] == CREATE_URL
    redeems = [url for _m, url, _k in session.calls if url.endswith("/redeem")]
    assert len(session.calls) - len(redeems) <= 1 + len(case["polls"])
    if not case["polls"]:
        assert len(session.calls) == 1, "no status call without an approval token"
    # require redeems one use after an approval, and only then. requestAndWait never redeems.
    assert len(redeems) == (1 if redeemed_by_require and "returns" in expected else 0)
    if redeems:
        assert session.calls[-1][1] == redeems[0], "the redemption is the last call"


@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda c: c["name"])
def test_require(case, fake_session):
    clock = Clock()
    _queue_case(fake_session, case, redeem=True)
    client = _client()
    _check(case, case["require"], lambda: client.approvals.require(**_arguments(case, clock)), fake_session, True)


@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda c: c["name"])
def test_request_and_wait(case, fake_session):
    clock = Clock()
    _queue_case(fake_session, case)
    client = _client()
    _check(
        case,
        case["requestAndWait"],
        lambda: client.approvals.request_and_wait(**_arguments(case, clock)),
        fake_session,
    )


@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda c: c["name"])
def test_require_approval_function(case, fake_session):
    """The top-level function is the same call, made as the agent."""
    agent = _agent(fake_session)
    clock = Clock()
    _queue_case(fake_session, case, redeem=True)
    _check(case, case["require"], lambda: require_approval(agent, **_arguments(case, clock)), fake_session, True)


@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda c: c["name"])
def test_request_approval_and_wait_function(case, fake_session):
    agent = _agent(fake_session)
    clock = Clock()
    _queue_case(fake_session, case)
    _check(
        case,
        case["requestAndWait"],
        lambda: request_approval_and_wait(agent, **_arguments(case, clock)),
        fake_session,
    )


def test_require_returns_the_fields_of_the_approval(fake_session):
    case = next(c for c in VECTOR["cases"] if c["name"] == "approved")
    _queue_case(fake_session, case, redeem=True)
    clock = Clock()
    result = _client().approvals.require(**_arguments(case, clock))
    last = case["polls"][-1]["body"]
    assert result.approved is True
    assert (result.redemption.use, result.redemption.uses_remaining, result.uses_remaining) == (1, 0, 0)
    assert result.impact == last["impact"]
    assert result.responded_at == last["responded_at"]
    assert result.approved_by == last["approved_by"]


def test_the_errors_of_require_carry_the_last_result(fake_session):
    by_name = {c["name"]: c for c in VECTOR["cases"]}
    for name, error, status in (
        ("denied", LumoAuthApprovalDeniedError, "denied"),
        ("expired", LumoAuthApprovalTimeoutError, "expired"),
        ("wait_ends_while_pending", LumoAuthApprovalTimeoutError, "pending"),
        ("unknown_status", LumoAuthApprovalDeniedError, "APPROVED"),
        ("missing_status", LumoAuthApprovalDeniedError, ""),
    ):
        fake_session.calls.clear()
        _queue_case(fake_session, by_name[name])
        with pytest.raises(error) as caught:
            _client().approvals.require(**_arguments(by_name[name], Clock()))
        result = caught.value.result
        assert isinstance(result, ApprovalResult)
        assert result.status == status
        assert result.approved is False
        assert result.token == by_name[name]["create"]["body"]["approval_token"]


@pytest.mark.parametrize("expires_in, waited", [(None, 125), (300, 305), (30, 65)])
def test_the_default_wait_outlasts_the_request(expires_in, waited, fake_session):
    clock = Clock()
    fake_session.queue(FakeResponse(201, {"approval_token": "apt_x", "status": "pending"}))
    fake_session.queue(*[FakeResponse(200, {"status": "pending"}) for _ in range(waited)])
    result = _client().approvals.request_and_wait(
        task_id="t", reason="r", expires_in=expires_in, poll_interval_s=1, sleep=clock.sleep, clock=clock
    )
    assert result.status == "pending"
    assert clock.now == waited
    # The function of the agent has no default of its own.
    for function in (require_approval, request_approval_and_wait):
        assert inspect.signature(function).parameters["timeout_s"].default is None


def test_the_message_of_an_unknown_status_names_it(fake_session):
    case = next(c for c in VECTOR["cases"] if c["name"] == "cancelled_status")
    _queue_case(fake_session, case)
    with pytest.raises(LumoAuthApprovalDeniedError, match="cancelled"):
        _client().approvals.require(**_arguments(case, Clock()))


@pytest.mark.parametrize(
    "arguments",
    [
        {"task_id": ""},
        {"reason": ""},
        {"impact": "urgent"},
        {"impact": None},
    ],
)
def test_both_calls_validate_before_any_request(arguments, fake_session):
    base = dict(task_id="t", reason="r", on_behalf_of="ada@acme.com")
    base.update(arguments)
    client = _client()
    for call in (client.approvals.require, client.approvals.request_and_wait):
        with pytest.raises(LumoAuthValidationError):
            call(**base)
    assert fake_session.calls == []


def test_a_status_answer_that_is_not_an_object_is_refused(fake_session):
    fake_session.queue(
        FakeResponse(201, {"approval_token": "apt_x", "status": "pending"}),
        FakeResponse(200, ["approved"]),
    )
    clock = Clock()
    with pytest.raises(LumoAuthValidationError):
        _client().approvals.require(
            task_id="t", reason="r", on_behalf_of="u", sleep=clock.sleep, clock=clock
        )


def test_an_interrupted_wait_never_returns_a_result(fake_session):
    fake_session.queue(FakeResponse(201, {"approval_token": "apt_x", "status": "pending"}))

    def interrupted(_seconds: float) -> None:
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        _client().approvals.require(task_id="t", reason="r", on_behalf_of="u", sleep=interrupted)
    assert len(fake_session.calls) == 1


# ── Answers of a yes/no question ──────────────────────────────────────

ALLOWED_CASES: List[Dict[str, Any]] = VECTOR["allowed_answers"]["cases"]


def _case_id(case: Dict[str, Any]) -> str:
    if case.get("transport_error"):
        return "transport_error"
    return f"{case['status']}:{case['body']!r}"


def _queue_answer(session: FakeSession, case: Dict[str, Any]) -> None:
    if case.get("transport_error"):
        session.queue(transport_error())
    else:
        session.queue(FakeResponse(case["status"], case["body"]))


def _boolean_helpers(session: FakeSession) -> Dict[str, Callable[[], Any]]:
    client = _client()
    agent = _agent(session)
    return {
        "LumoAuthAgent.is_allowed": lambda: agent.is_allowed("invoices:read"),
        "agents.is_allowed": lambda: client.agents.is_allowed("invoices:read"),
        "permissions.check": lambda: client.permissions.check("invoices.read"),
        "permissions.check_any": lambda: client.permissions.check_any(["a", "b"]),
        "permissions.check_all": lambda: client.permissions.check_all(["a", "b"]),
        "zanzibar.check": lambda: client.zanzibar.check("document:1", "viewer", "user:1"),
        "abac.is_allowed": lambda: client.abac.is_allowed("document", "read", "1"),
        "agents.authorize_mcp_tool": lambda: client.agents.authorize_mcp_tool(
            "mcp_0123456789abcdef01234567", "search"
        ).allowed,
        "mcp.authorize_tool": lambda: client.mcp.authorize_tool(
            "mcp_0123456789abcdef01234567", "agent", "agt_1", "search"
        ).allowed,
    }


HELPER_NAMES = [
    "LumoAuthAgent.is_allowed",
    "agents.is_allowed",
    "permissions.check",
    "permissions.check_any",
    "permissions.check_all",
    "zanzibar.check",
    "abac.is_allowed",
    "agents.authorize_mcp_tool",
    "mcp.authorize_tool",
]


@pytest.mark.parametrize("helper", HELPER_NAMES)
@pytest.mark.parametrize("case", ALLOWED_CASES, ids=_case_id)
def test_a_boolean_helper_is_true_only_for_the_boolean_true(case, helper, fake_session):
    call = _boolean_helpers(fake_session)[helper]
    _queue_answer(fake_session, case)
    if case["helper"] == "raise":
        expected = LumoAuthNetworkError if case.get("transport_error") else LumoAuthApiError
        with pytest.raises(expected):
            call()
        return
    if helper.endswith("authorize_tool") or helper.endswith("authorize_mcp_tool"):
        if not isinstance(case["body"], dict):
            # These two calls return a decision object: a body that is not an
            # object is an unreadable answer, and it is refused.
            with pytest.raises(LumoAuthValidationError):
                call()
            return
    answer = call()
    assert answer is case["helper"], f"{helper} read {case['body']!r} as {answer!r}"


# ── Helpers that used to return False ─────────────────────────────────


def test_authenticate_raises_when_the_sign_in_fails(fake_session):
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="wrong")
    fake_session.queue(FakeResponse(401, {"error": "invalid_client"}))
    with pytest.raises(LumoAuthAuthenticationError):
        agent.authenticate()
    assert agent.access_token is None


def test_no_request_of_the_agent_goes_out_without_a_token(fake_session):
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="wrong")
    fake_session.queue(FakeResponse(401, {"error": "invalid_client"}))
    with pytest.raises(LumoAuthAuthenticationError):
        agent.is_allowed("invoices:read")
    # Only the token request was sent: the Ask call never left.
    assert [url for _m, url, _k in fake_session.calls] == [f"{BASE}/orgs/{ORG}/api/v1/oauth/token"]


def test_a_token_answer_without_a_token_is_refused(fake_session):
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s")
    fake_session.queue(FakeResponse(200, {"token_type": "Bearer"}))
    with pytest.raises(LumoAuthValidationError):
        agent.authenticate()


def test_require_capability_runs_the_method_only_after_true(fake_session):
    ran: List[str] = []

    class Bot(LumoAuthAgent):
        @require_capability("invoices:send")
        def send(self) -> str:
            ran.append("send")
            return "sent"

    bot = Bot(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s")
    fake_session.queue(
        FakeResponse(200, {"access_token": "at", "expires_in": 3600}),
        FakeResponse(200, {"capabilities": ["invoices:read"]}),
    )
    with pytest.raises(PermissionError):
        bot.send()
    assert ran == []

    # A check that fails raises its own error, and the method does not run.
    failing = Bot(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s")
    fake_session.queue(
        FakeResponse(200, {"access_token": "at", "expires_in": 3600}),
        FakeResponse(500, {"error": "server_error"}),
    )
    with pytest.raises(LumoAuthApiError):
        failing.send()
    assert ran == []

    # A check that answers something else than True does not run it either.
    class Odd(Bot):
        def has_capability(self, capability: str) -> Any:  # type: ignore[override]
            return "yes"

    with pytest.raises(PermissionError):
        Odd(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s").send()
    assert ran == []


def test_budget_check_does_not_read_an_unreadable_budget_as_not_spent(fake_session):
    def agent_with(info: Any) -> LumoAuthAgent:
        agent = _agent(fake_session)
        fake_session.queue(FakeResponse(200, info))
        return agent

    assert agent_with({"budget_policy": {"exhausted": True}}).is_budget_exhausted() is True
    assert agent_with({"budget_policy": {"exhausted": False}}).is_budget_exhausted() is False
    assert agent_with({}).is_budget_exhausted() is False  # no budget policy
    assert agent_with({"budget_policy": {"tokens_used_today": 10, "max_tokens_per_day": 10}}).is_budget_exhausted() is True
    for unreadable in (
        {"budget_policy": {"exhausted": "false"}},
        {"budget_policy": {"exhausted": 0}},
        {"budget_policy": ["exhausted"]},
        {"budget_policy": {"tokens_used_today": "many", "max_tokens_per_day": 10}},
    ):
        with pytest.raises(LumoAuthValidationError):
            agent_with(unreadable).is_budget_exhausted()
    with pytest.raises(LumoAuthApiError):
        agent_with_error = _agent(fake_session)
        fake_session.queue(FakeResponse(500, {"error": "server_error"}))
        agent_with_error.is_budget_exhausted()


# ── JIT: no token for a request that was not approved ─────────────────


def _jit(session: FakeSession) -> JITContext:
    jit = JITContext(_agent(session))
    session.queue(FakeResponse(200, {"task_id": "task_1"}))
    jit.create_task(name="t")
    session.calls.clear()
    return jit


def test_jit_get_token_refuses_a_request_that_was_denied(fake_session):
    jit = _jit(fake_session)
    fake_session.queue(FakeResponse(200, {"request_id": "jit_1", "status": "denied"}))
    result = jit.request_permission({"type": "file_access", "actions": ["read"]})
    assert result["status"] == "denied"
    with pytest.raises(LumoAuthApprovalDeniedError, match="denied"):
        jit.get_token("jit_1")
    assert len(fake_session.calls) == 1, "no token request for a denied request"


def test_jit_get_token_refuses_an_answer_without_a_token(fake_session):
    jit = _jit(fake_session)
    fake_session.queue(FakeResponse(200, {"expires_in": 300}))
    with pytest.raises(LumoAuthValidationError):
        jit.get_token("jit_2")


def test_jit_request_without_a_status_is_refused(fake_session):
    jit = _jit(fake_session)
    fake_session.queue(FakeResponse(200, {"request_id": "jit_3"}))
    with pytest.raises(LumoAuthValidationError):
        jit.request_permission({"type": "file_access"})


def test_jit_escalation_sends_the_retry_only_after_an_approval(fake_session):
    import base64
    import json

    jit = _jit(fake_session)
    header = base64.b64encode(json.dumps({"type": "file_access", "actions": ["read"]}).encode()).decode()
    for status in ("denied", "pending", "APPROVED", "expired"):
        fake_session.calls.clear()
        fake_session.queue(
            FakeResponse(403, {"error": "forbidden"}, headers={"Insufficient-Authorization-Details": header}),
            FakeResponse(200, {"request_id": f"jit_{status}", "status": status, "status_url": "https://x/s"}),
        )
        answer = _escalate(jit)  # a pending request is not waited for in this test
        assert answer.status_code == 403, status
        urls = [url for _m, url, _k in fake_session.calls]
        assert not any(url.endswith("/token") for url in urls), "no token request"
        assert urls.count("https://api.example/x") == 1, "the call is not repeated"


def _escalate(jit: JITContext) -> Any:
    original = jit.request_permission

    def no_wait(details: Any, **kwargs: Any) -> Any:
        kwargs["wait_for_approval"] = False
        return original(details, **kwargs)

    jit.request_permission = no_wait  # type: ignore[method-assign]
    try:
        return jit.call_with_escalation(
            "GET",
            "https://api.example/x",
            allowed_origins=["https://api.example"],
            allowed_details=[{"type": "file_access", "actions": ["read"]}],
        )
    finally:
        jit.request_permission = original  # type: ignore[method-assign]


def test_jit_escalation_ignores_a_header_that_it_cannot_read(fake_session):
    jit = _jit(fake_session)
    fake_session.queue(
        FakeResponse(403, {"error": "forbidden"}, headers={"Insufficient-Authorization-Details": "%%%"})
    )
    answer = jit.call_with_escalation("GET", "https://api.example/x", allowed_origins=["https://api.example"])
    assert answer.status_code == 403
    assert len(fake_session.calls) == 1


def test_jit_delegation_raises_when_the_exchange_fails(fake_session):
    jit = _jit(fake_session)
    fake_session.queue(FakeResponse(400, {"error": "invalid_grant"}))
    with pytest.raises(LumoAuthApiError):
        jit.delegate_on_behalf_of("user-token")
    # The context still sends the agent's own token, and the caller saw the error.
    assert jit._delegated_token is None


# ── Device and CIBA polling ───────────────────────────────────────────


def test_a_poll_answer_without_a_token_is_not_a_sign_in(fake_session):
    client = LumoAuth(base_url=BASE, org_id=ORG, client_id="app", client_secret="s")
    fake_session.queue(FakeResponse(200, {"token_type": "Bearer"}))
    with pytest.raises(LumoAuthValidationError):
        client.auth.poll_device_token("device-code", interval=1, expires_in=60, sleep=lambda _s: None)
    fake_session.queue(FakeResponse(200, {"token_type": "Bearer"}))
    with pytest.raises(LumoAuthValidationError):
        client.auth.poll_backchannel_token("req-1", interval=1, expires_in=60, sleep=lambda _s: None)


# ── Owner approval, facts and the answer of the create step ──────────

CREATE_CASES = {case["name"]: case for case in VECTOR["create_cases"]}
REDEEM_CASES = VECTOR["redeem_cases"]


@pytest.mark.parametrize(
    "case", [case for case in VECTOR["create_cases"] if "body" in case], ids=lambda c: c["name"]
)
def test_create_cases_send_only_what_was_given(fake_session, case):
    answer = case.get("answer") or {"approval_token": "tok_1", "status": "pending"}
    fake_session.queue(FakeResponse(case.get("answer_status", 201), answer))
    created = _client().approvals.create(**case["input"])
    method, url, kwargs = fake_session.last
    assert (method, url) == ("POST", CREATE_URL)
    assert kwargs["json"] == case["body"]
    expected = case.get("result")
    if expected:
        assert created["approval_token"] == expected["token"]
        for member in ("delivery", "approval_url", "max_uses"):
            assert created[member] == expected[member]


def test_an_amount_stays_the_string_that_the_caller_wrote(fake_session):
    case = CREATE_CASES["facts and a longer wait"]
    fake_session.queue(FakeResponse(201, {"approval_token": "tok_1", "status": "pending"}))
    _client().approvals.create(**case["input"])
    sent = fake_session.last[2]["json"]["authorization_details"]
    assert sent["amount"] == "50.00" and isinstance(sent["amount"], str)


@pytest.mark.parametrize("call", ["create", "require", "request_and_wait"])
@pytest.mark.parametrize(
    "extra",
    [{"on_behalf_of": ""}, {"on_behalf_of": 7}, {"authorization_details": "refunds"},
     {"authorization_details": [{"type": "refunds"}]}, {"expires_in": 1.5}, {"expires_in": "300"}, {"expires_in": True}],
    ids=["empty on_behalf_of", "on_behalf_of number", "details text", "details list", "fraction", "text", "boolean"],
)
def test_bad_create_arguments_raise_before_any_request(fake_session, call, extra):
    assert CREATE_CASES["empty on_behalf_of"]["input"]["on_behalf_of"] == ""
    assert CREATE_CASES["authorization_details is not an object"]["input"]["authorization_details"] == "refunds"
    with pytest.raises(LumoAuthValidationError):
        getattr(_client().approvals, call)(task_id="t", reason="r", **extra)
    assert fake_session.calls == []


def _approve_owner_case(session: FakeSession, redeem: bool = True) -> Dict[str, Any]:
    case = CREATE_CASES["owner approval: no on_behalf_of"]
    session.queue(
        FakeResponse(case["answer_status"], case["answer"]),
        FakeResponse(200, {
            "status": "approved", "approval_token": "tok_1", "task_id": case["input"]["task_id"],
            "approved_by": {"user_id": "0195f3c2-0000-7000-8000-000000000001"},
            "max_uses": 1, "uses_remaining": 1, "redeemable_until": "2026-12-24T15:20:00+00:00",
        }),
    )
    if redeem:
        session.queue(redeemed())
    return case


@pytest.mark.parametrize("through", ["namespace", "function", "outcome function"])
def test_require_without_on_behalf_of_asks_the_owner(fake_session, through):
    clock = Clock()
    if through == "namespace":
        case = _approve_owner_case(fake_session)
        result = _client().approvals.require(**case["input"], sleep=clock.sleep, clock=clock)
    else:
        agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s")
        fake_session.queue(FakeResponse(200, {"access_token": "at-1", "expires_in": 3600}))
        agent.authenticate()
        case = _approve_owner_case(fake_session, redeem=through == "function")
        function = require_approval if through == "function" else request_approval_and_wait
        result = function(agent, **case["input"], sleep=clock.sleep, clock=clock)
    create_body = next(k["json"] for m, u, k in fake_session.calls if m == "POST" and u == CREATE_URL)
    assert create_body == case["body"] and "on_behalf_of" not in create_body
    expected = case["result"]
    assert result.approved and result.token == expected["token"]
    assert list(result.delivery) == expected["delivery"]
    assert result.approval_url == expected["approval_url"]
    assert result.max_uses == expected["max_uses"]
    # require redeemed the one use; request_approval_and_wait never redeems.
    redeemed_here = through != "outcome function"
    assert (result.redemption is not None) is redeemed_here
    assert result.uses_remaining == (0 if redeemed_here else 1)
    assert result.redeemable_until == "2026-12-24T15:20:00+00:00"
    # The approver's ID is the user's UUID, a string.
    assert result.approved_by == {"user_id": "0195f3c2-0000-7000-8000-000000000001"}


def test_the_result_carries_the_facts_that_lumoauth_stored(fake_session):
    case = CREATE_CASES["facts and a longer wait"]
    stored = dict(case["input"]["authorization_details"], max_uses=1)
    fake_session.queue(
        FakeResponse(201, {"approval_token": "tok_1", "status": "pending", "authorization_details": stored}),
        FakeResponse(200, {"status": "approved"}),
        redeemed(),
    )
    clock = Clock()
    result = _client().approvals.require(**case["input"], sleep=clock.sleep, clock=clock)
    assert fake_session.calls[0][2]["json"] == case["body"]
    assert result.authorization_details == stored
    # Without a call, the redemption states the amount of the caller's facts.
    assert fake_session.last[2]["json"] == {"amount": "50.00", "currency": "USD"}


# ── require with a call, and the redemption inside require ───────────

CALL_CASES = {case["name"]: case for case in VECTOR["call_cases"]}
REDEEM_URL = f"{CREATE_URL}/tok_1/redeem"


def _call_input(case: Dict[str, Any]) -> Dict[str, Any]:
    given = dict(case.get("input") or {"task_id": "t", "reason": "r"})
    call = given.get("call")
    if isinstance(call, dict) and "name_length" in call:
        given["call"] = {"name": "n" * call["name_length"], "arguments": call["arguments"]}
    return given


def _run_call_case(session: FakeSession, case: Dict[str, Any], function: Callable[..., ApprovalResult]) -> Any:
    clock = Clock()
    if "create_answer" in case:
        answer = case["create_answer"]
        session.queue(FakeResponse(answer["status"], answer["body"], headers=answer.get("headers")))
    else:
        session.queue(
            FakeResponse(201, {"approval_token": "tok_1", "status": "pending"}),
            FakeResponse(200, {"status": "approved", "approval_token": "tok_1"}),
        )
        if "redeem_answer" in case:
            session.queue(FakeResponse(case["redeem_answer"]["status"], case["redeem_answer"]["body"]))
        else:
            session.queue(redeemed(expires_at="2026-12-24T15:20:00+00:00"))
    return function(**_call_input(case), sleep=clock.sleep, clock=clock)


@pytest.mark.parametrize("through", ["namespace", "function"])
@pytest.mark.parametrize("case", VECTOR["call_cases"], ids=lambda c: c["name"])
def test_call_cases(fake_session, case, through):
    if through == "namespace":
        function = _client().approvals.require
    else:
        agent = _agent(fake_session)
        function = lambda **kwargs: require_approval(agent, **kwargs)  # noqa: E731
    given = _call_input(case)
    caller_details = given.get("authorization_details")
    before = dict(caller_details) if caller_details is not None else None

    if "raises" in case:
        with pytest.raises(getattr(errors, case["raises"])) as caught:
            _run_call_case(fake_session, case, function)
        assert type(caught.value).__name__ == case["raises"]
        if "requests" in case:
            assert len(fake_session.calls) == case["requests"], "the SDK does not repeat the request"
        if "code" in case:
            assert caught.value.code == case["code"]
        if "retry_after" in case:
            assert caught.value.retry_after == case["retry_after"]
            assert isinstance(caught.value, errors.LumoAuthRateLimitError)
            assert str(caught.value) == case["create_answer"]["body"]["error_description"]
        if "limit_id" in case:
            assert caught.value.limit["limit_id"] == case["limit_id"]
            assert caught.value.limit == case["create_answer"]["body"]["limit"]
        if case["raises"] == "LumoAuthTooManyPendingApprovalsError":
            body = case["create_answer"]["body"]
            assert (caught.value.scope, caught.value.max_pending, caught.value.pending) == (
                body["scope"], body["max_pending"], body["pending"],
            )
        if "redeem_answer" in case:
            # The redemption was refused: one redeem call, and no new approval.
            assert [u for _m, u, _k in fake_session.calls].count(REDEEM_URL) == 1
            assert [u for _m, u, _k in fake_session.calls].count(CREATE_URL) == 1
        return

    result = _run_call_case(fake_session, case, function)
    assert result.approved
    create = next(k["json"] for m, u, k in fake_session.calls if m == "POST" and u == CREATE_URL)
    if "create_body_authorization_details" in case:
        assert create.get("authorization_details") == case["create_body_authorization_details"]
    redeems = [k["json"] for _m, u, k in fake_session.calls if u == REDEEM_URL]
    if "redeem_requests" in case:
        assert len(redeems) == case["redeem_requests"]
        assert result.redemption is None
    else:
        assert redeems == [case["redeem_body"]], "one redemption, with these members only"
        assert (result.redemption.use, result.redemption.max_uses, result.redemption.uses_remaining) == (1, 1, 0)
        assert result.redemption.expires_at == "2026-12-24T15:20:00+00:00"
        assert result.uses_remaining == 0
    if "digest" in case:
        assert call_digest(given["call"]["name"], given["call"]["arguments"]) == case["digest"]
    # The caller's object is never changed.
    assert caller_details == before


def test_request_and_wait_binds_the_call_and_never_redeems(fake_session):
    case = CALL_CASES["a call and no authorization_details"]
    fake_session.queue(
        FakeResponse(201, {"approval_token": "tok_1", "status": "pending"}),
        FakeResponse(200, {"status": "approved"}),
    )
    clock = Clock()
    result = _client().approvals.request_and_wait(**case["input"], sleep=clock.sleep, clock=clock)
    assert result.approved and result.redemption is None
    assert fake_session.calls[0][2]["json"]["authorization_details"] == case["create_body_authorization_details"]
    assert not any(url.endswith("/redeem") for _m, url, _k in fake_session.calls)


def test_the_callers_own_digest_is_redeemed_when_it_is_the_digest_of_the_call(fake_session):
    case = CALL_CASES["a call and no authorization_details"]
    details = {"type": "mail", "call_sha256": case["digest"]}
    for call in (case["input"]["call"], None):
        fake_session.calls.clear()
        fake_session.queue(
            FakeResponse(201, {"approval_token": "tok_1", "status": "pending"}),
            FakeResponse(200, {"status": "approved"}),
            redeemed(),
        )
        clock = Clock()
        _client().approvals.require(
            task_id="t", reason="r", authorization_details=details, call=call, sleep=clock.sleep, clock=clock
        )
        assert fake_session.calls[0][2]["json"]["authorization_details"] == details
        assert fake_session.last[2]["json"] == {"call_sha256": case["digest"]}


@pytest.mark.parametrize(
    "call",
    [
        "send_email",
        ("send_email", {}),
        {"arguments": {}},
        {"name": "", "arguments": {}},
        {"name": 7, "arguments": {}},
        {"name": "send_email", "arguments": '{"to": "a"}'},
        {"name": "send_email", "arguments": ["a"]},
        {"name": "send_email", "args": {"to": "a"}},
        {"name": "send_email", "arguments": {"n": float("nan")}},
        {"name": "send_email", "arguments": {"when": object()}},
        {"name": "send_email", "arguments": {1: "a"}},
    ],
)
@pytest.mark.parametrize("method", ["require", "request_and_wait"])
def test_a_call_that_is_not_a_name_and_an_object_is_refused_before_any_request(fake_session, call, method):
    with pytest.raises(LumoAuthValidationError) as caught:
        getattr(_client().approvals, method)(task_id="t", reason="r", call=call)
    assert fake_session.calls == []
    assert "object at" not in str(caught.value)


def test_a_name_of_128_characters_is_accepted_and_no_name_is_cut(fake_session):
    name = "n" * 128
    fake_session.queue(
        FakeResponse(201, {"approval_token": "tok_1", "status": "pending"}),
        FakeResponse(200, {"status": "approved"}),
        redeemed(),
    )
    clock = Clock()
    _client().approvals.require(task_id="t", reason="r", call={"name": name}, sleep=clock.sleep, clock=clock)
    sent = fake_session.calls[0][2]["json"]["authorization_details"]
    assert sent == {"type": name, "call_sha256": call_digest(name, {})}


def test_authorization_details_that_is_not_an_object_is_refused_with_a_call(fake_session):
    with pytest.raises(LumoAuthValidationError):
        _client().approvals.require(task_id="t", reason="r", authorization_details="refunds", call={"name": "x"})
    assert fake_session.calls == []


def test_a_failed_redemption_inside_require_raises_and_is_not_repeated(fake_session):
    for answer, error in (
        (FakeResponse(200, {"redeemed": False}), LumoAuthApprovalDeniedError),
        (FakeResponse(201, {"redeemed": True}), LumoAuthApprovalDeniedError),
        (FakeResponse(503, {"redeemed": False, "error": "temporarily_unavailable"}), LumoAuthApiError),
        (transport_error(), LumoAuthNetworkError),
    ):
        fake_session.calls.clear()
        fake_session.queue(
            FakeResponse(201, {"approval_token": "tok_1", "status": "pending"}),
            FakeResponse(200, {"status": "approved"}),
            answer,
        )
        clock = Clock()
        with pytest.raises(error):
            _client().approvals.require(task_id="t", reason="r", sleep=clock.sleep, clock=clock)
        assert len(fake_session.calls) == 3, "create, status and one redemption"


def test_redeem_false_is_the_only_value_that_switches_the_redemption_off(fake_session):
    for value, redeems in ((False, 0), (None, 1), (0, 1), ("", 1), (True, 1)):
        fake_session.calls.clear()
        fake_session.queue(
            FakeResponse(201, {"approval_token": "tok_1", "status": "pending"}),
            FakeResponse(200, {"status": "approved"}),
        )
        if redeems:
            fake_session.queue(redeemed())
        clock = Clock()
        _client().approvals.require(task_id="t", reason="r", redeem=value, sleep=clock.sleep, clock=clock)
        assert sum(url.endswith("/redeem") for _m, url, _k in fake_session.calls) == redeems


def test_on_created_gets_the_create_answer_before_the_first_status_call(fake_session):
    case = _approve_owner_case(fake_session)
    seen: List[Any] = []

    def on_created(created: Dict[str, Any]) -> None:
        seen.append((created["approval_url"], len(fake_session.calls)))

    clock = Clock()
    _client().approvals.require(**case["input"], on_created=on_created, sleep=clock.sleep, clock=clock)
    assert seen == [(case["answer"]["approval_url"], 1)]
    with pytest.raises(LumoAuthValidationError):
        _client().approvals.require(task_id="t", reason="r", on_created="print")


def test_redeem_takes_the_call_and_sends_only_its_digest(fake_session):
    case = CALL_CASES["a call and no authorization_details"]
    fake_session.queue(redeemed())
    _client().approvals.redeem("tok_1", call=case["input"]["call"])
    assert fake_session.last[2]["json"] == {"call_sha256": case["digest"]}
    with pytest.raises(LumoAuthValidationError):
        _client().approvals.redeem("tok_1", call=case["input"]["call"], call_sha256="0" * 64)
    assert len(fake_session.calls) == 1


# ── Redeem ───────────────────────────────────────────────────────────


def _queue_redeem(session: FakeSession, case: Dict[str, Any]) -> None:
    if case.get("transport_error"):
        session.queue(transport_error())
    elif "answer_text" in case:
        session.queue(FakeResponse(case["answer_status"], text=case["answer_text"]))
    elif "answer_status" in case:
        session.queue(FakeResponse(case["answer_status"], case["answer"]))


@pytest.mark.parametrize("case", REDEEM_CASES, ids=lambda c: c["name"])
def test_redeem_cases(fake_session, case):
    approvals = _client().approvals
    _queue_redeem(fake_session, case)
    expected = case["result"]
    if isinstance(expected, dict):
        redemption = approvals.redeem(case["token"], **case["input"])
        method, url, kwargs = fake_session.last
        assert method == case["request"]["method"] and url.endswith(case["request"]["path_suffix"])
        assert kwargs["json"] == case["request"]["body"]
        for member, value in expected.items():
            assert getattr(redemption, member) == value
        for member in ("call_sha256", "amount", "currency"):
            assert getattr(redemption, member) == case["answer"].get(member)
        assert len(fake_session.calls) == 1
        return
    with pytest.raises(errors.LumoAuthError) as raised:
        approvals.redeem(case["token"], **case["input"])
    error = raised.value
    if "before any request" in expected:
        assert isinstance(error, LumoAuthValidationError) and fake_session.calls == []
        return
    # One request, also after 429 and 503: a second call would spend a second use.
    assert len(fake_session.calls) == 1
    if "LumoAuthNetworkError" in expected:
        assert isinstance(error, LumoAuthNetworkError)
    elif "LumoAuthApprovalDeniedError" in expected:
        assert isinstance(error, (LumoAuthApprovalDeniedError, LumoAuthValidationError))
        if "or LumoAuthValidationError" not in expected:
            assert isinstance(error, LumoAuthApprovalDeniedError)
    else:
        assert isinstance(error, LumoAuthApiError)
        assert error.status_code == case["answer_status"]
        if "error code" in expected:
            assert error.code == case["answer"]["error"]
        if "LumoAuthRateLimitError" in expected:
            assert isinstance(error, errors.LumoAuthRateLimitError)


@pytest.mark.parametrize(
    "arguments",
    [{"amount": 20}, {"amount": ""}, {"call_sha256": 5}, {"currency": ""}],
)
def test_redeem_refuses_a_value_that_is_not_a_non_empty_string(fake_session, arguments):
    with pytest.raises(LumoAuthValidationError):
        _client().approvals.redeem("tok_1", **arguments)
    assert fake_session.calls == []


def test_redeem_through_the_agent(fake_session):
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s")
    fake_session.queue(
        FakeResponse(200, {"access_token": "at-1", "expires_in": 3600}),
        FakeResponse(200, {"redeemed": True, "use": 1, "max_uses": 1, "uses_remaining": 0}),
    )
    redemption = agent.approvals.redeem("tok_1", amount="20.00", currency="USD")
    assert redemption.use == 1 and redemption.uses_remaining == 0
    method, url, kwargs = fake_session.last
    assert url == f"{CREATE_URL}/tok_1/redeem" and kwargs["headers"]["Authorization"] == "Bearer at-1"
