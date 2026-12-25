"""Tool-call receipts (``tool-call-receipts.json``) and the parent task of a JIT task."""

from __future__ import annotations

import datetime
import json
import re

import pytest

from conftest import FakeResponse, FakeSession, load_vector, transport_error
from lumoauth import (
    JITContext,
    LumoAuth,
    LumoAuthAgent,
    LumoAuthApiError,
    LumoAuthNetworkError,
    LumoAuthValidationError,
    ToolCallReceipt,
    arguments_sha256,
)
from lumoauth.receipts import canonical_arguments

VECTOR = load_vector("tool-call-receipts.json")
BASE = "https://app.lumoauth.dev"
ORG = "acme"
URL = f"{BASE}/orgs/{ORG}/api/v1/agents/me/tool-calls"


def _client(session: FakeSession) -> LumoAuth:
    return LumoAuth(base_url=BASE, org_id=ORG, token_provider=lambda: "agent-token")


def _agent(session: FakeSession) -> LumoAuthAgent:
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s")
    session.queue(FakeResponse(200, {"access_token": "at-1", "expires_in": 3600}))
    agent.authenticate()
    session.calls.clear()
    return agent


# ── The digest ───────────────────────────────────────────────────────


@pytest.mark.parametrize("case", VECTOR["digest_cases"], ids=lambda c: c["canonical"][:30])
def test_digest_cases(case):
    arguments = json.loads(case["arguments_json"]) if "arguments_json" in case else case["arguments"]
    assert canonical_arguments(arguments) == case["canonical"]
    assert arguments_sha256(arguments) == case["sha256"]


def test_absent_arguments_count_as_an_empty_object():
    assert arguments_sha256(None) == arguments_sha256({})


def _cycle():
    value: dict = {"a": 1}
    value["self"] = value
    return value


@pytest.mark.parametrize(
    "arguments",
    [
        float("nan"), {"x": float("inf")}, _cycle(), {"when": datetime.datetime(2026, 1, 1)}, {"o": object()},
        {1: "a"}, b"raw", {"s": "\ud800"}, {"n": 10**400}, {"set": {1, 2}},
    ],
    ids=["nan", "infinity", "cycle", "datetime", "object", "non-string-key", "bytes", "lone-surrogate", "huge", "set"],
)
def test_arguments_without_a_json_form_get_the_fixed_digest(arguments):
    assert arguments_sha256(arguments) == VECTOR["unserializable"]["sha256"]


# ── The request ──────────────────────────────────────────────────────


def test_body_case_with_mappings(fake_session):
    case = VECTOR["body_case"]
    fake_session.queue(FakeResponse(200, case["answer"]))
    assert _client(fake_session).agents.report_tool_calls(case["input"]) == case["result"]
    method, url, kwargs = fake_session.last
    assert (method, url) == ("POST", URL)
    assert kwargs["json"] == case["body"]
    assert "arguments" not in json.dumps(kwargs["json"]).replace("arguments_sha256", "")
    assert "Bug" not in json.dumps(kwargs["json"])


def test_body_case_with_receipts_through_the_agent(fake_session):
    case = VECTOR["body_case"]
    first, second = case["input"]
    receipts = [
        ToolCallReceipt.for_call(
            first["tool"],
            first["decision"],
            arguments=first["arguments"],
            server_id=first["server_id"],
            outcome=first["outcome"],
            duration_ms=first["duration_ms"],
            audit_id=first["audit_id"],
            occurred_at=first["occurred_at"],
        ),
        ToolCallReceipt(tool=second["tool"], decision=second["decision"], occurred_at=second["occurred_at"]),
    ]
    agent = _agent(fake_session)
    fake_session.queue(FakeResponse(200, case["answer"]))
    assert agent.report_tool_calls(receipts) == case["result"]
    assert fake_session.last[2]["json"] == case["body"]
    assert fake_session.last[2]["headers"]["Authorization"] == "Bearer at-1"


def test_a_receipt_has_no_member_for_arguments_or_results():
    names = set(ToolCallReceipt.__dataclass_fields__)
    assert names == set(VECTOR["fields"])
    assert not {"arguments", "result", "results", "output", "error", "error_message"} & names
    with pytest.raises(TypeError):
        ToolCallReceipt(tool="t", decision="allowed", arguments={"a": 1})  # type: ignore[call-arg]


@pytest.mark.parametrize("member", ["result", "output", "error_message", "prompt"])
def test_a_mapping_with_another_member_is_refused(fake_session, member):
    with pytest.raises(LumoAuthValidationError) as raised:
        _client(fake_session).agents.report_tool_calls([{"tool": "t", "decision": "allowed", member: "SECRET-VALUE"}])
    assert "SECRET-VALUE" not in str(raised.value)
    assert fake_session.calls == []


def test_occurred_at_defaults_to_the_creation_time_in_utc(fake_session):
    receipt = ToolCallReceipt(tool="t", decision="allowed")
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", receipt.occurred_at)
    sent = receipt.to_json()
    assert sent["occurred_at"] == receipt.occurred_at
    # A mapping without the member gets the time of the call.
    fake_session.queue(FakeResponse(200, {"recorded": 1}))
    _client(fake_session).agents.report_tool_calls([{"tool": "t", "decision": "allowed"}])
    assert fake_session.last[2]["json"]["calls"][0]["occurred_at"].endswith("Z")


def test_absent_members_are_not_sent_as_null(fake_session):
    fake_session.queue(FakeResponse(200, {"recorded": 1}))
    _client(fake_session).agents.report_tool_calls(
        [{"tool": "t", "decision": "allowed", "server_id": None, "audit_id": None, "occurred_at": "2026-12-24T10:00:00Z"}]
    )
    assert fake_session.last[2]["json"] == {
        "calls": [{"tool": "t", "decision": "allowed", "occurred_at": "2026-12-24T10:00:00Z"}]
    }


@pytest.mark.parametrize("decision", ["denied", "refused", "expired", "blocked"])
def test_a_call_that_did_not_run_gets_not_run(decision):
    assert ToolCallReceipt(tool="t", decision=decision).to_json()["outcome"] == "not_run"
    for outcome in ("succeeded", "failed"):
        with pytest.raises(LumoAuthValidationError):
            ToolCallReceipt(tool="t", decision=decision, outcome=outcome).to_json()


@pytest.mark.parametrize("decision", ["allowed", "approved"])
def test_a_call_that_ran_keeps_its_outcome(decision):
    assert "outcome" not in ToolCallReceipt(tool="t", decision=decision).to_json()
    assert ToolCallReceipt(tool="t", decision=decision, outcome="failed").to_json()["outcome"] == "failed"


@pytest.mark.parametrize("case", VECTOR["invalid_receipts"], ids=lambda c: c["why"])
def test_invalid_receipts_raise_before_any_request(fake_session, case):
    good = {"tool": "ok", "decision": "allowed"}
    with pytest.raises(LumoAuthValidationError):
        _client(fake_session).agents.report_tool_calls([good, case["receipt"]])
    assert fake_session.calls == []


@pytest.mark.parametrize(
    "receipt",
    [
        {"tool": "t" * 201, "decision": "allowed"},
        {"tool": "t", "decision": "allowed", "duration_ms": 86_400_001},
        {"tool": "t", "decision": "allowed", "duration_ms": 1.5},
        {"tool": "t", "decision": "allowed", "duration_ms": True},
        {"tool": "t", "decision": "allowed", "arguments_sha256": "g" * 64},
        {"tool": "t", "decision": "allowed", "arguments": {}, "arguments_sha256": "a" * 64},
        "not a receipt",
    ],
)
def test_more_invalid_receipts(fake_session, receipt):
    with pytest.raises(LumoAuthValidationError):
        _client(fake_session).agents.report_tool_calls([receipt])
    assert fake_session.calls == []


def test_an_empty_list_makes_no_request(fake_session):
    assert _client(fake_session).agents.report_tool_calls([]) == 0
    assert fake_session.calls == []


def test_chunking(fake_session):
    case = VECTOR["chunking"]
    receipts = [{"tool": f"tool_{i}", "decision": "allowed"} for i in range(case["receipts"])]
    fake_session.queue(*[FakeResponse(200, answer) for answer in case["answers"]])
    assert _client(fake_session).agents.report_tool_calls(receipts) == case["result"]
    sizes = [len(kwargs["json"]["calls"]) for _m, _u, kwargs in fake_session.calls]
    assert sizes == case["requests"]
    sent = [call["tool"] for _m, _u, kwargs in fake_session.calls for call in kwargs["json"]["calls"]]
    assert sent == [f"tool_{i}" for i in range(case["receipts"])]


def test_a_failed_report_raises_and_is_not_repeated(fake_session):
    client = _client(fake_session)
    fake_session.queue(FakeResponse(503, {"error": "unavailable"}))
    with pytest.raises(LumoAuthApiError):
        client.agents.report_tool_calls([{"tool": "t", "decision": "allowed"}])
    assert len(fake_session.calls) == 1
    fake_session.queue(transport_error())
    with pytest.raises(LumoAuthNetworkError):
        client.agents.report_tool_calls([{"tool": "t", "decision": "allowed"}])
    assert len(fake_session.calls) == 2


def test_an_answer_without_a_count_is_not_read_as_recorded(fake_session):
    fake_session.queue(FakeResponse(200, {"ok": True}))
    with pytest.raises(LumoAuthValidationError):
        _client(fake_session).agents.report_tool_calls([{"tool": "t", "decision": "allowed"}])


# ── parent_task_id on a JIT task ─────────────────────────────────────


def test_create_task_sends_the_parent_task(fake_session):
    client = _client(fake_session)
    fake_session.queue(FakeResponse(200, {"task_id": "task_child", "parent_task_id": "task_parent"}))
    answer = client.jit.create_task(name="summarize", parent_task_id="task_parent")
    assert fake_session.last[2]["json"] == {"name": "summarize", "parent_task_id": "task_parent"}
    assert answer["parent_task_id"] == "task_parent"


def test_create_task_without_a_parent_sends_no_member(fake_session):
    client = _client(fake_session)
    fake_session.queue(FakeResponse(200, {"task_id": "task_1"}))
    client.jit.create_task(name="summarize")
    assert "parent_task_id" not in fake_session.last[2]["json"]


def test_an_empty_parent_task_is_refused(fake_session):
    with pytest.raises(LumoAuthValidationError):
        _client(fake_session).jit.create_task(name="x", parent_task_id=" ")
    assert fake_session.calls == []


def test_the_jit_context_keeps_the_parent_task(fake_session):
    agent = _agent(fake_session)
    jit = JITContext(agent)
    fake_session.queue(FakeResponse(200, {"task_id": "task_child", "parent_task_id": "task_parent"}))
    assert jit.create_task(name="summarize", task_type="analysis", parent_task_id="task_parent") == "task_child"
    assert fake_session.last[2]["json"]["parent_task_id"] == "task_parent"
    assert jit.parent_task_id == "task_parent"
    fake_session.queue(FakeResponse(200, {"task_id": "task_other"}))
    jit.create_task(name="other", task_type="analysis")
    assert jit.parent_task_id is None


def test_the_agent_signs_in_first_and_checks_the_receipts_before_that(fake_session):
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s")
    with pytest.raises(LumoAuthValidationError):
        agent.report_tool_calls([{"tool": "", "decision": "allowed"}])
    assert agent.report_tool_calls([]) == 0
    assert fake_session.calls == []
    fake_session.queue(
        FakeResponse(200, {"access_token": "at-1", "expires_in": 3600}),
        FakeResponse(200, {"recorded": 1}),
    )
    assert agent.report_tool_calls([{"tool": "t", "decision": "allowed"}]) == 1
    assert [url.rsplit("/", 1)[-1] for _m, url, _k in fake_session.calls] == ["token", "tool-calls"]


# ── Numbers and strings as ECMAScript writes them ────────────────────


@pytest.mark.parametrize(
    "value, text",
    [
        (0, "0"), (-0.0, "0"), (1, "1"), (-7, "-7"), (1.0, "1"), (1.5, "1.5"), (-0.25, "-0.25"),
        (100.0, "100"), (1e21, "1e+21"), (1e20, "100000000000000000000"), (123456789012345680000.0, "123456789012345680000"),
        (1e-6, "0.000001"), (1e-7, "1e-7"), (1.5e-7, "1.5e-7"), (0.1 + 0.2, "0.30000000000000004"),
        (2**53, "9007199254740992"), (2**53 + 2, "9007199254740994"), (10**21, "1e+21"), (5e-324, "5e-324"),
        (1.7976931348623157e308, "1.7976931348623157e+308"), (True, "true"), (False, "false"), (None, "{}"),
    ],
)
def test_numbers_are_written_as_ecmascript_writes_them(value, text):
    if value is None:
        assert canonical_arguments(value) == text
    else:
        assert canonical_arguments([value]) == f"[{text}]"


def test_strings_and_keys_are_written_as_json_stringify_writes_them():
    assert canonical_arguments({"b": "\x1f\n\"\\", "a": "caf\u00e9 \U0001f600"}) == (
        '{"a":"caf\u00e9 \U0001f600","b":"\\u001f\\n\\"\\\\"}'
    )
    # Keys sort by UTF-16 code unit: U+FF5E sorts after the surrogates of U+1F600.
    assert canonical_arguments({"\uff5e": 1, "\U0001f600": 2, "a": 3}) == '{"a":3,"\U0001f600":2,"\uff5e":1}'
    assert canonical_arguments({"t": (1, 2)}) == '{"t":[1,2]}'


def test_a_shared_value_that_is_not_a_cycle_has_a_json_form():
    shared = {"x": 1}
    assert canonical_arguments({"a": shared, "b": shared}) == '{"a":{"x":1},"b":{"x":1}}'


def test_the_receipts_module_does_not_need_another_package_part():
    import lumoauth.receipts as module

    assert "guard" not in open(module.__file__, encoding="utf-8").read()


# ── The members that link a receipt to a decision, a task and a trace ─


def test_linked_case(fake_session):
    case = VECTOR["linked_case"]
    fake_session.queue(FakeResponse(200, {"recorded": 1}))
    assert _client(fake_session).agents.report_tool_calls(case["input"]) == 1
    assert fake_session.last[2]["json"] == case["body"]
    given = dict(case["input"][0])
    receipt = ToolCallReceipt(**given)
    assert receipt.to_json() == case["body"]["calls"][0]


def test_a_receipt_has_the_twelve_fields_of_the_contract():
    assert len(VECTOR["fields"]) == 12
    assert set(ToolCallReceipt.__dataclass_fields__) == set(VECTOR["fields"])


@pytest.mark.parametrize(
    "member, value",
    [
        ("audit_id", "9F2C4E6A8B0D1F35"), ("audit_id", "9f2c4e6a8b0d1f3"), ("audit_id", 5),
        ("action_id", "act_0123456789ABCDEF01234567"), ("action_id", "0123456789abcdef01234567"),
        ("task_id", ""), ("task_id", "t" * 101), ("task_id", "caf\u00e9"),
        ("traceparent", "not-a-traceparent"), ("traceparent", 7),
        ("error_code", ""), ("error_code", "e" * 65), ("error_code", "E_FAIL\n"),
    ],
)
def test_the_formats_are_checked_before_any_request(fake_session, member, value):
    with pytest.raises(LumoAuthValidationError) as raised:
        _client(fake_session).agents.report_tool_calls([{"tool": "t", "decision": "allowed", member: value}])
    assert member in str(raised.value)
    assert fake_session.calls == []


def test_an_invalid_value_is_not_repeated_in_the_error():
    with pytest.raises(LumoAuthValidationError) as raised:
        ToolCallReceipt(tool="t", decision="allowed", error_code="it failed: card 4111111111111111").to_json()
    assert "4111" not in str(raised.value) and "it failed" not in str(raised.value)


def test_good_values_of_the_five_formats():
    sent = ToolCallReceipt(
        tool="t", decision="allowed", audit_id="9f2c4e6a8b0d1f35", action_id="act_" + "0a" * 12,
        task_id="task:1.a-b_c", error_code="E_TIMEOUT.upstream:504",
        traceparent="00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
    ).to_json()
    assert sent["task_id"] == "task:1.a-b_c" and sent["error_code"] == "E_TIMEOUT.upstream:504"
    # A traceparent is sent in lower case, as the SDK sends the header.
    assert sent["traceparent"] == "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
