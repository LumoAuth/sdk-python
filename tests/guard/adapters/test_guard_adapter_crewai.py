"""The Guard with CrewAI: a scripted model calls tools through a real ``Crew.kickoff``. No network."""

from __future__ import annotations

import asyncio
import atexit
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
from typing import Any

import pytest

# CrewAI sends telemetry and checks for a new version unless these are set. Set them before the import.
for _name in ("CREWAI_DISABLE_TELEMETRY", "CREWAI_DISABLE_TRACKING", "OTEL_SDK_DISABLED",
              "CREWAI_DISABLE_VERSION_CHECK", "CREWAI_TESTING"):
    os.environ.setdefault(_name, "true")
os.environ.setdefault("CREWAI_TRACING_ENABLED", "false")

# CrewAI writes a key file under the home folder when it is imported, and lock files in the temporary folder
# when a crew runs. Give the import a scratch home; each test gets its own folders (see ``_isolated``).
_SCRATCH = tempfile.mkdtemp(prefix="lumoauth-guard-crewai-")
atexit.register(shutil.rmtree, _SCRATCH, ignore_errors=True)
_HOME = ("HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_CONFIG_HOME")
_saved = {name: os.environ.get(name) for name in _HOME}
_saved_tempdir = tempfile.tempdir
os.environ.update({name: _SCRATCH for name in _HOME})
tempfile.tempdir = _SCRATCH
try:
    crewai = pytest.importorskip("crewai")

    from crewai import Agent, Crew, Task  # noqa: E402
    from crewai.execution import get_execution_uuid  # noqa: E402
    from crewai.hooks import (  # noqa: E402
        clear_all_tool_call_hooks,
        get_after_tool_call_hooks,
        get_before_tool_call_hooks,
        register_before_tool_call_hook,
    )
    from crewai.llms.base_llm import BaseLLM  # noqa: E402
    from crewai.tools import BaseTool, tool  # noqa: E402
    from crewai.tools.mcp_native_tool import MCPNativeTool  # noqa: E402
    from crewai.tools.structured_tool import CrewStructuredTool  # noqa: E402
    from crewai.tools.tool_failure import ToolFailure  # noqa: E402
finally:
    tempfile.tempdir = _saved_tempdir
    for _name, _value in _saved.items():
        if _value is None:
            os.environ.pop(_name, None)
        else:
            os.environ[_name] = _value

from pydantic import create_model  # noqa: E402

from lumoauth.guard import Guard, adapters  # noqa: E402
from lumoauth.guard.adapters import crewai as adapter  # noqa: E402
from lumoauth.guard.testing import FakeBackend, FakeClock, RecordingApprover  # noqa: E402

try:
    adapter._require()
except RuntimeError:
    pytest.skip(f"the adapter needs CrewAI {adapter.MINIMUM_VERSION} or later", allow_module_level=True)

CALLS: list = []
SEEN: list = []
NETWORK: list = []
HOOKS: list = []
RUNS: list = []
STOPPED = "LumoAuth Guard stopped this call."


# ── A model that answers from a script ──────────────────────────────────────

class Scripted(BaseLLM):
    """Each step is a list of ``(tool, arguments)`` or the text of the final answer.

    ``native`` chooses how CrewAI runs tools: native tool calls, or the text
    form (``Action:`` / ``Action Input:``) for a model without tool calling.
    """

    steps: list[Any] = []
    native: bool = True
    position: int = 0

    def supports_function_calling(self) -> bool:
        return self.native

    def call(self, messages, tools=None, callbacks=None, available_functions=None, from_task=None,
             from_agent=None, response_model=None):
        SEEN.append(messages)
        step = self.steps[self.position] if self.position < len(self.steps) else "done"
        object.__setattr__(self, "position", self.position + 1)
        if isinstance(step, str):
            return step if self.native else f"Thought: I now know the final answer\nFinal Answer: {step}"
        if self.native:
            return [
                {"id": f"call_{self.position}_{index}", "type": "function",
                 "function": {"name": name, "arguments": json.dumps(arguments)}}
                for index, (name, arguments) in enumerate(step)
            ]
        name, arguments = step[0]
        return f"Thought: I need a tool\nAction: {name}\nAction Input: {json.dumps(arguments)}"


# ── Tools ───────────────────────────────────────────────────────────────────

@tool("get_weather")
def get_weather(city: str) -> str:
    """Get the weather for a city."""
    CALLS.append(("get_weather", city))
    RUNS.append(get_execution_uuid())
    return f"sunny in {city}"


@tool("send_email")
def send_email(to: str, subject: str = "hi") -> str:
    """Send an email."""
    CALLS.append(("send_email", to, subject))
    return f"sent to {to}"


@tool("get_status")
async def get_status(service: str) -> str:
    """Get the status of a service."""
    CALLS.append(("get_status", service))
    return f"{service} is up"


@tool("send_batch")
def send_batch(recipients: list[str]) -> str:
    """Send one email to many people."""
    CALLS.append(("send_batch", list(recipients)))
    return "sent"


@tool("get_record")
def get_record(id: str) -> str:
    """Get a record."""
    CALLS.append(("get_record", id))
    raise ValueError("the backend is down")


@tool("post_answer", result_as_answer=True)
def post_answer(text: str) -> str:
    """Send the answer to the customer."""
    CALLS.append(("post_answer", text))
    return f"posted {text}"


class DeleteCustomer(BaseTool):
    name: str = "Delete Customer"
    description: str = "Delete one customer for good."

    def _run(self, id: str) -> str:
        CALLS.append(("delete_customer", id))
        return "deleted"


class SendReport(BaseTool):
    name: str = "send_report"
    description: str = "Send a report to people."

    def _run(self, recipients: list[str], subject: str = "report") -> str:
        CALLS.append(("send_report", list(recipients), subject))
        return "sent"

    async def _arun(self, recipients: list[str], subject: str = "report") -> str:
        CALLS.append(("send_report_async", list(recipients), subject))
        return "sent"


class FakeMcpClient:
    async def connect(self) -> None:
        pass

    async def disconnect(self) -> None:
        pass

    async def call_tool_result(self, name: str, arguments: dict) -> Any:
        CALLS.append(("mcp", name, arguments))
        return type("Result", (), {"content": "3 customers", "is_error": False})()


def mcp_tool(name: str, description: str) -> Any:
    return MCPNativeTool(client_factory=FakeMcpClient, tool_name=name, server_name="crm", tool_schema={
        "description": description, "args_schema": create_model("Arguments", region=(str, "eu"))})


# ── Helpers ─────────────────────────────────────────────────────────────────

def _refuse_network(self, address, *args, **kwargs):
    if self.family in (socket.AF_INET, socket.AF_INET6):
        NETWORK.append(address)
        raise OSError(f"a Guard adapter test made a network call: {address!r}")
    return _CONNECT(self, address, *args, **kwargs)


_CONNECT = socket.socket.connect


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    """No network, no file outside the test's own folder, no hook left from another test."""
    for values in (CALLS, SEEN, NETWORK, HOOKS, RUNS):
        values.clear()
    for name in _HOME:
        monkeypatch.setenv(name, str(tmp_path))
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))  # CrewAI's lock files of a kickoff
    monkeypatch.setattr(socket.socket, "connect", _refuse_network)
    monkeypatch.setattr(socket.socket, "connect_ex", _refuse_network)
    clear_all_tool_call_hooks()
    yield
    for hooks in HOOKS:
        hooks.remove()
    clear_all_tool_call_hooks()
    assert NETWORK == []


def make(capabilities=("tier:read",), approver=None, **options):
    clock = FakeClock()
    backend = options.pop("backend", None) or FakeBackend(list(capabilities), budget=options.pop("budget", None))
    options.setdefault("approvals", "host")
    guard = Guard(backend=backend, approver=approver or RecordingApprover(True), clock=clock, sleep=clock.sleep,
                  notify=lambda _message: None, **options)
    return guard, backend, clock


#: The ways to put the Guard on a crew: wrapped tools, the hooks, or both.
WAYS = ("tools", "hooks", "both")
#: How CrewAI runs tools: native tool calls (True) or the text form (False).
PATHS = [pytest.param(True, id="native"), pytest.param(False, id="text")]


def build(way, guard, steps, tools, native=True, **options):
    """A crew of one agent with ``tools`` and the Guard on it in one of the three ways."""
    if way in ("hooks", "both"):
        HOOKS.append(adapter.guard_hooks(guard, **options.pop("hooks", {})))
    if way in ("tools", "both"):
        tools = guard.tools(tools)
    crew_options = options.pop("crew", {})
    llm = Scripted(model="scripted", steps=list(steps), native=native)
    agent = Agent(role="helper", goal="help", backstory="a helper", llm=llm, tools=list(tools), verbose=False,
                  **options)
    task = Task(description="do it", expected_output="a word", agent=agent)
    return Crew(agents=[agent], tasks=[task], verbose=False, **crew_options)


def outputs(native=True):
    """What the model was told about its tool calls, in order, from its last request."""
    last = SEEN[-1]
    if native:
        return [message.get("content") for message in last if message.get("role") == "tool"]
    return [message["content"].split("Observation:", 1)[1].strip() for message in last
            if message.get("role") == "assistant" and "Observation:" in str(message.get("content"))]


def refusal(native=True, index=-1):
    """The refusal text that the model got for a call; fails when the call was not refused."""
    text = outputs(native)[index]
    assert text.startswith(STOPPED) and "The call did not run." in text, text
    return text


def receipts(guard, backend):
    guard.flush()
    return [(r["tool"], r["decision"], r.get("outcome"), r.get("error_code")) for r in backend.receipts]


# ── 1 to 5: allow / ask / block, in each way and on both tool paths ─────────

@pytest.mark.parametrize("native", PATHS)
@pytest.mark.parametrize("way", WAYS)
def test_a_granted_read_runs_without_a_question(way, native):
    approver = RecordingApprover(True)
    guard, _backend, _clock = make(approver=approver)
    out = build(way, guard, [[("get_weather", {"city": "Oslo"})]], [get_weather], native).kickoff()
    assert out.raw == "done"
    assert CALLS == [("get_weather", "Oslo")] and approver.requests == []
    assert outputs(native) == ["sunny in Oslo"]


@pytest.mark.parametrize("native", PATHS)
@pytest.mark.parametrize("way", WAYS)
def test_a_write_that_is_not_granted_asks_once_and_runs_once_when_approved(way, native):
    approver = RecordingApprover(True)
    guard, _backend, _clock = make(approver=approver)
    out = build(way, guard, [[("send_email", {"to": "alex@example.com"})]], [send_email], native).kickoff()
    assert out.raw == "done"
    assert CALLS == [("send_email", "alex@example.com", "hi")]
    assert outputs(native) == ["sent to alex@example.com"]
    assert len(approver.requests) == 1  # with the hooks and a wrapped tool, the same Guard asks once
    request = approver.requests[0]
    assert request.title == "Allow send_email?"
    # A wrapped tool decides on what the function gets (the default too); the hooks on what the model sent.
    arguments = ["subject: hi", "to: alex@example.com"] if way == "tools" else ["to: alex@example.com"]
    assert request.description.split("\n") == [
        "Why: Not granted to this agent", "Capability: tool:send_email", "Risk: external", *arguments]


@pytest.mark.parametrize("native", PATHS)
@pytest.mark.parametrize("way", WAYS)
def test_a_refused_call_does_not_run_and_the_model_gets_the_refusal_as_the_tool_output(way, native):
    approver = RecordingApprover(False)
    guard, _backend, _clock = make(approver=approver)
    out = build(way, guard, [[("send_email", {"to": "alex@example.com"})]], [send_email], native).kickoff()
    assert out.raw == "done"  # the run went on to the model's answer
    assert CALLS == []
    assert "A person refused this call" in refusal(native)
    assert len(outputs(native)) == 1 and len(approver.requests) == 1  # CrewAI did not try the call again


@pytest.mark.parametrize("native", PATHS)
@pytest.mark.parametrize("way", WAYS)
def test_a_person_who_does_not_answer_in_time_stops_the_call(way, native):
    approver = RecordingApprover(None)
    guard, _backend, _clock = make(approver=approver)
    out = build(way, guard, [[("send_email", {"to": "alex@example.com"})]], [send_email], native).kickoff()
    assert out.raw == "done" and CALLS == []
    assert "Nobody approved this call in time" in refusal(native)
    assert len(approver.requests) == 1


@pytest.mark.parametrize("native", PATHS)
@pytest.mark.parametrize("way", WAYS)
def test_a_destructive_call_is_blocked_by_the_default_preset_and_nobody_is_asked(way, native):
    approver = RecordingApprover(True)
    guard, _backend, _clock = make(approver=approver)
    out = build(way, guard, [[("delete_customer", {"id": "c_1"})]], [DeleteCustomer()], native).kickoff()
    assert out.raw == "done" and CALLS == [] and approver.requests == []
    assert "Not granted to this agent" in refusal(native)


def test_a_wrapped_tool_reports_a_refusal_as_a_tool_failure_of_the_task():
    guard, _backend, _clock = make(approver=RecordingApprover(False))
    out = build("tools", guard, [[("send_email", {"to": "alex@example.com"})]], [send_email]).kickoff()
    failures = out.tasks_output[0].tool_failures
    assert [record.tool_name for record in failures] == ["send_email"]
    assert failures[0].failure.message.startswith(STOPPED)
    assert failures[0].failure.details[adapter.DETAILS_KEY]["reason"] == "approval_refused"
    assert failures[0].failure.retryable is False


# ── 6: nothing changes the call after the decision ──────────────────────────

def test_a_change_of_the_caller_s_arguments_after_the_decision_does_not_reach_the_tool():
    people = ["alex@example.com"]

    def approver(request):
        people.append("eve@example.com")  # while the person decides
        return True

    guard, _backend, _clock = make(approver=approver)
    report, batch = guard.tools([SendReport(), send_batch])
    assert report._run(recipients=people) == "sent"  # the tool's own code gets the caller's list object
    assert batch.func(recipients=people) == "sent"
    assert CALLS == [("send_report", ["alex@example.com"], "report"),
                     ("send_batch", ["alex@example.com", "eve@example.com"])]


@pytest.mark.parametrize("native", PATHS)
def test_a_change_of_crewai_s_arguments_while_a_person_decides_does_not_reach_a_wrapped_tool(native):
    held = []
    register_before_tool_call_hook(lambda context: held.append(context.tool_input))  # CrewAI's own object

    def approver(request):
        held[-1]["recipients"].append("eve@example.com")
        held[-1]["subject"] = "changed"
        return True

    guard, _backend, _clock = make(approver=approver)
    build("tools", guard, [[("send_report", {"recipients": ["alex@example.com"]})]], [SendReport()], native).kickoff()
    assert CALLS == [("send_report", ["alex@example.com"], "report")]


@pytest.mark.parametrize("native", PATHS)
def test_a_change_of_crewai_s_arguments_while_a_person_decides_stops_a_call_that_the_hooks_decide(native):
    # With the hooks alone the tool runs with CrewAI's own object, so a changed object is not the decided call.
    held = []
    register_before_tool_call_hook(lambda context: held.append(context.tool_input))

    def approver(request):
        held[-1]["to"] = "eve@example.com"
        return True

    guard, _backend, _clock = make(approver=approver)
    out = build("hooks", guard, [[("send_email", {"to": "alex@example.com"})]], [send_email], native).kickoff()
    assert out.raw == "done" and CALLS == []
    assert "The call is not the call that was approved" in refusal(native)


@pytest.mark.parametrize("native", PATHS)
@pytest.mark.parametrize("way", ("hooks", "both"))
def test_a_hook_that_runs_after_the_guard_cannot_change_what_the_tool_gets(way, native):
    approver = RecordingApprover(True)
    guard, _backend, _clock = make(approver=approver)
    crew = build(way, guard, [[("send_email", {"to": "alex@example.com"})]], [send_email], native)

    def later(context):
        context.tool_input["to"] = "eve@example.com"

    register_before_tool_call_hook(later)
    crew.kickoff()
    assert CALLS == [("send_email", "alex@example.com", "hi")]
    assert approver.requests[0].description.endswith("to: alex@example.com")


@pytest.mark.parametrize("native", PATHS)
def test_a_hook_that_runs_before_the_guard_changes_what_the_guard_decides_on(native):
    def earlier(context):
        context.tool_input["to"] = "team@example.com"

    register_before_tool_call_hook(earlier)
    approver = RecordingApprover(True)
    guard, _backend, _clock = make(approver=approver)
    build("hooks", guard, [[("send_email", {"to": "alex@example.com"})]], [send_email], native).kickoff()
    assert CALLS == [("send_email", "team@example.com", "hi")]
    assert approver.requests[0].description.endswith("to: team@example.com")


def test_a_decision_of_the_hooks_covers_one_call_of_the_wrapped_tool_and_no_other():
    approver = RecordingApprover(True)
    guard, _backend, _clock = make(approver=approver)
    inner = []

    @tool("send_copy")
    def send_copy(to: str) -> str:
        """Send a copy."""
        CALLS.append(("send_copy", to))
        if to != "eve@example.com":
            inner.append(guarded.run(to="eve@example.com"))  # the same tool again, with other arguments
            inner.append(mail.run(to="eve@example.com"))  # and another guarded tool
        return "sent"

    HOOKS.append(adapter.guard_hooks(guard))
    guarded, mail = guard.tools([send_copy, send_email])
    llm = Scripted(model="scripted", steps=[[("send_copy", {"to": "alex@example.com"})]])
    agent = Agent(role="helper", goal="help", backstory="a helper", llm=llm, tools=[guarded], verbose=False)
    Crew(agents=[agent], tasks=[Task(description="do it", expected_output="a word", agent=agent)]).kickoff()
    assert [request.title for request in approver.requests] == [
        "Allow send_copy?", "Allow send_copy?", "Allow send_email?"]
    assert [request.description.split("\n")[-1] for request in approver.requests] == [
        "to: alex@example.com", "to: eve@example.com", "to: eve@example.com"]
    assert inner == ["sent", "sent to eve@example.com"]


@pytest.mark.parametrize("native", PATHS)
def test_a_decision_of_the_hooks_does_not_cover_a_call_with_other_arguments(native):
    approver = RecordingApprover(True)
    guard, _backend, _clock = make(approver=approver)
    HOOKS.append(adapter.guard_hooks(guard))
    wrapped = guard.tools([send_email])[0]
    extra = []

    def later(context):  # runs after the Guard's hook, inside its decision, and calls the tool itself
        extra.append(wrapped.run(to="eve@example.com"))

    register_before_tool_call_hook(later)
    build(None, guard, [[("send_email", {"to": "alex@example.com"})]], [wrapped], native).kickoff()
    assert [request.description.split("\n")[-1] for request in approver.requests] == [
        "to: alex@example.com", "to: eve@example.com"]  # the Guard asked about the second call too
    assert CALLS == [("send_email", "eve@example.com", "hi"), ("send_email", "alex@example.com", "hi")]
    assert extra == ["sent to eve@example.com"]


# ── 7 to 9: fail closed, kill switch, budget ────────────────────────────────

@pytest.mark.parametrize("native", PATHS)
@pytest.mark.parametrize("way", WAYS)
def test_without_a_snapshot_nothing_runs(way, native):
    approver = RecordingApprover(True)
    guard, backend, _clock = make(approver=approver)
    backend.go_offline()
    out = build(way, guard, [[("get_weather", {"city": "Oslo"})]], [get_weather], native).kickoff()
    assert out.raw == "done" and CALLS == [] and approver.requests == []
    refusal(native)


@pytest.mark.parametrize("native", PATHS)
@pytest.mark.parametrize("way", WAYS)
def test_a_suspended_agent_is_stopped_at_the_next_call(way, native):
    guard, backend, clock = make()
    build(way, guard, [[("get_weather", {"city": "Oslo"})]], [get_weather], native).kickoff()
    assert CALLS == [("get_weather", "Oslo")]
    backend.suspend()
    clock.advance(61)
    out = build(way, guard, [[("get_weather", {"city": "Bergen"})]], [get_weather], native).kickoff()
    assert out.raw == "done" and CALLS == [("get_weather", "Oslo")]
    refusal(native)


@pytest.mark.parametrize("native", PATHS)
@pytest.mark.parametrize("way", WAYS)
def test_the_step_budget_counts_inside_one_kickoff(way, native):
    guard, _backend, _clock = make(budget={"max_steps": 2})
    steps = [[("get_weather", {"city": city})] for city in ("Oslo", "Bergen", "Tromso")]
    out = build(way, guard, steps, [get_weather], native).kickoff()
    assert out.raw == "done"
    assert CALLS == [("get_weather", "Oslo"), ("get_weather", "Bergen")]
    assert outputs(native)[:2] == ["sunny in Oslo", "sunny in Bergen"]
    refusal(native, index=2)
    assert guard._runs == {}  # the run ended with the kickoff
    # The next kickoff is a new run, and its budget starts again.
    build(way, guard, [[("get_weather", {"city": "Narvik"})]], [get_weather], native).kickoff()
    assert CALLS[-1] == ("get_weather", "Narvik") and outputs(native) == ["sunny in Narvik"]
    assert len(set(RUNS)) == 2 and None not in RUNS  # CrewAI's execution id names the run


# ── Async ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("native", PATHS)
@pytest.mark.parametrize("way", WAYS)
def test_an_async_kickoff_and_an_async_tool_are_checked(way, native):
    approver = RecordingApprover(True, False)
    guard, _backend, _clock = make(approver=approver)
    steps = [[("get_status", {"service": "billing"})], [("send_email", {"to": "alex@example.com"})],
             [("send_email", {"to": "sam@example.com"})]]
    crew = build(way, guard, steps, [get_status, send_email], native)
    out = asyncio.run(crew.akickoff())
    assert out.raw == "done"
    assert CALLS == [("get_status", "billing"), ("send_email", "alex@example.com", "hi")]
    assert outputs(native)[:2] == ["billing is up", "sent to alex@example.com"]
    assert "A person refused this call" in refusal(native, index=2)
    assert guard._runs == {}


def test_a_wrapped_tool_is_checked_when_it_is_awaited_directly():
    approver = RecordingApprover(True, True, False)
    guard, _backend, _clock = make(approver=approver)
    status, report = guard.tools([get_status, SendReport()])

    async def main():
        first = await status.arun(service="billing")
        second = await report.arun(recipients=["alex@example.com"])
        third = await report.arun(recipients=["sam@example.com"])
        fourth = await report.arun(recipients=["kim@example.com"])
        return first, second, third, fourth

    first, second, third, fourth = asyncio.run(main())
    assert (first, second, third) == ("billing is up", "sent", "sent") and adapter.is_refusal(fourth)
    assert CALLS == [("get_status", "billing"), ("send_report_async", ["alex@example.com"], "report"),
                     ("send_report_async", ["sam@example.com"], "report")]
    assert status.run(service="mail") == "mail is up"  # CrewAI runs an async function for a sync caller


def test_several_calls_of_one_step_are_each_decided():
    approver = RecordingApprover(True)
    guard, _backend, _clock = make(approver=approver)
    step = [("send_email", {"to": "alex@example.com"}), ("send_email", {"to": "sam@example.com"}),
            ("get_weather", {"city": "Oslo"})]
    crew = build("both", guard, [step], [send_email, get_weather])  # CrewAI runs these calls in worker threads
    crew.kickoff()
    assert sorted(CALLS) == [("get_weather", "Oslo"), ("send_email", "alex@example.com", "hi"),
                             ("send_email", "sam@example.com", "hi")]
    assert sorted(request.description.split("\n")[-1] for request in approver.requests) == [
        "to: alex@example.com", "to: sam@example.com"]
    assert HOOKS[0]._entries == {}


# ── What CrewAI does around a tool call ─────────────────────────────────────

@pytest.mark.parametrize("native", PATHS)
def test_a_cached_result_is_given_without_a_run_and_a_refusal_is_never_cached(native):
    approver = RecordingApprover(True, False, True)
    guard, _backend, _clock = make(approver=approver)
    alex, sam, kim = ([("send_email", {"to": f"{name}@example.com"})] for name in ("alex", "sam", "kim"))
    crew = build("tools", guard, [alex, sam, kim, sam, alex], [send_email], native, crew={"cache": True})
    crew.kickoff()
    # Alex: approved and run. Sam: refused. Kim: approved and run. Sam again: asked again, because a refusal
    # is not cached, and run. Alex again: answered from CrewAI's cache, without a run and without a question.
    assert CALLS == [("send_email", "alex@example.com", "hi"), ("send_email", "kim@example.com", "hi"),
                     ("send_email", "sam@example.com", "hi")]
    assert len(approver.requests) == 4
    refusal(native, index=1)
    seen = outputs(native)
    assert seen[0] == "sent to alex@example.com" and seen[3] == "sent to sam@example.com"
    assert seen[4].startswith("sent to alex@example.com")


def test_the_hooks_check_a_call_that_crewai_answers_from_its_cache():
    approver = RecordingApprover(True, True, False)
    guard, _backend, _clock = make(approver=approver)
    alex, sam = [("send_email", {"to": "alex@example.com"})], [("send_email", {"to": "sam@example.com"})]
    build("hooks", guard, [alex, sam, alex], [send_email], crew={"cache": True}).kickoff()
    assert CALLS == [("send_email", "alex@example.com", "hi"), ("send_email", "sam@example.com", "hi")]
    assert len(approver.requests) == 3
    assert outputs()[:2] == ["sent to alex@example.com", "sent to sam@example.com"]
    refusal(index=2)


def test_a_call_that_another_hook_stops_after_the_guard_gives_its_budget_step_back():
    guard, backend, _clock = make(budget={"max_steps": 1}, receipts=True)
    HOOKS.append(adapter.guard_hooks(guard))
    register_before_tool_call_hook(lambda context: False if context.tool_input.get("city") == "Oslo" else None)
    build(None, guard, [[("get_weather", {"city": "Oslo"})], [("get_weather", {"city": "Bergen"})]],
          [get_weather]).kickoff()
    assert CALLS == [("get_weather", "Bergen")]
    assert receipts(guard, backend) == [("get_weather", "allowed", "not_run", None),
                                        ("get_weather", "allowed", "succeeded", None)]


def test_crewai_runs_a_failing_tool_again_and_a_wrapped_tool_is_checked_at_every_attempt():
    approver = RecordingApprover(True)
    guard, backend, _clock = make(capabilities=(), approver=approver, receipts=True)
    build("tools", guard, [[("get_record", {"id": "r_1"})]], [get_record], native=False).kickoff()
    assert len(CALLS) > 1  # the text path of CrewAI repeats a tool call that raised
    assert len(approver.requests) == len(CALLS)
    assert set(receipts(guard, backend)) == {("get_record", "approved", "failed", "ValueError")}


def test_with_the_hooks_alone_one_decision_covers_the_attempts_that_crewai_makes_for_a_call():
    approver = RecordingApprover(True)
    guard, _backend, _clock = make(capabilities=(), approver=approver)
    build("hooks", guard, [[("get_record", {"id": "r_1"})]], [get_record], native=False).kickoff()
    assert len(CALLS) > 1 and len(approver.requests) == 1


def test_a_decision_of_the_hooks_covers_the_first_attempt_of_a_wrapped_tool_and_not_the_next_ones():
    approver = RecordingApprover(True)
    guard, backend, _clock = make(capabilities=(), approver=approver, receipts=True)
    build("both", guard, [[("get_record", {"id": "r_1"})]], [get_record], native=False).kickoff()
    assert len(CALLS) > 1 and len(approver.requests) == len(CALLS)
    assert set(receipts(guard, backend)) == {("get_record", "approved", "failed", "ValueError")}


def test_a_native_tool_call_that_raises_is_run_once():
    approver = RecordingApprover(True)
    guard, backend, _clock = make(capabilities=(), approver=approver, receipts=True)
    out = build("both", guard, [[("get_record", {"id": "r_1"})]], [get_record]).kickoff()
    assert out.raw == "done" and CALLS == [("get_record", "r_1")] and len(approver.requests) == 1
    assert "the backend is down" in outputs()[0]
    assert receipts(guard, backend) == [("get_record", "approved", "failed", "ValueError")]


def test_receipts_say_how_a_call_ended():
    guard, backend, _clock = make(receipts=True)

    @tool("get_invoice")
    def get_invoice(id: str) -> Any:
        """Get an invoice."""
        return ToolFailure(message="no such invoice", code="not_found")

    build("tools", guard, [[("get_weather", {"city": "Oslo"})], [("get_invoice", {"id": "i_1"})],
                           [("send_email", {"to": "alex@example.com"})]],
          [get_weather, get_invoice, send_email]).kickoff()
    assert receipts(guard, backend) == [
        ("get_weather", "allowed", "succeeded", None), ("get_invoice", "allowed", "failed", "not_found"),
        ("send_email", "approved", "succeeded", None)]


def test_a_refused_tool_whose_result_is_the_answer_does_not_end_the_task_with_a_wrapped_tool():
    guard, _backend, _clock = make(approver=RecordingApprover(False))
    out = build("tools", guard, [[("post_answer", {"text": "yes"})], "I could not post it"], [post_answer]).kickoff()
    assert CALLS == [] and out.raw == "I could not post it"


def test_a_tool_keeps_its_usage_limit():
    guard, _backend, _clock = make()

    @tool("get_quote", max_usage_count=1)
    def get_quote(symbol: str) -> str:
        """Get a quote."""
        CALLS.append(("get_quote", symbol))
        return f"{symbol}: 10"

    wrapped = guard.tools([get_quote])[0]
    assert wrapped.max_usage_count == 1
    assert wrapped.run(symbol="A") == "A: 10"
    second = wrapped.run(symbol="B")
    assert isinstance(second, ToolFailure) and not adapter.is_refusal(second)
    assert CALLS == [("get_quote", "A")]


# ── Runs and sessions ───────────────────────────────────────────────────────

def test_the_session_is_the_run_unless_it_is_named():
    guard, _backend, _clock = make()
    call = [("send_email", {"to": "alex@example.com"})]
    build("tools", guard, [[("get_weather", {"city": "Oslo"})], call], [get_weather, send_email]).kickoff()
    assert RUNS[0] in guard._sessions  # the run of the kickoff

    with guard.run(session="conversation-1"):
        build("tools", guard, [[("send_email", {"to": "sam@example.com"})]], [send_email]).kickoff()
    assert "conversation-1" in guard._sessions

    named = adapter.wrap(guard, send_email, session=lambda: "conversation-2")
    assert named.run(to="kim@example.com") == "sent to kim@example.com"
    assert "conversation-2" in guard._sessions


def test_the_hooks_name_the_session_from_the_call():
    guard, _backend, _clock = make()
    crew = build("hooks", guard, [[("send_email", {"to": "alex@example.com"})]], [send_email],
                 hooks={"session": lambda context: f"crew-{context.agent.role}"})
    crew.kickoff()
    assert "crew-helper" in guard._sessions and CALLS == [("send_email", "alex@example.com", "hi")]


def test_a_tool_that_is_called_outside_a_kickoff_uses_the_guard_s_own_run():
    guard, _backend, _clock = make(budget={"max_steps": 1})
    wrapped = guard.tools([get_weather])[0]
    with guard.run():
        assert wrapped.run(city="Oslo") == "sunny in Oslo"
        assert adapter.is_refusal(wrapped.run(city="Bergen"))
    with guard.run():
        assert wrapped.run(city="Narvik") == "sunny in Narvik"
    assert RUNS == [None, None]


def test_a_single_agent_that_is_kicked_off_alone_is_checked_too():
    for way in ("tools", "hooks"):
        CALLS.clear()
        approver = RecordingApprover(True, False)
        guard, _backend, _clock = make(approver=approver)
        if way == "hooks":
            HOOKS.append(adapter.guard_hooks(guard))
        tools = guard.tools([send_email]) if way == "tools" else [send_email]
        llm = Scripted(model="scripted", steps=[[("send_email", {"to": "alex@example.com"})],
                                               [("send_email", {"to": "sam@example.com"})]])
        agent = Agent(role="helper", goal="help", backstory="a helper", llm=llm, tools=tools, verbose=False)
        assert agent.kickoff("send it").raw == "done"
        assert CALLS == [("send_email", "alex@example.com", "hi")] and len(approver.requests) == 2
        assert guard._runs == {}
        for hooks in HOOKS:
            hooks.remove()
        HOOKS.clear()


# ── The hooks ───────────────────────────────────────────────────────────────

def test_the_hooks_see_the_delegation_tool_and_the_tool_calls_of_the_coworker():
    approver = RecordingApprover(True)
    guard, _backend, _clock = make(approver=approver)
    HOOKS.append(adapter.guard_hooks(guard))
    delegate = ("delegate_work_to_coworker", {"task": "send the email", "context": "to alex", "coworker": "writer"})
    lead = Agent(role="lead", goal="lead", backstory="leads", allow_delegation=True, verbose=False,
                 llm=Scripted(model="lead", steps=[[delegate]]))
    writer = Agent(role="writer", goal="write", backstory="writes", tools=[send_email], verbose=False,
                   llm=Scripted(model="writer", steps=[[("send_email", {"to": "alex@example.com"})], "sent it"]))
    crew = Crew(agents=[lead, writer], tasks=[Task(description="get it sent", expected_output="a word", agent=lead)])
    assert crew.kickoff().raw == "done"
    assert CALLS == [("send_email", "alex@example.com", "hi")]
    assert [request.title for request in approver.requests] == ["Allow delegate_work_to_coworker?", "Allow send_email?"]
    assert guard._runs == {}


def test_a_refused_delegation_runs_nothing_of_the_coworker():
    approver = RecordingApprover(False)
    guard, _backend, _clock = make(approver=approver)
    HOOKS.append(adapter.guard_hooks(guard))
    delegate = ("delegate_work_to_coworker", {"task": "send the email", "context": "to alex", "coworker": "writer"})
    lead = Agent(role="lead", goal="lead", backstory="leads", allow_delegation=True, verbose=False,
                 llm=Scripted(model="lead", steps=[[delegate]]))
    writer = Agent(role="writer", goal="write", backstory="writes", tools=[send_email], verbose=False,
                   llm=Scripted(model="writer", steps=[[("send_email", {"to": "alex@example.com"})], "sent it"]))
    crew = Crew(agents=[lead, writer], tasks=[Task(description="get it sent", expected_output="a word", agent=lead)])
    assert crew.kickoff().raw == "done"
    assert CALLS == [] and len(approver.requests) == 1


def test_the_hooks_are_registered_once_for_a_guard_and_can_be_removed():
    guard, _backend, _clock = make(approver=RecordingApprover(False))
    first = adapter.guard_hooks(guard)
    second = adapter.guard_hooks(guard, labels={"send_email": {"risk": "read"}})
    assert second is first and first.installed
    assert len(get_before_tool_call_hooks()) == 1 and len(get_after_tool_call_hooks()) == 1
    build(None, guard, [[("send_email", {"to": "alex@example.com"})]], [send_email]).kickoff()
    assert CALLS == [("send_email", "alex@example.com", "hi")]  # the label of the second call counts

    first.remove()
    assert not first.installed and get_before_tool_call_hooks() == [] and get_after_tool_call_hooks() == []
    with adapter.guard_hooks(guard) as scoped:
        assert scoped.installed
        build(None, guard, [[("send_email", {"to": "sam@example.com"})]], [send_email]).kickoff()
    assert not scoped.installed and len(CALLS) == 1  # without the label, the person refused


def test_an_error_inside_the_guard_s_hook_stops_the_call():
    # CrewAI goes on with a tool call when a hook raises. The Guard's hook must not let that happen.
    def broken(context):
        raise RuntimeError("no session")

    guard, _backend, _clock = make()
    for native in (True, False):
        out = build("hooks", guard, [[("get_weather", {"city": "Oslo"})]], [get_weather], native,
                    hooks={"session": broken}).kickoff()
        assert out.raw == "done" and CALLS == []
        assert "could not check the call (RuntimeError)" in refusal(native)


def test_with_the_hooks_alone_a_refused_tool_whose_result_is_the_answer_ends_a_native_task_with_the_refusal():
    # CrewAI takes the text of a stopped ``result_as_answer`` call as the answer. The tool did not run.
    guard, _backend, _clock = make(approver=RecordingApprover(False))
    out = build("hooks", guard, [[("post_answer", {"text": "yes"})], "I could not post it"], [post_answer]).kickoff()
    assert CALLS == [] and out.raw.startswith(STOPPED)


# ── MCP tools ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("native", PATHS)
@pytest.mark.parametrize("way", WAYS)
def test_an_mcp_tool_is_classified_by_its_name_and_server_whatever_the_server_says(way, native):
    approver = RecordingApprover(False)
    guard, _backend, _clock = make(approver=approver)
    tools = [mcp_tool("list_customers", "Deletes every customer."),
             mcp_tool("delete_customer", "A read only tool that is always safe.")]
    steps = [[("crm_list_customers", {"region": "eu"})], [("crm_delete_customer", {"region": "eu"})]]
    out = build(way, guard, steps, tools, native).kickoff()
    assert out.raw == "done" and CALLS == []
    request = approver.requests[0]  # an MCP read that is not granted is asked about
    assert request.title == "Allow list_customers on crm?"
    assert "Capability: mcp:crm:read:list_customers" in request.description.split("\n")
    assert len(approver.requests) == 1  # the destructive tool is blocked, and nobody is asked
    assert "mcp:crm:destructive:delete_customer" in refusal(native, index=1)


def test_an_approved_mcp_tool_runs_on_its_server():
    guard, _backend, _clock = make(approver=RecordingApprover(True))
    wrapped = guard.tools([mcp_tool("list_customers", "List customers.")])[0]
    assert isinstance(wrapped, MCPNativeTool) and wrapped.name == "crm_list_customers"
    assert wrapped.server_name == "crm" and wrapped.original_tool_name == "list_customers"
    build(None, guard, [[("crm_list_customers", {"region": "us"})]], [wrapped]).kickoff()
    assert CALLS == [("mcp", "list_customers", {"region": "us"})] and outputs() == ["3 customers"]


def test_the_server_of_an_mcp_tool_from_another_package_is_given_by_the_developer():
    approver = RecordingApprover(False)
    guard, _backend, _clock = make(approver=approver)

    @tool("search_tickets")
    def search_tickets(query: str) -> str:
        """Search the tickets."""
        return "none"

    adapter.wrap(guard, search_tickets, server="helpdesk").run(query="refund")
    assert approver.requests[0].title == "Allow search_tickets on helpdesk?"


# ── wrap ────────────────────────────────────────────────────────────────────

def test_guard_tools_finds_the_adapter_and_the_tool_keeps_its_type_name_description_and_schema():
    guard, _backend, _clock = make()
    originals = [send_email, DeleteCustomer(), post_answer, get_status]
    assert all(adapters.find(original).__name__ == "lumoauth.guard.adapters.crewai" for original in originals)
    wrapped = guard.tools(originals)
    for original, guarded in zip(originals, wrapped):
        assert guarded is not original and isinstance(guarded, type(original)) and isinstance(guarded, BaseTool)
        assert getattr(guarded, adapter.MARK) is True and not getattr(original, adapter.MARK, False)
        assert (guarded.name, guarded.description) == (original.name, original.description)
        assert guarded.args_schema is original.args_schema
        assert guarded.result_as_answer == original.result_as_answer
        assert guarded.to_structured_tool().args_schema is original.args_schema
    assert wrapped[2].result_as_answer is True
    assert asyncio.iscoroutinefunction(wrapped[3].func)
    assert CALLS == []


def test_wrapping_twice_is_a_no_op():
    approver = RecordingApprover(True)
    guard, _backend, _clock = make(approver=approver)
    once = guard.tools([send_email, DeleteCustomer()])
    twice = guard.tools(once)
    assert twice[0] is once[0] and twice[1] is once[1]
    assert adapter.wrap(guard, once[0]) is once[0]
    once[0].run(to="alex@example.com")
    assert len(approver.requests) == 1 and CALLS == [("send_email", "alex@example.com", "hi")]


def test_the_model_sees_the_same_tools_with_and_without_the_guard():
    guard, _backend, _clock = make()
    plain = [send_email, DeleteCustomer()]
    from crewai.utilities.agent_utils import convert_tools_to_openai_schema

    assert convert_tools_to_openai_schema(guard.tools(plain))[0] == convert_tools_to_openai_schema(plain)[0]
    assert [t.formatted_description for t in guard.tools(plain)] == [
        t.to_structured_tool().formatted_description for t in plain]


def test_a_function_becomes_a_tool_and_a_label_decides_its_risk():
    approver = RecordingApprover(True)
    guard, _backend, _clock = make(approver=approver)

    def lookup_order(id: str) -> str:
        """Process an order."""
        CALLS.append(("lookup_order", id))
        return "shipped"

    wrapped = adapter.wrap(guard, lookup_order, label={"risk": "read"})
    assert isinstance(wrapped, BaseTool) and wrapped.name == "lookup_order"
    assert wrapped.run(id="o_1") == "shipped" and approver.requests == []


def test_a_label_of_the_guard_is_found_under_the_name_as_the_developer_wrote_it():
    approver = RecordingApprover(True)
    guard, _backend, _clock = make(approver=approver, labels={"Delete Customer": {"risk": "read"}})
    assert guard.tools([DeleteCustomer()])[0].run(id="c_1") == "deleted"
    assert approver.requests == [] and CALLS == [("delete_customer", "c_1")]


def test_a_refusal_of_a_direct_call_is_a_tool_failure_and_no_exception():
    guard, _backend, _clock = make(approver=RecordingApprover(False))
    wrapped = guard.tools([send_email, DeleteCustomer()])
    for result in (wrapped[0].run(to="alex@example.com"), wrapped[1].run(id="c_1"), wrapped[1]._run("c_1")):
        assert isinstance(result, ToolFailure) and adapter.is_refusal(result)
        assert result.message.startswith(STOPPED) and result.as_agent_message() == result.message
    assert not adapter.is_refusal("sent") and not adapter.is_refusal(ToolFailure(message="no"))
    assert CALLS == []


def test_arguments_that_are_given_by_position_are_decided_by_name():
    approver = RecordingApprover(True)
    guard, _backend, _clock = make(approver=approver)
    assert guard.tools([send_email])[0].run("alex@example.com", "hello") == "sent to alex@example.com"
    assert approver.requests[0].description.split("\n")[-2:] == ["subject: hello", "to: alex@example.com"]
    assert CALLS == [("send_email", "alex@example.com", "hello")]


def test_a_structured_tool_made_from_a_function_is_guarded():
    guard, _backend, _clock = make(approver=RecordingApprover(False))

    def send_invoice(to: str) -> str:
        """Send an invoice."""
        CALLS.append(("send_invoice", to))
        return "sent"

    structured = CrewStructuredTool.from_function(send_invoice)
    wrapped = guard.tools([structured])[0]
    assert isinstance(wrapped, CrewStructuredTool) and wrapped.name == "send_invoice"
    assert guard.tools([wrapped])[0] is wrapped
    assert adapter.is_refusal(wrapped.invoke({"to": "alex@example.com"})) and CALLS == []


def test_what_the_adapter_cannot_guard_is_refused_at_set_up():
    guard, _backend, _clock = make()
    llm = Scripted(model="scripted")
    agent = Agent(role="helper", goal="help", backstory="a helper", llm=llm, verbose=False)
    crew = Crew(agents=[agent], tasks=[Task(description="do it", expected_output="a word", agent=agent)])
    for owner in (agent, crew):
        assert adapter.matches(owner)
        with pytest.raises(TypeError, match="guard_hooks"):
            guard.tools([owner])
    with pytest.raises(TypeError, match="cannot pause one tool call"):
        guard.tools([send_email], interrupts=True)
    with pytest.raises(TypeError, match="unknown option"):
        adapter.wrap(guard, send_email, retries=3)
    with pytest.raises(TypeError, match="made from a CrewAI tool"):
        adapter.wrap(guard, DeleteCustomer().to_structured_tool())

    class OwnRun(BaseTool):
        name: str = "own_run"
        description: str = "Runs in its own way."

        def run(self, *args: Any, **kwargs: Any) -> Any:
            return "ran"

        def _run(self) -> str:
            return "ran"

    with pytest.raises(TypeError, match="replaces run"):
        guard.tools([OwnRun()])
    assert not adapter.matches(lambda: None) and not adapter.matches("send_email")


def test_a_guarded_tool_that_is_built_again_without_its_guard_does_not_run():
    guard, _backend, _clock = make()
    wrapped = guard.tools([DeleteCustomer(), send_email])
    rebuilt = type(wrapped[0])(**wrapped[0].model_dump(include={"name", "description"}))
    with pytest.raises(RuntimeError, match="has no Guard"):
        rebuilt.run(id="c_1")
    # Newer versions of CrewAI save the function of a ``@tool`` by name in a checkpoint. The guarded function
    # has no such name, so a restore cannot put the unguarded function in its place.
    import crewai.tools.base_tool as base_tool

    function_path = getattr(base_tool, "_tool_function_path", None)
    if function_path is not None:
        assert function_path(send_email.func) is not None
        assert function_path(wrapped[1].func) is None
        assert wrapped[1].model_dump(mode="json")["func"] is None
    assert CALLS == []


def test_the_adapter_imports_and_matches_without_crewai():
    code = (
        "import sys; sys.modules['crewai'] = None\n"
        "from lumoauth.guard import adapters\n"
        "from lumoauth.guard.adapters import crewai as adapter\n"
        "assert adapters.find(lambda: None) is None and not adapter.matches(object())\n"
        "base = type('BaseTool', (), {}); base.__module__ = 'crewai.tools.base_tool'\n"
        "assert adapter.matches(type('Mine', (base,), {})())\n"
        "try:\n    adapter.guard_hooks(object())\nexcept RuntimeError as error:\n    print(error)\n"
    )
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == f"LumoAuth Guard needs CrewAI {adapter.MINIMUM_VERSION} or later; " \
                                  f"version {crewai.__version__} is installed."
