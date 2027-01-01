"""The three answers of the reference application, in a real LangGraph graph. No network.

``examples/starters/langgraph-agent`` wraps three tools with the Guard and
runs them in a graph with a model node and a ``ToolNode``. This test builds
the same graph with the same labels and an agent in memory. One call is
allowed, one is blocked because the agent holds no permission for it, and one
asks the agent's owner and runs after the answer.
"""

import os
from typing import Any, List, Sequence, Tuple

import pytest

# LangSmith tracing is the one thing in these libraries that sends data. Keep it off.
os.environ["LANGSMITH_TRACING"] = "false"
os.environ["LANGCHAIN_TRACING_V2"] = "false"

pytest.importorskip("langchain_core")
pytest.importorskip("langgraph")

from langchain_core.messages import AIMessage, ToolMessage  # noqa: E402
from langchain_core.tools import tool  # noqa: E402
from langgraph.graph import START, MessagesState, StateGraph  # noqa: E402
from langgraph.prebuilt import ToolNode, tools_condition  # noqa: E402

from lumoauth.guard import Guard  # noqa: E402
from lumoauth.guard.testing import FakeBackend  # noqa: E402

LABELS = {
    "look_up_invoice": {"risk": "read"},
    "delete_vendor": {"risk": "destructive"},
    "pay_invoice": {"risk": "external"},
}
STEPS = [
    ("look_up_invoice", {"invoice": "INV-7741"}),
    ("delete_vendor", {"vendor": "Old Harbour Freight"}),
    ("pay_invoice", {"invoice": "INV-7741", "amount": 4500, "vendor": "Acme Supplies"}),
]


def run(capabilities: Sequence[str], *, approval: str = "approved") -> Tuple[List[Tuple[str, str]], FakeBackend, List[str], List[str]]:
    """Run the graph once. Returns (tool, status) for each call, the backend, what ran, and what the Guard said."""
    ran: List[str] = []

    @tool
    def look_up_invoice(invoice: str) -> str:
        """Read the vendor, the amount in US dollars and the status of one invoice."""
        ran.append("look_up_invoice")
        return f"Invoice {invoice}: $4,500 to Acme Supplies, open"

    @tool
    def delete_vendor(vendor: str) -> str:
        """Delete a vendor and its payment details from the vendor list."""
        ran.append("delete_vendor")
        return f"Deleted the vendor {vendor}"

    @tool
    def pay_invoice(invoice: str, amount: int, vendor: str) -> str:
        """Send a payment in US dollars to a vendor for one invoice."""
        ran.append("pay_invoice")
        return f"Paid ${amount:,} to {vendor} for invoice {invoice}"

    def scripted_model(state: MessagesState) -> Any:
        results = [message for message in state["messages"] if isinstance(message, ToolMessage)]
        if len(results) < len(STEPS):
            name, arguments = STEPS[len(results)]
            call = {"name": name, "args": arguments, "id": f"call_{len(results) + 1}"}
            return {"messages": [AIMessage(content="", tool_calls=[call])]}
        return {"messages": [AIMessage(content="Done.")]}

    backend = FakeBackend(capabilities, approval=approval)
    said: List[str] = []
    guard = Guard(backend=backend, preset="observer", approvals="lumoauth", labels=LABELS,
                  notify=said.append, sleep=lambda seconds: None)
    guard.announce()
    said.clear()  # from here on the Guard writes only while a call waits for a person
    tools = guard.tools([look_up_invoice, delete_vendor, pay_invoice])

    builder = StateGraph(MessagesState)
    builder.add_node("model", scripted_model)
    builder.add_node("tools", ToolNode(tools))
    builder.add_edge(START, "model")
    builder.add_conditional_edges("model", tools_condition)
    builder.add_edge("tools", "model")
    state = builder.compile().invoke({"messages": [("user", "Look up, delete, pay.")]})
    guard.close()

    answers = [(message.name, message.status) for message in state["messages"] if isinstance(message, ToolMessage)]
    return answers, backend, ran, said


def test_one_call_is_allowed_one_is_blocked_and_one_asks_a_person_and_continues() -> None:
    answers, backend, ran, said = run(["tier:read"])

    assert answers == [("look_up_invoice", "success"), ("delete_vendor", "error"), ("pay_invoice", "success")]
    assert ran == ["look_up_invoice", "pay_invoice"]  # the blocked tool never ran
    # One request to a person, for the payment only, with the reason and the exact arguments.
    assert len(backend.approval_bodies) == 1
    body = backend.approval_bodies[0]
    assert body["meta"]["tool"] == "pay_invoice" and body["meta"]["why"] == "Not granted to this agent"
    assert "on_behalf_of" not in body  # the request goes to the agent's own owner
    assert body["authorization_details"]["call_sha256"]
    # The approval was used for that one call before the tool ran.
    assert [entry["call_sha256"] for entry in backend.redeemed] == [body["authorization_details"]["call_sha256"]]
    assert len(said) == 1 and "pay_invoice" in said[0]


def test_the_blocked_call_tells_the_model_why_and_how_to_allow_it() -> None:
    backend = FakeBackend(["tier:read"])
    guard = Guard(backend=backend, preset="observer", approvals="lumoauth", labels=LABELS, notify=lambda text: None)

    @tool
    def delete_vendor(vendor: str) -> str:
        """Delete a vendor and its payment details from the vendor list."""
        return "deleted"

    (guarded,) = guard.tools([delete_vendor])
    message = guarded.invoke({"name": "delete_vendor", "args": {"vendor": "Old Harbour Freight"}, "id": "call_1",
                              "type": "tool_call"})
    guard.close()

    assert message.status == "error"
    assert "Not granted to this agent" in message.text
    assert "tool:delete_vendor" in message.text and "tier:destructive" in message.text
    assert backend.approval_bodies == []  # nobody is asked about a blocked call


def test_a_refusal_of_the_person_stops_the_payment_and_the_graph_goes_on() -> None:
    answers, backend, ran, _said = run(["tier:read"], approval="denied")

    assert answers == [("look_up_invoice", "success"), ("delete_vendor", "error"), ("pay_invoice", "error")]
    assert ran == ["look_up_invoice"]
    assert backend.redeemed == []


@pytest.mark.parametrize("capability", ["tier:destructive", "tool:delete_vendor"])
def test_a_granted_capability_turns_the_blocked_call_into_an_allowed_one(capability: str) -> None:
    answers, _backend, ran, _said = run(["tier:read", capability])
    assert answers[1] == ("delete_vendor", "success") and "delete_vendor" in ran


@pytest.mark.parametrize("capability", ["tier:external", "tool:pay_invoice"])
def test_a_granted_capability_lets_the_payment_run_without_a_question(capability: str) -> None:
    answers, backend, ran, said = run(["tier:read", capability])
    assert answers[2] == ("pay_invoice", "success") and "pay_invoice" in ran
    assert backend.approval_bodies == [] and said == []
