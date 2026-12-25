"""A LumoAuth stand-in for tests of code that uses the Guard.

Example::

    from lumoauth.guard import Guard
    from lumoauth.guard.testing import FakeBackend

    backend = FakeBackend(capabilities=["tier:read"])
    guard = Guard(backend=backend, approver=lambda request: True)

``backend.suspend()`` plays the kill switch, ``backend.go_offline()`` makes
every request fail, and ``backend.budget`` is the agent's budget policy.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence

from .backend import ApprovalCreated, Backend, BackendRefused, BackendUnavailable, Snapshot


class FakeClock:
    """A clock that moves only when the test says so. Pass ``clock=clock`` and ``sleep=clock.sleep``."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds

    def sleep(self, seconds: float) -> None:
        self.now += seconds


class FakeBackend(Backend):
    """An agent in memory: its status, its capabilities, its budget and its approval requests."""

    def __init__(
        self,
        capabilities: Sequence[str] = (),
        *,
        status: str = "active",
        budget: Any = None,
        approval: str = "approved",
    ) -> None:
        self.capabilities = list(capabilities)
        self.status = status
        self.budget = budget
        #: What a person answers to a LumoAuth approval request: approved, denied, expired, pending.
        self.approval = approval
        #: A status other than ``pending`` that LumoAuth gives when the request cannot be delivered.
        self.create_status = "pending"
        self.offline = False
        self.refused = False
        self.snapshot_requests = 0
        self.approval_bodies: List[Dict[str, Any]] = []
        #: The ``traceparent`` of each approval request, status poll and redemption, in order.
        self.traces: List[Any] = []
        self.redeemed: List[Dict[str, str]] = []
        self.receipts: List[Dict[str, Any]] = []
        self.usage: List[int] = []
        #: A status that the redemption answers without a body, such as 404 or 503. None: the real rules.
        self.redeem_status: Optional[int] = None

    # Controls
    def suspend(self) -> None:
        """The kill switch: LumoAuth shows the agent as suspended at the next snapshot."""
        self.status = "suspended"

    def revoke(self) -> None:
        """LumoAuth refuses the agent's credential."""
        self.refused = True

    def go_offline(self) -> None:
        self.offline = True

    def go_online(self) -> None:
        self.offline = False

    def _reach(self) -> None:
        if self.offline:
            raise BackendUnavailable("LumoAuth cannot be reached")
        if self.refused:
            raise BackendRefused("LumoAuth refused the agent's credential")

    # Backend
    def snapshot(self) -> Snapshot:
        self.snapshot_requests += 1
        self._reach()
        return Snapshot(self.status, tuple(self.capabilities), self.budget, "agt_test")

    def create_approval(self, body: Mapping[str, Any], *, traceparent: Optional[str] = None) -> ApprovalCreated:
        self._reach()
        self.traces.append(("create", traceparent))
        self.approval_bodies.append(dict(body))
        if self.create_status != "pending":
            return ApprovalCreated(status=self.create_status, detail=self.create_status)
        token = f"apr_{len(self.approval_bodies)}"
        return ApprovalCreated(status="pending", token=token, delivery=("inbox",),
                               approval_url=f"https://lumoauth.example/account/agent-actions/{token}",
                               action_id="act_" + f"{len(self.approval_bodies):024x}")

    def approval_status(self, token: str, *, traceparent: Optional[str] = None) -> Mapping[str, Any]:
        self._reach()
        self.traces.append(("status", traceparent))
        return {"status": self.approval}

    def redeem_approval(self, token: str, call_sha256: str, *, traceparent: Optional[str] = None) -> Mapping[str, Any]:
        self._reach()
        self.traces.append(("redeem", traceparent))
        if self.redeem_status is not None:
            return {"http_status": self.redeem_status}
        if self.approval != "approved":
            return {"redeemed": False, "error": "not_approved", "http_status": 409}
        if any(entry["token"] == token for entry in self.redeemed):
            return {"redeemed": False, "error": "grant_used", "http_status": 409}
        expected = None
        index = int(token.split("_")[1]) - 1 if token.startswith("apr_") else -1
        if 0 <= index < len(self.approval_bodies):
            expected = (self.approval_bodies[index].get("authorization_details") or {}).get("call_sha256")
        if expected != call_sha256:
            return {"redeemed": False, "error": "call_mismatch", "http_status": 409}
        self.redeemed.append({"token": token, "call_sha256": call_sha256})
        return {"redeemed": True, "use": 1, "max_uses": 1, "uses_remaining": 0, "http_status": 200}

    def send_receipts(self, receipts: Sequence[Mapping[str, Any]]) -> int:
        self._reach()
        self.receipts.extend(dict(r) for r in receipts)
        return len(receipts)

    def send_usage(self, tokens: int) -> None:
        self._reach()
        self.usage.append(tokens)

    def audit_url(self) -> Optional[str]:
        return "https://lumoauth.example/portal/agents/agt_test"


class RecordingApprover:
    """An approval function that answers from a list and keeps every request.

    ``RecordingApprover(True)`` approves everything; ``RecordingApprover(True,
    False)`` approves the first request and refuses the rest; ``None`` plays
    a person who does not answer in time.
    """

    def __init__(self, *answers: Any) -> None:
        self._answers = list(answers) or [True]
        self.requests: List[Any] = []

    def __call__(self, request: Any) -> Any:
        self.requests.append(request)
        index = min(len(self.requests) - 1, len(self._answers) - 1)
        return self._answers[index]


__all__ = ["FakeBackend", "FakeClock", "RecordingApprover"]
