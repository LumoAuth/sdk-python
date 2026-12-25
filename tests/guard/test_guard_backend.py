"""The Guard's backend for a real agent: what it reads, and what it does with a refused token."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from lumoauth.errors import LumoAuthApiError, LumoAuthAuthenticationError
from lumoauth.guard import Guard, SnapshotUnavailable
from lumoauth.guard.backend import BackendRefused, BackendUnavailable, LumoAuthBackend
from lumoauth.guard.testing import FakeClock


class StandInAgent:
    """The public calls of ``LumoAuthAgent`` that the backend uses, with a LumoAuth that can suspend the agent."""

    org_id = "acme"

    def __init__(self) -> None:
        self.suspended = False
        self.epoch = 0  # LumoAuth refuses every token of an earlier epoch
        self.token = None
        self.token_scopes = ["tier:read"]
        self.requests = []
        self.answers = {}

    def authenticate(self, scopes=None):
        self.requests.append(("token", tuple(scopes or ())))
        if self.suspended:
            raise LumoAuthAuthenticationError("Client authentication failed")
        self.token = self.epoch
        return True

    def ensure_authenticated(self):
        return True if self.token is not None else self.authenticate(self.token_scopes or None)

    def _checked(self, name):
        self.requests.append((name,))
        if self.suspended or self.token != self.epoch:
            raise LumoAuthAuthenticationError("The access token is invalid or expired")

    def get_identity(self):
        self._checked("identity")
        return {"identity": {"agent_id": "agt_1", "status": "active"}, "capabilities": ["tier:read"]}

    def get_agent_info(self):
        self._checked("userinfo")
        return {"sub": "agt_1", "budget_policy": None}

    def api_request(self, method, path, json=None, timeout=15):
        self.requests.append((method, path, json))
        status, body, headers = self.answers[(method, path)]
        return SimpleNamespace(status_code=status, json=lambda: body, headers=headers)


def guarded(agent):
    clock = FakeClock()
    guard = Guard(backend=LumoAuthBackend(agent), clock=clock, sleep=clock.sleep, notify=lambda message: None,
                  approvals="off", refresh_seconds=30)
    return guard, clock, guard.tool(lambda city: f"sunny in {city}", name="get_weather")


def test_the_snapshot_is_the_identity_the_capabilities_and_the_budget_policy():
    agent = StandInAgent()
    snapshot = LumoAuthBackend(agent).snapshot()
    assert (snapshot.status, snapshot.capabilities, snapshot.agent_id) == ("active", ("tier:read",), "agt_1")
    assert agent.requests == [("token", ("tier:read",)), ("identity",), ("userinfo",)]


def test_calls_run_again_after_a_suspended_agent_is_active_again_with_a_new_token():
    agent = StandInAgent()
    guard, clock, weather = guarded(agent)
    assert weather(city="Oslo") == "sunny in Oslo"
    # Suspension: LumoAuth refuses the token that the client holds, and issues no new one.
    agent.suspended, agent.epoch = True, 1
    clock.advance(31)
    with pytest.raises(SnapshotUnavailable):
        weather(city="Oslo")
    clock.advance(6)
    with pytest.raises(SnapshotUnavailable):
        weather(city="Oslo")
    # Active again: the old token stays refused, so the Guard asks for a new one with the same scopes.
    agent.suspended = False
    agent.requests.clear()
    clock.advance(6)
    assert weather(city="Oslo") == "sunny in Oslo"
    assert agent.requests == [("identity",), ("token", ("tier:read",)), ("identity",), ("userinfo",)]


def test_a_refused_token_that_lumoauth_does_not_replace_is_a_refusal():
    agent = StandInAgent()
    backend = LumoAuthBackend(agent)
    backend.snapshot()
    agent.suspended, agent.epoch = True, 1
    agent.requests.clear()
    with pytest.raises(BackendRefused):
        backend.snapshot()
    # One identity request, one token request, and no second identity request.
    assert agent.requests == [("identity",), ("token", ("tier:read",))]


def test_a_new_token_that_is_refused_too_is_a_refusal_and_is_asked_for_once():
    agent = StandInAgent()
    backend = LumoAuthBackend(agent)
    backend.snapshot()
    agent.epoch = 1
    agent.authenticate = lambda scopes=None: agent.requests.append(("token",)) or True  # a token of the old epoch
    agent.requests.clear()
    with pytest.raises(BackendRefused):
        backend.snapshot()
    assert agent.requests == [("identity",), ("token",), ("identity",)]


def test_an_answer_that_is_no_refusal_of_the_token_asks_for_no_new_token():
    agent = StandInAgent()
    backend = LumoAuthBackend(agent)
    backend.snapshot()
    agent.requests.clear()

    def forbidden():
        raise LumoAuthApiError("forbidden", status_code=403)

    agent.get_identity = forbidden
    with pytest.raises(BackendRefused):
        backend.snapshot()
    assert agent.requests == []

    def down():
        raise LumoAuthApiError("server error", status_code=503)

    agent.get_identity = down
    with pytest.raises(BackendUnavailable):
        backend.snapshot()
    assert agent.requests == []


def test_the_redemption_answer_keeps_the_status_and_the_id_of_lumoauths_record():
    agent = StandInAgent()
    backend = LumoAuthBackend(agent)
    path = "/orgs/acme/api/v1/agents/me/approvals/apr_1/redeem"
    agent.answers[("POST", path)] = (409, {"redeemed": False, "error": "grant_used"}, {})
    assert backend.redeem_approval("apr_1", "ab" * 32) == {"redeemed": False, "error": "grant_used", "http_status": 409}
    agent.answers[("POST", path)] = (200, {"redeemed": True}, {"Lumo-Action-Id": "act_000000000000000000000001, act_0123456789abcdef01234567"})
    answer = backend.redeem_approval("apr_1", "ab" * 32)
    assert (answer["http_status"], answer["redeemed"], answer["action_id"]) == (200, True, "act_0123456789abcdef01234567")
    assert agent.requests[-1] == ("POST", path, {"call_sha256": "ab" * 32})
