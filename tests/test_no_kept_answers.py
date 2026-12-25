"""No client keeps the answer of an authorization question.

``sdk-contract/vectors/permission-cache.json``: by default every check is a
request to LumoAuth, so a permission that was revoked stops working at the
next check. The Python SDK offers no cache option (``offered_by.python`` is
null), so this holds for every client.
"""

from __future__ import annotations

from typing import Any, Callable, Dict

import pytest

from conftest import FakeResponse, FakeSession, load_vector
from lumoauth import LumoAuth, LumoAuthAgent

BASE = "https://auth.example.com"
ORG = "acme-corp"
VECTOR = load_vector("permission-cache.json")


@pytest.fixture()
def client(fake_session: FakeSession) -> LumoAuth:
    return LumoAuth(base_url=BASE, org_id=ORG, api_key="lmk_test")


def test_the_contract_names_no_cache_option_for_python():
    assert VECTOR["offered_by"]["python"] is None
    with pytest.raises(TypeError):
        LumoAuth(base_url=BASE, org_id=ORG, api_key="lmk_test", cache={"ttl": 60000})  # type: ignore[call-arg]


def test_two_equal_permission_checks_are_two_requests(client: LumoAuth, fake_session: FakeSession):
    fake_session.queue(FakeResponse(200, {"allowed": True}), FakeResponse(200, {"allowed": True}))
    assert client.permissions.check("document.edit") is True
    assert client.permissions.check("document.edit") is True
    assert len(fake_session.calls) == 2
    first, second = fake_session.calls
    assert first[1] == second[1] and first[2]["json"] == second[2]["json"] == {"permission": "document.edit"}


def test_a_revoked_permission_stops_at_the_next_check(client: LumoAuth, fake_session: FakeSession):
    fake_session.queue(FakeResponse(200, {"allowed": True}), FakeResponse(200, {"allowed": False}))
    assert client.permissions.check("document.edit", {"resource_id": "doc-1"}, user_id="u1") is True
    assert client.permissions.check("document.edit", {"resource_id": "doc-1"}, user_id="u1") is False


def test_a_new_grant_shows_at_the_next_check(client: LumoAuth, fake_session: FakeSession):
    fake_session.queue(FakeResponse(200, {"allowed": False}), FakeResponse(200, {"allowed": True}))
    assert client.permissions.check("document.edit") is False
    assert client.permissions.check("document.edit") is True


def test_one_client_with_a_token_per_request_never_gives_one_user_the_answer_of_another(fake_session: FakeSession):
    tokens = iter(["tok_A", "tok_B"])
    backend = LumoAuth(base_url=BASE, org_id=ORG, token_provider=lambda: next(tokens))
    fake_session.queue(FakeResponse(200, {"allowed": True}), FakeResponse(200, {"allowed": False}))
    assert backend.permissions.check("document.edit") is True      # user A
    assert backend.permissions.check("document.edit") is False     # user B gets a new request
    sent = [call[2]["headers"]["Authorization"] for call in fake_session.calls]
    assert sent == ["Bearer tok_A", "Bearer tok_B"]


QUESTIONS: Dict[str, Callable[[LumoAuth], Any]] = {
    "permissions.check_detailed": lambda c: c.permissions.check_detailed("document.edit"),
    "permissions.check_bulk": lambda c: c.permissions.check_bulk(["document.edit", "document.delete"]),
    "permissions.check_any": lambda c: c.permissions.check_any(["document.edit", "document.admin"]),
    "permissions.check_all": lambda c: c.permissions.check_all(["document.read", "document.edit"]),
    "zanzibar.check": lambda c: c.zanzibar.check("document:1", "viewer", "user:alice"),
    "abac.check": lambda c: c.abac.check("document", "read", "doc-1"),
    "abac.is_allowed": lambda c: c.abac.is_allowed("document", "read", "doc-1"),
    "agents.ask": lambda c: c.agents.ask("document:read"),
    "agents.is_allowed": lambda c: c.agents.is_allowed("document:read"),
}


@pytest.mark.parametrize("name", sorted(QUESTIONS))
def test_two_equal_questions_are_two_requests(name: str, fake_session: FakeSession):
    asker = LumoAuth(base_url=BASE, org_id=ORG, token_provider=lambda: "tok_A")
    answer = {"allowed": True, "results": {"document.edit": True, "document.delete": False}}
    fake_session.queue(FakeResponse(200, answer), FakeResponse(200, answer))
    QUESTIONS[name](asker)
    QUESTIONS[name](asker)
    assert len(fake_session.calls) == 2
    assert fake_session.calls[0][1] == fake_session.calls[1][1]


def test_two_equal_asks_of_an_agent_are_two_requests(fake_session: FakeSession):
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_client", client_secret="agt_secret")
    fake_session.queue(
        FakeResponse(200, {"access_token": "agent-token", "token_type": "Bearer", "expires_in": 3600}),
        FakeResponse(200, {"allowed": True, "action_id": "act_1"}),
        FakeResponse(200, {"allowed": False, "action_id": "act_2"}),
        FakeResponse(200, {"allowed": False, "action_id": "act_3"}),
    )
    assert agent.ask("document:read")["allowed"] is True
    assert agent.ask("document:read")["allowed"] is False
    assert agent.is_allowed("document:read") is False
    asks = [call for call in fake_session.calls if call[1].endswith("/ask")]
    assert len(asks) == 3


def test_an_error_is_not_kept(client: LumoAuth, fake_session: FakeSession):
    fake_session.queue(FakeResponse(503, {"error": "unavailable"}), FakeResponse(200, {"allowed": True}))
    with pytest.raises(Exception):
        client.permissions.check("document.edit")
    assert client.permissions.check("document.edit") is True
    assert len(fake_session.calls) == 2
