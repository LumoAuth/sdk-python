"""Agent token vault: ``list_connections`` and ``get_connection_token`` on
``client.agents`` and on ``LumoAuthAgent``."""

from __future__ import annotations

import datetime
import logging

import pytest

from conftest import FakeResponse, FakeSession
from lumoauth import ConnectionToken, LumoAuth, LumoAuthAgent
from lumoauth.errors import (
    LumoAuthApiError,
    LumoAuthBudgetExceededError,
    LumoAuthNotFoundError,
    LumoAuthPermissionDeniedError,
    LumoAuthValidationError,
)

BASE = "https://app.lumoauth.dev"
ORG = "acme-corp"
API = f"{BASE}/orgs/{ORG}/api/v1"
CONN = "conn_1f3a9c2b7d8e4a5f6b0c1d2e"
CONNECTIONS = {
    "agent": {"agent_id": "agt_7f3c2a19b84e5d60", "name": "Calendar assistant", "status": "active"},
    "connections": [
        {
            "connection_id": CONN,
            "name": "Google Workspace",
            "provider": "google",
            "provider_label": "Google",
            "grant_mode": "authorization_code",
            "scopes": ["openid", "email"],
            "user_delegated": True,
            "machine_grant_status": None,
            "linked_users": 12,
        }
    ],
    "data": [],
    "pagination": {"total": 1},
}
ISSUED = {
    "access_token": "ya29.provider-token-value",
    "token_type": "Bearer",
    "expires_at": "2026-07-01T13:45:00+00:00",
    "scopes": ["openid", "email"],
}


def _agent(fake_session: FakeSession) -> LumoAuthAgent:
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_7f3c2a19b84e5d60", client_secret="s")
    fake_session.queue(FakeResponse(200, {"access_token": "agent.jwt", "token_type": "Bearer", "expires_in": 3600}))
    return agent


def test_list_connections_with_the_agents_token(fake_session: FakeSession):
    agent = _agent(fake_session)
    fake_session.queue(FakeResponse(200, CONNECTIONS))
    connections = agent.list_connections()
    assert connections == CONNECTIONS["connections"]
    method, url, kw = fake_session.last
    assert (method, url) == ("GET", f"{API}/agents/me/connections")
    assert kw["headers"]["Authorization"] == "Bearer agent.jwt"


def test_get_a_token_for_a_user(fake_session: FakeSession, caplog):
    agent = _agent(fake_session)
    fake_session.queue(FakeResponse(200, ISSUED))
    with caplog.at_level(logging.DEBUG):
        token = agent.get_connection_token(CONN, user_id="alice@acme.com")
    assert isinstance(token, ConnectionToken)
    assert (token.access_token, token.token_type, token.scopes) == ("ya29.provider-token-value", "Bearer", ("openid", "email"))
    assert token.expires_at == "2026-07-01T13:45:00+00:00"
    assert token.expires_at_datetime == datetime.datetime(2026, 7, 1, 13, 45, tzinfo=datetime.timezone.utc)
    assert token.raw == ISSUED
    # The third-party token is never shown or logged.
    assert "provider-token-value" not in repr(token)
    assert "provider-token-value" not in caplog.text
    method, url, kw = fake_session.last
    assert (method, url) == ("POST", f"{API}/agents/me/connections/{CONN}/token")
    assert kw["json"] == {"user_id": "alice@acme.com"}
    assert kw["headers"]["Authorization"] == "Bearer agent.jwt"


def test_a_machine_connection_sends_an_empty_body(fake_session: FakeSession):
    client = LumoAuth(base_url=BASE, org_id=ORG, token_provider=lambda: "agent.jwt")
    fake_session.queue(FakeResponse(200, {**ISSUED, "expires_at": None}))
    token = client.agents.get_connection_token(CONN)
    assert token.expires_at is None and token.expires_at_datetime is None
    assert fake_session.last[2]["json"] == {}


def test_a_z_suffix_is_read_as_utc():
    token = ConnectionToken.from_answer({**ISSUED, "expires_at": "2026-07-01T13:45:00Z"})
    assert token.expires_at_datetime == datetime.datetime(2026, 7, 1, 13, 45, tzinfo=datetime.timezone.utc)


@pytest.mark.parametrize(
    "status,body,error",
    [
        (404, {"error": "grant_not_found"}, LumoAuthNotFoundError),
        (403, {"error": "agent_not_allowed"}, LumoAuthPermissionDeniedError),
        (403, {"error": "delegation_not_allowed"}, LumoAuthPermissionDeniedError),
        (403, {"error": "insufficient_scope", "error_description": "narrowed"}, LumoAuthPermissionDeniedError),
        (409, {"error": "grant_revoked"}, LumoAuthApiError),
        (429, {"error": "budget_exceeded", "message": "Agent budget exceeded"}, LumoAuthBudgetExceededError),
    ],
)
def test_vault_answers_raise_the_mapped_error(fake_session: FakeSession, status, body, error):
    client = LumoAuth(base_url=BASE, org_id=ORG, token_provider=lambda: "agent.jwt")
    fake_session.queue(FakeResponse(status, body))
    with pytest.raises(error) as caught:
        client.agents.get_connection_token(CONN, user_id="alice@acme.com")
    assert caught.value.code == body["error"]


def test_the_agent_prefixes_the_message_but_keeps_the_code(fake_session: FakeSession):
    agent = _agent(fake_session)
    fake_session.queue(FakeResponse(404, {"error": "grant_not_found", "message": "No linked credential exists"}))
    with pytest.raises(LumoAuthNotFoundError) as caught:
        agent.get_connection_token(CONN, user_id="alice@acme.com")
    assert caught.value.code == "grant_not_found"
    assert "No linked credential exists" in caught.value.message


def test_arguments_are_checked_before_a_request(fake_session: FakeSession):
    client = LumoAuth(base_url=BASE, org_id=ORG, token_provider=lambda: "agent.jwt")
    with pytest.raises(LumoAuthValidationError):
        client.agents.get_connection_token("")
    with pytest.raises(LumoAuthValidationError):
        client.agents.get_connection_token(CONN, user_id=42)  # type: ignore[arg-type]
    assert fake_session.calls == []


def test_an_answer_without_a_token_or_list_is_refused(fake_session: FakeSession):
    client = LumoAuth(base_url=BASE, org_id=ORG, token_provider=lambda: "agent.jwt")
    fake_session.queue(FakeResponse(200, {"token_type": "Bearer"}), FakeResponse(200, {"agent": {}}))
    with pytest.raises(LumoAuthValidationError):
        client.agents.get_connection_token(CONN)
    with pytest.raises(LumoAuthValidationError):
        client.agents.list_connections()


def test_custom_domain_paths(fake_session: FakeSession):
    client = LumoAuth(custom_domain="auth.acme.com", token_provider=lambda: "agent.jwt")
    fake_session.queue(FakeResponse(200, CONNECTIONS), FakeResponse(200, ISSUED))
    client.agents.list_connections()
    client.agents.get_connection_token(CONN)
    assert [url for _, url, _ in fake_session.calls] == [
        "https://auth.acme.com/api/v1/agents/me/connections",
        f"https://auth.acme.com/api/v1/agents/me/connections/{CONN}/token",
    ]
