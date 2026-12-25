"""RFC 7591 dynamic client registration and the RFC 7592 read."""

from __future__ import annotations

import pytest

from conftest import FakeResponse, FakeSession
from lumoauth import ClientRegistration, LumoAuth
from lumoauth.errors import (
    LumoAuthAuthenticationError,
    LumoAuthPermissionDeniedError,
    LumoAuthValidationError,
)

BASE = "https://app.lumoauth.dev"
ORG = "acme-corp"
API = f"{BASE}/orgs/{ORG}/api/v1"
CLIENT_ID = "lumo_3f9a2c7e1b5d4086a2e1c9b7"
METADATA = {
    "client_name": "Acme MCP client",
    "redirect_uris": ["http://127.0.0.1:33418/callback"],
    "grant_types": ["authorization_code", "refresh_token"],
    "token_endpoint_auth_method": "none",
}
REGISTERED = {
    **METADATA,
    "client_id": CLIENT_ID,
    "client_id_issued_at": 1767222000,
    "client_secret": "cs_very_secret_value",
    "client_secret_expires_at": 0,
    "registration_access_token": "rat_very_secret_value",
    "registration_client_uri": f"{API}/connect/register/{CLIENT_ID}",
}


def _client(**options) -> LumoAuth:
    options.setdefault("base_url", BASE)
    options.setdefault("org_id", ORG)
    return LumoAuth(**options)


def _without_trace(headers):
    """The headers without the W3C traceparent, which every request carries."""
    return {name: value for name, value in headers.items() if name != "traceparent"}


def test_register_with_an_initial_access_token(fake_session: FakeSession):
    fake_session.queue(FakeResponse(201, REGISTERED))
    reg = _client(api_key="lmk_not_sent").auth.register_client(METADATA, initial_access_token="iat_1")

    assert isinstance(reg, ClientRegistration)
    assert (reg.client_id, reg.client_secret, reg.registration_access_token) == (
        CLIENT_ID, "cs_very_secret_value", "rat_very_secret_value",
    )
    assert reg.registration_client_uri == REGISTERED["registration_client_uri"]
    assert (reg.client_secret_expires_at, reg.client_id_issued_at) == (0, 1767222000)
    assert reg.metadata == REGISTERED
    # Neither secret appears when the result is printed or logged.
    assert "very_secret" not in repr(reg) and "very_secret" not in str(reg)

    method, url, kw = fake_session.last
    assert (method, url) == ("POST", f"{API}/connect/register")
    assert kw["json"] == METADATA
    assert kw["headers"]["Authorization"] == "Bearer iat_1"
    assert "X-API-Key" not in kw["headers"]


def test_register_with_the_api_key_and_with_nothing(fake_session: FakeSession):
    fake_session.queue(FakeResponse(201, REGISTERED), FakeResponse(201, REGISTERED))
    _client(api_key="lmk_admin").auth.register_client(METADATA)
    assert _without_trace(fake_session.last[2]["headers"]) == {"X-API-Key": "lmk_admin"}
    _client(token_provider=lambda: "agent.token.not.sent").auth.register_client(METADATA)
    assert _without_trace(fake_session.last[2]["headers"]) == {}


def test_register_needs_metadata(fake_session: FakeSession):
    with pytest.raises(LumoAuthValidationError):
        _client().auth.register_client([])  # type: ignore[arg-type]
    assert fake_session.calls == []


def test_register_maps_the_refusals(fake_session: FakeSession):
    fake_session.queue(
        FakeResponse(403, {"error": "access_denied", "error_description": "Dynamic client registration is not enabled for this organization."}),
        FakeResponse(400, {"error": "invalid_client_metadata", "error_description": "grant_types: implicit is not supported"}),
    )
    with pytest.raises(LumoAuthPermissionDeniedError):
        _client().auth.register_client(METADATA)
    with pytest.raises(Exception) as caught:
        _client().auth.register_client({**METADATA, "grant_types": ["implicit"]})
    assert caught.value.code == "invalid_client_metadata"


def test_an_answer_without_a_client_id_is_refused(fake_session: FakeSession):
    fake_session.queue(FakeResponse(201, {"client_name": "x"}))
    with pytest.raises(LumoAuthValidationError):
        _client().auth.register_client(METADATA)


def test_read_the_configuration_with_the_registration_access_token(fake_session: FakeSession):
    stored = {k: v for k, v in REGISTERED.items() if k not in ("client_secret", "registration_access_token")}
    fake_session.queue(FakeResponse(200, stored), FakeResponse(200, stored))
    auth = _client(api_key="lmk_not_sent").auth
    assert auth.get_client_configuration(CLIENT_ID, "rat_1") == stored
    method, url, kw = fake_session.last
    assert (method, url) == ("GET", f"{API}/connect/register/{CLIENT_ID}")
    assert _without_trace(kw["headers"]) == {"Authorization": "Bearer rat_1"}

    reg = ClientRegistration.from_answer(REGISTERED)
    auth.get_client_configuration(reg)
    assert _without_trace(fake_session.last[2]["headers"]) == {"Authorization": "Bearer rat_very_secret_value"}


def test_read_on_a_custom_domain(fake_session: FakeSession):
    fake_session.queue(FakeResponse(200, {"client_id": CLIENT_ID}))
    LumoAuth(custom_domain="auth.acme.com").auth.get_client_configuration(CLIENT_ID, "rat_1")
    assert fake_session.last[1] == f"https://auth.acme.com/api/v1/connect/register/{CLIENT_ID}"


def test_read_refusals(fake_session: FakeSession):
    with pytest.raises(LumoAuthValidationError):
        _client().auth.get_client_configuration(CLIENT_ID, "")
    with pytest.raises(LumoAuthValidationError):
        _client().auth.get_client_configuration("", "rat")
    fake_session.queue(FakeResponse(401, {"error": "invalid_token", "error_description": "Invalid registration access token"}))
    with pytest.raises(LumoAuthAuthenticationError) as caught:
        _client().auth.get_client_configuration(CLIENT_ID, "rat_wrong")
    assert caught.value.code == "invalid_token"
