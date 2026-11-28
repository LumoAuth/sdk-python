"""Token introspection (RFC 7662): ``client.auth.introspect``, and the client
authentication that the new token-endpoint family of calls shares."""

from __future__ import annotations

import base64
import json

import pytest

from conftest import FakeResponse, FakeSession
from lumoauth import ClientAssertionSigner, LumoAuth, TokenIntrospection
from lumoauth._jose import split_jws
from lumoauth.errors import (
    LumoAuthApiError,
    LumoAuthAuthenticationError,
    LumoAuthConfigError,
    LumoAuthValidationError,
)

BASE = "https://app.lumoauth.dev"
ORG = "acme-corp"
ISSUER = f"{BASE}/orgs/{ORG}/api/v1"
INTROSPECT = f"{ISSUER}/oauth/introspect"

ACTIVE = {
    "active": True,
    "token_type": "Bearer",
    "scope": "orders:read orders:write",
    "client_id": "client_orders_api",
    "sub": "8d0c6a4e-0a5b-4b7a-9a43-2f1c3b7d9e01",
    "username": "ada@acme.com",
    "exp": 1767225600,
    "iat": 1767222000,
    "iss": ISSUER,
    "aud": ["https://orders.acme.com", "client_orders_api"],
    "jti": "at_7c1e9a3f",
}


def _client(**options) -> LumoAuth:
    options.setdefault("base_url", BASE)
    options.setdefault("org_id", ORG)
    return LumoAuth(**options)


def _basic(header: str):
    assert header.startswith("Basic ")
    return base64.b64decode(header[len("Basic "):]).decode().split(":", 1)


def test_introspect_returns_the_typed_answer(fake_session: FakeSession):
    fake_session.queue(FakeResponse(200, ACTIVE))
    client = _client(api_key="lmk_not_sent", client_id="client_orders_api", client_secret="s3cret")
    info = client.auth.introspect("eyJ.access.token", token_type_hint="access_token")

    assert isinstance(info, TokenIntrospection)
    assert info.active is True
    assert info.scopes == ["orders:read", "orders:write"]
    assert info.audiences == ("https://orders.acme.com", "client_orders_api")
    assert (info.sub, info.username, info.client_id) == (ACTIVE["sub"], "ada@acme.com", "client_orders_api")
    assert (info.exp, info.iat, info.jti, info.iss) == (1767225600, 1767222000, "at_7c1e9a3f", ISSUER)
    assert info.raw == ACTIVE

    method, url, kw = fake_session.last
    assert (method, url) == ("POST", INTROSPECT)
    assert kw["data"] == {"token": "eyJ.access.token", "token_type_hint": "access_token"}
    # Client authentication as at the token endpoint: HTTP Basic by default,
    # with the client's configured ID and secret; never the API key.
    assert _basic(kw["headers"]["Authorization"]) == ["client_orders_api", "s3cret"]
    assert "X-API-Key" not in kw["headers"]


def test_an_inactive_token_is_a_result_not_an_error(fake_session: FakeSession):
    fake_session.queue(FakeResponse(200, {"active": False}))
    info = _client(client_id="c", client_secret="s").auth.introspect("revoked")
    assert info.active is False
    assert info.scopes == [] and info.audiences == () and info.sub is None


def test_client_secret_post_puts_the_credentials_in_the_form(fake_session: FakeSession):
    fake_session.queue(FakeResponse(200, {"active": False}))
    _client().auth.introspect(
        "t", client_id="client_a", client_secret="s", client_auth_method="client_secret_post"
    )
    kw = fake_session.last[2]
    assert kw["data"] == {"token": "t", "client_id": "client_a", "client_secret": "s"}
    assert "Authorization" not in kw["headers"]


def test_an_explicit_client_id_does_not_take_the_configured_secret(fake_session: FakeSession):
    fake_session.queue(FakeResponse(200, {"active": False}))
    _client(client_id="client_default", client_secret="default-secret").auth.introspect(
        "t", client_id="client_other"
    )
    kw = fake_session.last[2]
    assert kw["data"] == {"token": "t", "client_id": "client_other"}
    assert "Authorization" not in kw["headers"]


def test_private_key_jwt_signs_an_assertion_for_the_issuer(fake_session: FakeSession):
    signer = ClientAssertionSigner.generate("ES256", key_id="k1")
    fake_session.queue(FakeResponse(200, {"active": False}), FakeResponse(200, {"active": False}))
    auth = _client().auth
    auth.introspect("t", client_id="client_a", client_assertion=signer)
    first = fake_session.last[2]["data"]
    auth.introspect("t", client_id="client_a", client_assertion=signer)
    second = fake_session.last[2]["data"]

    assert first["client_id"] == "client_a"
    assert first["client_assertion_type"] == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    header, claims, _, _ = split_jws(first["client_assertion"])
    assert header["typ"] == "client-authentication+jwt" and header["kid"] == "k1"
    assert (claims["iss"], claims["sub"], claims["aud"]) == ("client_a", "client_a", ISSUER)
    # A new assertion for every request: each one works once.
    assert first["client_assertion"] != second["client_assertion"]


def test_a_function_can_supply_the_assertion(fake_session: FakeSession):
    fake_session.queue(FakeResponse(200, {"active": False}))
    _client().auth.introspect("t", client_id="client_a", client_assertion=lambda: "signed.jwt.value")
    assert fake_session.last[2]["data"]["client_assertion"] == "signed.jwt.value"


def test_custom_domain_assertion_audience_is_the_domain(fake_session: FakeSession):
    signer = ClientAssertionSigner.generate("ES256")
    fake_session.queue(FakeResponse(200, {"active": False}))
    LumoAuth(custom_domain="auth.acme.com").auth.introspect("t", client_id="c", client_assertion=signer)
    method, url, kw = fake_session.last
    assert url == "https://auth.acme.com/api/v1/oauth/introspect"
    assert split_jws(kw["data"]["client_assertion"])[1]["aud"] == "https://auth.acme.com"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"client_id": "c", "client_secret": "s", "client_assertion": "a"},
        {"client_secret": "s"},
        {"client_id": "c", "client_secret": "s", "client_auth_method": "tls_client_auth"},
    ],
)
def test_refused_combinations_send_nothing(fake_session: FakeSession, kwargs):
    with pytest.raises(LumoAuthValidationError):
        _client().auth.introspect("t", **kwargs)
    assert fake_session.calls == []


def test_no_client_at_all_is_a_configuration_error(fake_session: FakeSession):
    with pytest.raises(LumoAuthConfigError):
        _client().auth.introspect("t")
    with pytest.raises(LumoAuthValidationError):
        _client(client_id="c").auth.introspect("")
    assert fake_session.calls == []


@pytest.mark.parametrize("status", [400, 401])
def test_invalid_client_is_an_authentication_error_on_400_and_401(fake_session: FakeSession, status):
    fake_session.queue(
        FakeResponse(status, {"error": "invalid_client", "error_description": "Client authentication failed"})
    )
    with pytest.raises(LumoAuthAuthenticationError) as caught:
        _client(client_id="c", client_secret="wrong").auth.introspect("t")
    assert caught.value.status_code == status
    assert caught.value.code == "invalid_client"
    assert caught.value.message == "Client authentication failed"


def test_another_400_stays_an_api_error(fake_session: FakeSession):
    fake_session.queue(FakeResponse(400, {"error": "invalid_request", "error_description": "token parameter is required"}))
    with pytest.raises(LumoAuthApiError) as caught:
        _client(client_id="c", client_secret="s").auth.introspect("t")
    assert not isinstance(caught.value, LumoAuthAuthenticationError)
    assert caught.value.code == "invalid_request"


def test_an_answer_without_active_is_refused(fake_session: FakeSession):
    fake_session.queue(FakeResponse(200, {"sub": "x"}))
    with pytest.raises(LumoAuthValidationError):
        _client(client_id="c", client_secret="s").auth.introspect("t")


def test_the_secret_is_not_in_the_repr():
    client = _client(client_id="client_orders_api", client_secret="s3cret-value")
    assert "s3cret-value" not in repr(client.auth)
    assert "s3cret-value" not in json.dumps(vars(client), default=repr)
