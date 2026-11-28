"""Signed authorization responses (JARM): ``verify_authorization_response`` and
the ``response_mode`` option of the FastAPI router."""

from __future__ import annotations

import json
from typing import Any, Dict
from urllib.parse import parse_qs, urlsplit

import pytest

pytest.importorskip("cryptography", reason="JARM responses are verified with cryptography")

from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402

from conftest import FakeResponse, FakeSession  # noqa: E402
from lumoauth import AuthorizationResponse, LumoAuth  # noqa: E402
from lumoauth._jose import b64url_encode, public_jwk, sign  # noqa: E402
from lumoauth.errors import LumoAuthConfigError, LumoAuthTokenError  # noqa: E402
from lumoauth.jarm import AuthorizationResponseVerifier, verify_authorization_response  # noqa: E402

BASE = "https://app.lumoauth.dev"
ORG = "acme-corp"
ISSUER = f"{BASE}/orgs/{ORG}/api/v1"
CLIENT = "client_fapi"
NOW = 1_767_222_000

RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
EC_KEY = ec.generate_private_key(ec.SECP256R1())
JWKS = {
    "keys": [
        {**public_jwk(RSA_KEY.public_key()), "kid": "org-rsa", "use": "sig", "alg": "PS256"},
        {**public_jwk(EC_KEY.public_key()), "kid": "org-ec", "use": "sig", "alg": "ES256"},
    ]
}


def _b64(value: Dict[str, Any]) -> str:
    return b64url_encode(json.dumps(value, separators=(",", ":")).encode())


def make_response(claims: Dict[str, Any] = None, *, alg="PS256", kid="org-rsa", key=None, header=None) -> str:
    payload = {"code": "code-1", "state": "st-1", "iss": ISSUER, "aud": CLIENT, "iat": NOW, "exp": NOW + 600}
    payload.update(claims or {})
    head = header or {"alg": alg, "kid": kid, "typ": "JWT"}
    signing_input = f"{_b64(head)}.{_b64(payload)}"
    if alg in ("none", "HS256"):
        return f"{signing_input}.{b64url_encode(b'sig')}"
    signature = sign(key or (RSA_KEY if alg.startswith(("PS", "RS")) else EC_KEY), alg, signing_input.encode())
    return f"{signing_input}.{b64url_encode(signature)}"


def verifier() -> AuthorizationResponseVerifier:
    return AuthorizationResponseVerifier(ISSUER, client_id=CLIENT, jwks=JWKS)


@pytest.mark.parametrize("alg,kid", [("PS256", "org-rsa"), ("ES256", "org-ec")])
def test_a_valid_response_gives_the_code_and_the_state(alg, kid):
    answer = verifier().verify(make_response(alg=alg, kid=kid), expected_state="st-1", now=NOW)
    assert isinstance(answer, AuthorizationResponse)
    assert answer.ok and (answer.code, answer.state, answer.iss, answer.error) == ("code-1", "st-1", ISSUER, None)
    assert answer.params == {"code": "code-1", "state": "st-1", "iss": ISSUER}
    assert answer.claims["aud"] == CLIENT
    assert "code-1" not in repr(answer)


def test_an_error_response_is_returned_after_verification():
    response = make_response({"code": None, "error": "access_denied", "error_description": "The user denied"})
    answer = verifier().verify(response, expected_state="st-1", now=NOW)
    assert not answer.ok
    assert (answer.error, answer.error_description, answer.code) == ("access_denied", "The user denied", None)


def _refused(response: str, code: str, **kwargs) -> None:
    with pytest.raises(LumoAuthTokenError) as caught:
        verifier().verify(response, now=kwargs.pop("now", NOW), **kwargs)
    assert caught.value.code == code, caught.value.message


def test_alg_none_and_hmac_are_refused():
    _refused(make_response(alg="none"), "RESPONSE_BAD_ALG")
    _refused(make_response(alg="HS256"), "RESPONSE_BAD_ALG")
    _refused(make_response(header={"kid": "org-rsa"}), "RESPONSE_BAD_ALG")


def test_a_forged_or_tampered_response_is_refused():
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    _refused(make_response(key=other), "RESPONSE_BAD_SIGNATURE")
    head, payload, sig = make_response().split(".")
    tampered = _b64({"code": "stolen", "state": "st-1", "iss": ISSUER, "aud": CLIENT, "exp": NOW + 600})
    _refused(f"{head}.{tampered}.{sig}", "RESPONSE_BAD_SIGNATURE")
    # A key of another type than the alg says.
    _refused(make_response(alg="PS256", kid="org-ec", key=RSA_KEY), "RESPONSE_BAD_ALG")


def test_claims_are_checked():
    _refused(make_response({"iss": "https://evil.example.com"}), "RESPONSE_WRONG_ISSUER")
    _refused(make_response({"aud": "client_other"}), "RESPONSE_WRONG_AUDIENCE")
    _refused(make_response({"exp": NOW - 61}), "RESPONSE_EXPIRED")
    _refused(make_response({"exp": None}), "RESPONSE_MALFORMED")
    _refused(make_response({"code": None}), "RESPONSE_MALFORMED")
    _refused(make_response(), "RESPONSE_STATE_MISMATCH", expected_state="st-other")
    _refused("not-a-jwt", "RESPONSE_MALFORMED")
    _refused(make_response(kid="unknown"), "TOKEN_UNKNOWN_KEY")


def test_aud_as_a_list_and_the_skew():
    assert verifier().verify(make_response({"aud": [CLIENT, "x"]}), now=NOW).ok
    assert verifier().verify(make_response({"exp": NOW - 30}), now=NOW).ok


def test_the_shortcut_and_the_configuration():
    assert verify_authorization_response(make_response(), client_id=CLIENT, issuer=ISSUER, jwks=JWKS, now=NOW).ok
    with pytest.raises(LumoAuthConfigError):
        AuthorizationResponseVerifier(ISSUER, client_id="", jwks=JWKS)


def test_the_auth_namespace_reads_the_keys_through_discovery(fake_session: FakeSession):
    fake_session.queue(
        FakeResponse(200, {"issuer": ISSUER, "jwks_uri": f"{ISSUER}/.well-known/jwks.json"}),
        FakeResponse(200, JWKS),
    )
    auth = LumoAuth(base_url=BASE, org_id=ORG, client_id=CLIENT).auth
    assert auth.verify_authorization_response(make_response(), expected_state="st-1", now=NOW).code == "code-1"
    assert [url for _, url, _ in fake_session.calls] == [
        f"{ISSUER}/.well-known/openid-configuration",
        f"{ISSUER}/.well-known/jwks.json",
    ]
    # The keys are cached: a second response needs no request.
    auth.verify_authorization_response(make_response(), now=NOW)
    assert len(fake_session.calls) == 2


def test_the_auth_namespace_on_a_custom_domain(fake_session: FakeSession):
    domain = "https://auth.acme.com"
    fake_session.queue(FakeResponse(200, {"issuer": domain, "jwks_uri": f"{domain}/api/v1/.well-known/jwks.json"}), FakeResponse(200, JWKS))
    auth = LumoAuth(custom_domain="auth.acme.com", client_id=CLIENT).auth
    assert auth.verify_authorization_response(make_response({"iss": domain}), now=NOW).ok
    assert fake_session.calls[0][1] == f"{domain}/api/v1/.well-known/openid-configuration"


# ── FastAPI router: response_mode ─────────────────────────────────────

pytest.importorskip("fastapi", reason="needs fastapi")
pytest.importorskip("httpx", reason="FastAPI's TestClient needs httpx")

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from lumoauth.fastapi import LumoAuthFastAPI  # noqa: E402

TOKENS = {"access_token": "at-1", "token_type": "Bearer", "expires_in": 3600, "scope": "openid", "id_token": "id-1"}


class MemorySession:
    def __init__(self, app: Any) -> None:
        self.app = app
        self.store: Dict[str, Any] = {}

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] in ("http", "websocket"):
            scope["session"] = self.store
        await self.app(scope, receive, send)


def _router(**options):
    cfg = LumoAuthFastAPI(base_url=BASE, organization=ORG, client_id=CLIENT, client_secret="s", **options)
    app = FastAPI()
    app.include_router(cfg.router(), prefix="/auth")
    session = MemorySession(app)
    return cfg, session, TestClient(session, follow_redirects=False)


def _start(client: TestClient) -> str:
    r = client.get("/auth/login")
    query = parse_qs(urlsplit(r.headers["location"]).query)
    assert query["response_mode"] == ["query.jwt"]
    return query["state"][0]


def _keys(fake_session: FakeSession) -> None:
    fake_session.queue(
        FakeResponse(200, {"issuer": ISSUER, "jwks_uri": f"{ISSUER}/.well-known/jwks.json"}),
        FakeResponse(200, JWKS),
    )


def test_router_verifies_the_signed_response_before_it_uses_the_code(fake_session: FakeSession):
    _, session, client = _router(response_mode="query.jwt")
    state = _start(client)
    _keys(fake_session)
    fake_session.queue(FakeResponse(200, TOKENS), FakeResponse(200, {"sub": "user-1"}))
    response = make_response({"state": state, "exp": 4_000_000_000})
    r = client.get("/auth/callback", params={"response": response})
    assert r.status_code == 302, r.text
    token_call = fake_session.calls[2]
    assert token_call[1] == f"{ISSUER}/oauth/token" and token_call[2]["data"]["code"] == "code-1"
    assert session.store["__lumoauth"]["user"] == {"sub": "user-1"}


def test_router_refuses_a_plain_code_when_it_asked_for_a_signed_response(fake_session: FakeSession):
    _, _, client = _router(response_mode="jwt")
    r = client.get("/auth/login")
    state = parse_qs(urlsplit(r.headers["location"]).query)["state"][0]
    r = client.get("/auth/callback", params={"code": "code-1", "state": state})
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_request"
    assert fake_session.calls == []


def test_router_refuses_a_forged_response_and_shows_an_error_response(fake_session: FakeSession):
    _, _, client = _router(response_mode="query.jwt")
    state = _start(client)
    _keys(fake_session)
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    r = client.get("/auth/callback", params={"response": make_response({"state": state, "exp": 4_000_000_000}, key=other)})
    assert r.status_code == 400 and r.json()["error"] == "invalid_response"
    denied = make_response({"state": state, "code": None, "error": "access_denied", "error_description": "No", "exp": 4_000_000_000})
    r = client.get("/auth/callback", params={"response": denied})
    assert r.status_code == 400 and r.json() == {"error": "access_denied", "error_description": "No"}
    # Only the key lookups were sent: no code was exchanged.
    assert all("/oauth/token" not in url for _, url, _ in fake_session.calls)


def test_router_refuses_a_response_for_another_sign_in(fake_session: FakeSession):
    _, _, client = _router(response_mode="query.jwt")
    _start(client)
    _keys(fake_session)
    r = client.get("/auth/callback", params={"response": make_response({"state": "other", "exp": 4_000_000_000})})
    assert r.status_code == 400 and r.json()["error"] == "invalid_response"


def test_router_answers_503_when_the_keys_cannot_be_read(fake_session: FakeSession):
    _, _, client = _router(response_mode="query.jwt")
    state = _start(client)
    fake_session.queue(FakeResponse(503, {"error": "down"}), FakeResponse(503, {"error": "down"}))
    r = client.get("/auth/callback", params={"response": make_response({"state": state, "exp": 4_000_000_000})})
    assert r.status_code == 503


@pytest.mark.parametrize("mode", ["form_post.jwt", "fragment.jwt", "form_post", "nonsense"])
def test_router_refuses_a_response_mode_that_its_get_callback_cannot_read(mode):
    with pytest.raises(LumoAuthConfigError):
        LumoAuthFastAPI(base_url=BASE, organization=ORG, client_id=CLIENT, response_mode=mode)
