"""A FAPI 2.0 sign-in through the FastAPI router: private_key_jwt (or client
attestation), a signed request object pushed with use_par, a signed response,
and DPoP on PAR, the code exchange, the refresh, userinfo and the session's own
API calls. Also: the ID token is kept across a refresh."""

from __future__ import annotations

import time
from typing import Any, Dict
from urllib.parse import parse_qs, urlsplit

import pytest

pytest.importorskip("fastapi", reason="needs fastapi")
pytest.importorskip("httpx", reason="FastAPI's TestClient needs httpx")
pytest.importorskip("cryptography", reason="FAPI needs cryptography")

from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from fastapi import Depends, FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from conftest import FakeResponse, FakeSession  # noqa: E402
from lumoauth import ClientAssertionSigner, ClientAttestation  # noqa: E402
from lumoauth._jose import split_jws  # noqa: E402
from lumoauth.client_attestation import ATTESTATION_POP_HEADER  # noqa: E402
from lumoauth.dpop import DpopKey, access_token_hash  # noqa: E402
from lumoauth.errors import LumoAuthConfigError  # noqa: E402
from lumoauth.fastapi import LumoAuthFastAPI  # noqa: E402

from test_client_attestation import attestation_for  # noqa: E402
from test_jarm import ISSUER, JWKS, make_response  # noqa: E402

BASE = "https://app.lumoauth.dev"
ORG = "acme-corp"
CLIENT = "client_fapi"
REQUEST_URI = "urn:ietf:params:oauth:request_uri:abc"
TOKENS = {
    "access_token": "at-1",
    "refresh_token": "rt-1",
    "id_token": "id-1",
    "token_type": "DPoP",
    "scope": "openid profile",
    "expires_in": 3600,
}


class MemorySession:
    def __init__(self, app: Any) -> None:
        self.app = app
        self.store: Dict[str, Any] = {}

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] in ("http", "websocket"):
            scope["session"] = self.store
        await self.app(scope, receive, send)


@pytest.fixture()
def signer():
    return ClientAssertionSigner.generate("PS256", key_id="app-key-1")


@pytest.fixture()
def dpop_key():
    return DpopKey.generate()


def _fapi(signer, dpop_key, **options) -> LumoAuthFastAPI:
    options.setdefault("client_assertion", signer)
    return LumoAuthFastAPI(
        base_url=BASE,
        organization=ORG,
        client_id=CLIENT,
        request_object_key=signer,
        use_par=True,
        response_mode="query.jwt",
        dpop=dpop_key,
        **options,
    )


def _app(cfg: LumoAuthFastAPI):
    app = FastAPI()
    app.include_router(cfg.router(), prefix="/auth")

    @app.get("/api/token")
    def token(access_token: str = Depends(cfg.access_token)):
        return {"access_token": access_token}

    @app.get("/api/orders")
    def orders(api=Depends(cfg.api_client)):
        r = api.request(
            "GET", "https://orders.acme.com/v1/orders?open=1", allowed_origins=["https://orders.acme.com"]
        )
        return {"status": r.status_code}

    session = MemorySession(app)
    return session, TestClient(session, follow_redirects=False)


def _sign_in(client: TestClient, fake_session: FakeSession) -> str:
    fake_session.queue(FakeResponse(201, {"request_uri": REQUEST_URI, "expires_in": 600}))
    r = client.get("/auth/login")
    assert r.status_code == 302, r.text
    state = split_jws(fake_session.calls[-1][2]["data"]["request"])[1]["state"]
    fake_session.queue(
        FakeResponse(200, {"issuer": ISSUER, "jwks_uri": f"{ISSUER}/.well-known/jwks.json"}),
        FakeResponse(200, JWKS),
        FakeResponse(200, TOKENS),
        FakeResponse(200, {"sub": "user-1", "email": "ada@acme.com"}),
    )
    r = client.get("/auth/callback", params={"response": make_response({"state": state, "exp": int(time.time()) + 300})})
    assert r.status_code == 302, r.text
    return state


def _proof(kw) -> Dict[str, Any]:
    header, claims, _, _ = split_jws(kw["headers"]["DPoP"])
    assert header["typ"] == "dpop+jwt"
    return claims


# ── Setup refusals ────────────────────────────────────────────────────


def test_unsafe_combinations_are_refused_at_setup(signer, dpop_key):
    key = ec.generate_private_key(ec.SECP256R1())
    attestation = ClientAttestation(attestation_for(key), key)
    base = {"base_url": BASE, "organization": ORG, "client_id": CLIENT}
    cases = [
        {"client_secret": "s", "client_assertion": signer},  # a secret next to a signer
        {"client_secret": "s", "client_attestation": attestation},
        {"client_assertion": signer, "client_attestation": attestation},
        {"client_assertion": "eyJ.one.assertion"},  # one hand-signed assertion works once
        {"client_attestation": attestation.headers(ISSUER)},  # one proof works once
        {"request_object_key": signer},  # a request object goes in a pushed request
        {"dpop": "yes"},
    ]
    for options in cases:
        with pytest.raises(LumoAuthConfigError):
            LumoAuthFastAPI(**base, **options)


# ── The sign-in ───────────────────────────────────────────────────────


def test_login_pushes_a_signed_request_object_with_a_key_and_dpop(fake_session: FakeSession, signer, dpop_key):
    session, client = _app(_fapi(signer, dpop_key))
    fake_session.queue(FakeResponse(201, {"request_uri": REQUEST_URI, "expires_in": 600}))
    r = client.get("/auth/login?acr_values=urn:lumoauth:acr:mfa")
    location = urlsplit(r.headers["location"])
    assert parse_qs(location.query) == {"client_id": [CLIENT], "request_uri": [REQUEST_URI]}

    method, url, kw = fake_session.last
    assert url == f"{ISSUER}/oauth/par"
    form = kw["data"]
    assert "client_secret" not in form and "Authorization" not in kw["headers"]
    assert form["client_id"] == CLIENT
    header, claims, _, _ = split_jws(form["request"])
    assert (header["typ"], header["alg"], header["kid"]) == ("oauth-authz-req+jwt", "PS256", "app-key-1")
    flow = session.store["__lumoauth"]["flow"]
    assert (claims["iss"], claims["aud"], claims["client_id"]) == (CLIENT, ISSUER, CLIENT)
    assert claims["state"] == flow["state"] and claims["redirect_uri"] == flow["redirect_uri"]
    assert claims["response_mode"] == "query.jwt" and claims["code_challenge_method"] == "S256"
    assert claims["acr_values"] == "urn:lumoauth:acr:mfa"
    # Only the request object: the parameters are not repeated outside it.
    assert set(form) == {"request", "client_id", "client_assertion_type", "client_assertion"}
    assert split_jws(form["client_assertion"])[1]["aud"] == ISSUER
    assert _proof(kw)["htu"] == f"{ISSUER}/oauth/par"


def test_callback_exchanges_the_code_with_a_new_assertion_and_dpop(fake_session: FakeSession, signer, dpop_key):
    session, client = _app(_fapi(signer, dpop_key))
    _sign_in(client, fake_session)
    par, _, _, token_call, userinfo_call = fake_session.calls
    form = token_call[2]["data"]
    assert token_call[1] == f"{ISSUER}/oauth/token" and form["grant_type"] == "authorization_code"
    assert form["code"] == "code-1" and form["code_verifier"]
    assert split_jws(form["client_assertion"])[1]["jti"] != split_jws(par[2]["data"]["client_assertion"])[1]["jti"]
    assert "client_secret" not in form
    assert _proof(token_call[2])["htu"] == f"{ISSUER}/oauth/token"
    # userinfo with the DPoP-bound token: the DPoP scheme and a proof with ath.
    assert userinfo_call[1] == f"{ISSUER}/oauth/userinfo"
    assert userinfo_call[2]["headers"]["Authorization"] == "DPoP at-1"
    assert _proof(userinfo_call[2])["ath"] == access_token_hash("at-1")
    tokens = session.store["__lumoauth"]["tokens"]
    assert tokens["token_type"] == "DPoP" and tokens["id_token"] == "id-1"


def test_a_nonce_answer_at_the_token_endpoint_is_retried_with_a_new_assertion(fake_session: FakeSession, signer, dpop_key):
    _, client = _app(_fapi(signer, dpop_key))
    fake_session.queue(FakeResponse(201, {"request_uri": REQUEST_URI, "expires_in": 600}))
    client.get("/auth/login")
    state = split_jws(fake_session.last[2]["data"]["request"])[1]["state"]
    fake_session.queue(
        FakeResponse(200, {"issuer": ISSUER, "jwks_uri": f"{ISSUER}/.well-known/jwks.json"}),
        FakeResponse(200, JWKS),
        FakeResponse(400, {"error": "use_dpop_nonce"}, headers={"DPoP-Nonce": "n-1"}),
        FakeResponse(200, TOKENS),
        FakeResponse(200, {"sub": "user-1"}),
    )
    r = client.get("/auth/callback", params={"response": make_response({"state": state, "exp": int(time.time()) + 300})})
    assert r.status_code == 302, r.text
    first, second = fake_session.calls[3][2], fake_session.calls[4][2]
    assert _proof(second)["nonce"] == "n-1"
    assert split_jws(first["data"]["client_assertion"])[1]["jti"] != split_jws(second["data"]["client_assertion"])[1]["jti"]


def test_the_refresh_uses_the_key_and_dpop_and_keeps_the_id_token(fake_session: FakeSession, signer, dpop_key):
    session, client = _app(_fapi(signer, dpop_key))
    _sign_in(client, fake_session)
    session.store["__lumoauth"]["tokens"]["expires_at"] = int(time.time()) + 5
    fake_session.calls.clear()
    fake_session.queue(FakeResponse(200, {"access_token": "at-2", "refresh_token": "rt-2", "token_type": "DPoP", "expires_in": 3600}))
    assert client.get("/api/token").json() == {"access_token": "at-2"}
    _, url, kw = fake_session.last
    assert url == f"{ISSUER}/oauth/token" and kw["data"]["grant_type"] == "refresh_token"
    assert kw["data"]["client_assertion"] and "client_secret" not in kw["data"]
    assert _proof(kw)["htu"] == f"{ISSUER}/oauth/token"
    tokens = session.store["__lumoauth"]["tokens"]
    assert (tokens["access_token"], tokens["id_token"], tokens["token_type"]) == ("at-2", "id-1", "DPoP")


def test_the_session_api_client_signs_a_proof_per_request_and_retries_on_a_nonce(fake_session: FakeSession, signer, dpop_key):
    _, client = _app(_fapi(signer, dpop_key))
    _sign_in(client, fake_session)
    fake_session.calls.clear()
    fake_session.queue(
        FakeResponse(401, {"error": "use_dpop_nonce"}, headers={"WWW-Authenticate": 'DPoP error="use_dpop_nonce"', "DPoP-Nonce": "rs-1"}),
        FakeResponse(200, {"orders": []}),
    )
    assert client.get("/api/orders").json() == {"status": 200}
    (_, url1, first), (_, url2, second) = fake_session.calls
    assert url1 == url2 == "https://orders.acme.com/v1/orders?open=1"
    assert first["headers"]["Authorization"] == "DPoP at-1"
    p1, p2 = _proof(first), _proof(second)
    assert p1["htu"] == "https://orders.acme.com/v1/orders" and p1["htm"] == "GET"
    assert p1["ath"] == access_token_hash("at-1") and p2["nonce"] == "rs-1" and p1["jti"] != p2["jti"]


def test_sign_out_revokes_with_the_key_and_keeps_the_id_token_hint_after_a_refresh(fake_session: FakeSession, signer, dpop_key):
    session, client = _app(_fapi(signer, dpop_key))
    _sign_in(client, fake_session)
    session.store["__lumoauth"]["tokens"]["expires_at"] = int(time.time()) + 5
    fake_session.queue(FakeResponse(200, {"access_token": "at-2", "refresh_token": "rt-2", "token_type": "DPoP", "expires_in": 3600}))
    client.get("/api/token")
    fake_session.calls.clear()
    fake_session.queue(FakeResponse(200, {}))
    r = client.get("/auth/logout", headers={"Sec-Fetch-Site": "same-origin"})
    assert parse_qs(urlsplit(r.headers["location"]).query)["id_token_hint"] == ["id-1"]
    _, url, kw = fake_session.last
    assert url == f"{ISSUER}/oauth/revoke"
    assert kw["data"]["token"] == "rt-2" and kw["data"]["client_assertion"] and "client_secret" not in kw["data"]


def test_client_attestation_instead_of_a_private_key(fake_session: FakeSession, signer, dpop_key):
    key = ec.generate_private_key(ec.SECP256R1())
    attestation = ClientAttestation(attestation_for(key, sub=CLIENT), key)
    _, client = _app(_fapi(signer, dpop_key, client_assertion=None, client_attestation=attestation))
    _sign_in(client, fake_session)
    par, _, _, token_call, _ = fake_session.calls
    assert ATTESTATION_POP_HEADER in par[2]["headers"] and ATTESTATION_POP_HEADER in token_call[2]["headers"]
    assert par[2]["headers"][ATTESTATION_POP_HEADER] != token_call[2]["headers"][ATTESTATION_POP_HEADER]
    assert "client_assertion" not in token_call[2]["data"] and token_call[2]["data"]["client_id"] == CLIENT


def test_without_dpop_the_session_api_client_sends_a_bearer_token(fake_session: FakeSession):
    cfg = LumoAuthFastAPI(base_url=BASE, organization=ORG, client_id="web-app", client_secret="s")
    session, client = _app(cfg)
    session.store["__lumoauth"] = {"user": {"sub": "u"}, "tokens": {"access_token": "at-plain", "scope": ""}}
    fake_session.queue(FakeResponse(200, {}))
    assert client.get("/api/orders").json() == {"status": 200}
    kw = fake_session.last[2]
    assert kw["headers"]["Authorization"] == "Bearer at-plain" and "DPoP" not in kw["headers"]


def test_a_plain_router_keeps_the_id_token_across_a_refresh_for_the_sign_out(fake_session: FakeSession):
    # sdk-go's refresh dropped the ID token, so its sign-out lost id_token_hint.
    cfg = LumoAuthFastAPI(base_url=BASE, organization=ORG, client_id="web-app", client_secret="s")
    session, client = _app(cfg)
    session.store["__lumoauth"] = {
        "user": {"sub": "u"},
        "tokens": {"access_token": "at-1", "refresh_token": "rt-1", "id_token": "id-1", "scope": "", "expires_at": int(time.time()) + 5},
    }
    fake_session.queue(FakeResponse(200, {"access_token": "at-2", "refresh_token": "rt-2", "expires_in": 3600}))
    client.get("/api/token")
    assert session.store["__lumoauth"]["tokens"]["id_token"] == "id-1"
    fake_session.queue(FakeResponse(200, {}))
    r = client.get("/auth/logout", headers={"Sec-Fetch-Site": "same-origin"})
    assert parse_qs(urlsplit(r.headers["location"]).query)["id_token_hint"] == ["id-1"]
