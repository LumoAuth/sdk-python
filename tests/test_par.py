"""RFC 9126 pushed authorization requests: ``push_authorization_request`` and the
``request_uri`` form of ``authorization_url``, and ``use_par`` of the FastAPI router."""

from __future__ import annotations

from typing import Any, Dict
from urllib.parse import parse_qs, urlsplit

import pytest

from conftest import FakeResponse, FakeSession
from lumoauth import LumoAuth, PushedAuthorizationRequest
from lumoauth._jose import split_jws
from lumoauth.dpop import DpopProofSigner
from lumoauth.errors import (
    LumoAuthApiError,
    LumoAuthConfigError,
    LumoAuthValidationError,
)

BASE = "https://app.lumoauth.dev"
ORG = "acme-corp"
API = f"{BASE}/orgs/{ORG}/api/v1"
REQUEST_URI = "urn:ietf:params:oauth:request_uri:6esc_11ACC5bwc014ltc14eY22c"
PUSHED = {"request_uri": REQUEST_URI, "expires_in": 600}
PARAMS = {
    "redirect_uri": "https://app.example.com/callback",
    "scope": "openid profile",
    "state": "st-1",
    "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    "code_challenge_method": "S256",
}


def _client(**options) -> LumoAuth:
    options.setdefault("base_url", BASE)
    options.setdefault("org_id", ORG)
    return LumoAuth(**options)


def test_push_sends_the_parameters_and_the_client_id(fake_session: FakeSession):
    fake_session.queue(FakeResponse(201, PUSHED))
    pushed = _client(api_key="lmk_not_sent", client_id="client_web", client_secret="s").auth.push_authorization_request(PARAMS)

    assert isinstance(pushed, PushedAuthorizationRequest)
    assert (pushed.request_uri, pushed.expires_in, pushed.raw) == (REQUEST_URI, 600, PUSHED)
    method, url, kw = fake_session.last
    assert (method, url) == ("POST", f"{API}/oauth/par")
    assert kw["data"] == {**PARAMS, "response_type": "code", "client_id": "client_web"}
    assert kw["headers"]["Authorization"].startswith("Basic ")
    assert "X-API-Key" not in kw["headers"]


def test_push_joins_a_scope_list_and_keeps_the_response_type(fake_session: FakeSession):
    fake_session.queue(FakeResponse(201, PUSHED))
    _client(client_id="client_web").auth.push_authorization_request(
        {**PARAMS, "scope": ["openid", "email"], "response_type": "code", "response_mode": "query.jwt"}
    )
    data = fake_session.last[2]["data"]
    assert data["scope"] == "openid email"
    assert data["response_mode"] == "query.jwt"
    # A public client: client_id alone, no Authorization header.
    assert "Authorization" not in fake_session.last[2]["headers"]


def test_push_with_a_request_object_adds_no_response_type(fake_session: FakeSession):
    fake_session.queue(FakeResponse(201, PUSHED))
    _client(client_id="client_web", client_secret="s").auth.push_authorization_request({"request": "eyJ.request.object"})
    assert fake_session.last[2]["data"] == {"request": "eyJ.request.object", "client_id": "client_web"}


def test_push_refuses_another_client_id_and_a_request_uri(fake_session: FakeSession):
    auth = _client(client_id="client_web", client_secret="s").auth
    with pytest.raises(LumoAuthValidationError):
        auth.push_authorization_request({**PARAMS, "client_id": "client_other"})
    with pytest.raises(LumoAuthValidationError):
        auth.push_authorization_request({**PARAMS, "request_uri": REQUEST_URI})
    with pytest.raises(LumoAuthConfigError):
        _client().auth.push_authorization_request(PARAMS)
    assert fake_session.calls == []


def test_push_with_dpop_sends_a_proof_for_the_par_endpoint(fake_session: FakeSession):
    fake_session.queue(FakeResponse(201, PUSHED))
    _client(client_id="client_web", client_secret="s").auth.push_authorization_request(PARAMS, dpop=DpopProofSigner())
    header, claims, _, _ = split_jws(fake_session.last[2]["headers"]["DPoP"])
    assert claims["htu"] == f"{API}/oauth/par" and claims["htm"] == "POST"


def test_push_maps_the_errors(fake_session: FakeSession):
    fake_session.queue(FakeResponse(400, {"error": "invalid_request", "error_description": "redirect_uri not registered for this client"}))
    with pytest.raises(LumoAuthApiError) as caught:
        _client(client_id="client_web", client_secret="s").auth.push_authorization_request(PARAMS)
    assert caught.value.code == "invalid_request"


def test_authorization_url_with_a_request_uri_carries_only_two_parameters():
    url = _client(client_id="client_web").auth.authorization_url(request_uri=REQUEST_URI)
    parts = urlsplit(url)
    assert f"{parts.scheme}://{parts.netloc}{parts.path}" == f"{API}/oauth/authorize"
    assert parse_qs(parts.query) == {"client_id": ["client_web"], "request_uri": [REQUEST_URI]}


def test_authorization_url_on_a_custom_domain_with_a_request_uri():
    url = LumoAuth(custom_domain="auth.acme.com").auth.authorization_url(client_id="c", request_uri=REQUEST_URI)
    assert url.startswith("https://auth.acme.com/api/v1/oauth/authorize?client_id=c&request_uri=")


def test_authorization_url_still_needs_a_redirect_uri_without_a_request_uri():
    with pytest.raises(LumoAuthValidationError):
        _client().auth.authorization_url(client_id="c")
    with pytest.raises(LumoAuthConfigError):
        _client().auth.authorization_url(request_uri=REQUEST_URI)
    # The earlier form is unchanged.
    url = _client().auth.authorization_url(client_id="c", redirect_uri="https://a.example/cb", state="s")
    assert parse_qs(urlsplit(url).query)["redirect_uri"] == ["https://a.example/cb"]


# ── FastAPI router: use_par ───────────────────────────────────────────

fastapi = pytest.importorskip("fastapi", reason="needs fastapi")
pytest.importorskip("httpx", reason="FastAPI's TestClient needs httpx")

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from lumoauth.errors import LumoAuthNetworkError  # noqa: E402
from lumoauth.fastapi import LumoAuthFastAPI, lumo_auth_router  # noqa: E402


class MemorySession:
    def __init__(self, app: Any) -> None:
        self.app = app
        self.store: Dict[str, Any] = {}

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] in ("http", "websocket"):
            scope["session"] = self.store
        await self.app(scope, receive, send)


def _router_client(router):
    app = FastAPI()
    app.include_router(router, prefix="/auth")
    session = MemorySession(app)
    return session, TestClient(session, follow_redirects=False)


def test_router_with_use_par_pushes_first_and_redirects_with_the_request_uri(fake_session: FakeSession):
    fake_session.queue(FakeResponse(201, PUSHED))
    session, client = _router_client(
        lumo_auth_router(base_url=BASE, organization=ORG, client_id="web-app", client_secret="s3cr3t", use_par=True)
    )
    r = client.get("/auth/login?return_to=/orders&acr_values=urn:lumoauth:acr:mfa")
    assert r.status_code == 302
    location = urlsplit(r.headers["location"])
    assert f"{location.scheme}://{location.netloc}{location.path}" == f"{API}/oauth/authorize"
    assert parse_qs(location.query) == {"client_id": ["web-app"], "request_uri": [REQUEST_URI]}

    method, url, kw = fake_session.last
    assert (method, url) == ("POST", f"{API}/oauth/par")
    pushed = kw["data"]
    flow = session.store["__lumoauth"]["flow"]
    assert pushed["state"] == flow["state"]
    assert pushed["redirect_uri"] == "http://testserver/auth/callback" == flow["redirect_uri"]
    assert pushed["code_challenge_method"] == "S256" and pushed["code_challenge"]
    assert pushed["acr_values"] == "urn:lumoauth:acr:mfa"
    assert pushed["response_type"] == "code" and pushed["client_id"] == "web-app"
    assert kw["headers"]["Authorization"].startswith("Basic ")


def test_router_without_use_par_sends_no_pushed_request(fake_session: FakeSession):
    _, client = _router_client(lumo_auth_router(base_url=BASE, organization=ORG, client_id="web-app"))
    r = client.get("/auth/login")
    assert "request_uri" not in r.headers["location"] and "state=" in r.headers["location"]
    assert fake_session.calls == []


def test_router_answers_502_when_the_push_is_refused(fake_session: FakeSession):
    fake_session.queue(FakeResponse(400, {"error": "invalid_request", "error_description": "redirect_uri not registered for this client"}))
    session, client = _router_client(
        LumoAuthFastAPI(base_url=BASE, organization=ORG, client_id="web-app", client_secret="s", use_par=True).router()
    )
    r = client.get("/auth/login")
    assert r.status_code == 502
    # A fixed text: LumoAuth's own code and message are for the log only.
    assert r.json()["error"] == "server_error"
    assert "redirect_uri" not in r.text and "invalid_request" not in r.text
    assert "flow" not in session.store.get("__lumoauth", {})


def test_router_answers_503_when_lumoauth_is_out_of_reach(fake_session: FakeSession, monkeypatch):
    def fail(*args, **kwargs):
        raise LumoAuthNetworkError("down")

    monkeypatch.setattr("lumoauth._http.HttpClient.request", fail)
    _, client = _router_client(
        LumoAuthFastAPI(base_url=BASE, organization=ORG, client_id="web-app", client_secret="s", use_par=True).router()
    )
    r = client.get("/auth/login")
    assert r.status_code == 503
    assert r.json()["error"] == "temporarily_unavailable"
