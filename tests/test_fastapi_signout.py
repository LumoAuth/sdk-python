"""The sign-out rule of the FastAPI router's ``/logout`` route (logout CSRF).

GET signs out at once only for a request that is not cross-site
(``Sec-Fetch-Site`` ``same-origin`` or ``none``); otherwise it answers with a
confirmation page that POSTs to the same route. POST signs out only for a
same-origin request (``Origin``, or ``Sec-Fetch-Site`` when ``Origin`` is
missing); anything else is 403.
"""

from __future__ import annotations

from typing import Any, Dict
from urllib.parse import parse_qs, urlsplit

import pytest

pytest.importorskip("fastapi", reason="needs fastapi")
pytest.importorskip("httpx", reason="FastAPI's TestClient needs httpx")

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from conftest import FakeResponse, FakeSession  # noqa: E402
from lumoauth.errors import LumoAuthConfigError  # noqa: E402
from lumoauth.fastapi import LumoAuthFastAPI  # noqa: E402

PLATFORM = "https://app.lumoauth.dev"
ORG = "acme-corp"
END_SESSION = f"{PLATFORM}/orgs/{ORG}/api/v1/oauth/logout"
APP = "http://testserver"
SIGNED_IN = {
    "user": {"sub": "user-1"},
    "tokens": {"access_token": "at-1", "refresh_token": "rt-1", "id_token": "id-1", "scope": "openid"},
}


class MemorySession:
    def __init__(self, app: Any) -> None:
        self.app = app
        self.store: Dict[str, Any] = {}

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] in ("http", "websocket"):
            scope["session"] = self.store
        await self.app(scope, receive, send)


def _client(**options):
    cfg = LumoAuthFastAPI(base_url=PLATFORM, organization=ORG, client_id="web-app", client_secret="s", **options)
    app = FastAPI()
    app.include_router(cfg.router(), prefix="/auth")
    session = MemorySession(app)
    session.store["__lumoauth"] = {k: dict(v) for k, v in SIGNED_IN.items()}
    session.store["cart"] = ["book"]
    return session, TestClient(session, follow_redirects=False)


def _signed_out(r, session, fake_session: FakeSession) -> None:
    assert r.status_code in (302, 303), r.text
    location = urlsplit(r.headers["location"])
    assert f"{location.scheme}://{location.netloc}{location.path}" == END_SESSION
    assert parse_qs(location.query)["id_token_hint"] == ["id-1"]
    assert "__lumoauth" not in session.store and session.store["cart"] == ["book"]
    assert fake_session.last[1].endswith("/oauth/revoke")


def _unchanged(session, fake_session: FakeSession) -> None:
    assert session.store["__lumoauth"]["tokens"]["refresh_token"] == "rt-1"
    assert fake_session.calls == []


@pytest.mark.parametrize("site", ["same-origin", "none"])
def test_a_get_that_is_not_cross_site_signs_out_at_once(fake_session: FakeSession, site):
    session, client = _client()
    fake_session.queue(FakeResponse(200, {}))
    _signed_out(client.get("/auth/logout", headers={"Sec-Fetch-Site": site}), session, fake_session)


@pytest.mark.parametrize("headers", [{"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"}, {}])
def test_a_cross_site_get_shows_a_confirmation_page_and_changes_nothing(fake_session: FakeSession, headers):
    session, client = _client()
    r = client.get("/auth/logout", headers=headers)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["x-content-type-options"] == "nosniff"
    # "no-referrer" would make the browser send "Origin: null" on the form's POST.
    assert r.headers["referrer-policy"] == "same-origin"
    csp = r.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in csp and "default-src 'none'" in csp
    # No form-action: Chromium checks it on every redirect after the form's
    # POST and would block the redirect to LumoAuth's end-session endpoint.
    assert "form-action" not in csp
    html = r.text
    assert '<form method="post" action="/auth/logout">' in html
    assert "<button" in html and "Sign out" in html
    assert "location" not in r.headers
    _unchanged(session, fake_session)


@pytest.mark.parametrize(
    "headers",
    [
        {"Origin": APP},
        {"Origin": APP, "Sec-Fetch-Site": "same-origin"},
        {"Sec-Fetch-Site": "same-origin"},  # no Origin
        # An app page with "Referrer-Policy: no-referrer" sends "Origin: null"
        # on its own form; Sec-Fetch-Site comes from the browser, not the page.
        {"Origin": "null", "Sec-Fetch-Site": "same-origin"},
    ],
)
def test_a_same_origin_post_signs_out(fake_session: FakeSession, headers):
    session, client = _client()
    fake_session.queue(FakeResponse(200, {}))
    _signed_out(client.post("/auth/logout", headers=headers), session, fake_session)


@pytest.mark.parametrize(
    "headers",
    [
        {"Origin": "https://evil.example"},
        {"Origin": "https://evil.example", "Sec-Fetch-Site": "same-origin"},
        {"Origin": "null"},
        {"Origin": "null", "Sec-Fetch-Site": "cross-site"},
        {"Origin": "null", "Sec-Fetch-Site": "same-site"},
        {"Sec-Fetch-Site": "cross-site"},
        {"Sec-Fetch-Site": "same-site"},
        {},
    ],
)
def test_a_cross_site_post_is_refused(fake_session: FakeSession, headers):
    session, client = _client()
    r = client.post("/auth/logout", headers=headers)
    assert r.status_code == 403
    assert r.headers["cache-control"] == "no-store"
    _unchanged(session, fake_session)


def test_the_button_of_the_page_signs_out(fake_session: FakeSession):
    session, client = _client()
    page = client.get("/auth/logout", headers={"Sec-Fetch-Site": "cross-site"})
    assert 'action="/auth/logout"' in page.text
    fake_session.queue(FakeResponse(200, {}))
    # What a browser sends for the form of the page: a same-origin POST.
    _signed_out(client.post("/auth/logout", headers={"Origin": APP, "Sec-Fetch-Site": "same-origin"}), session, fake_session)


def test_a_trusted_origin_can_be_allowed(fake_session: FakeSession):
    session, client = _client(logout_allowed_origins=["https://portal.acme.com"])
    fake_session.queue(FakeResponse(200, {}))
    _signed_out(client.post("/auth/logout", headers={"Origin": "https://portal.acme.com"}), session, fake_session)
    session, client = _client(logout_allowed_origins=["https://portal.acme.com"])
    assert client.post("/auth/logout", headers={"Origin": "https://evil.example"}).status_code == 403


@pytest.mark.parametrize("value", [["portal.acme.com"], ["https://portal.acme.com/path"], "https://portal.acme.com"])
def test_allowed_origins_must_be_origins(value):
    with pytest.raises(LumoAuthConfigError):
        LumoAuthFastAPI(base_url=PLATFORM, organization=ORG, client_id="web-app", logout_allowed_origins=value)


def test_nobody_signed_in_still_follows_the_rule(fake_session: FakeSession):
    session, client = _client()
    session.store.pop("__lumoauth")
    assert client.post("/auth/logout", headers={"Origin": "https://evil.example"}).status_code == 403
    r = client.get("/auth/logout", headers={"Sec-Fetch-Site": "same-origin"})
    assert r.status_code == 302 and r.headers["location"] == "/"
