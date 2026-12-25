"""What the caller sees when the FastAPI package asked LumoAuth and got no result.

The cases of ``sdk-contract/vectors/upstream-failure.json`` run against the
real routes and the real dependency. The FastAPI package has no permission
guard: it asks LumoAuth at request time in four places, each with the
application's own credential. They are the pushed authorization request of
``/login``, the token request and the userinfo request of ``/callback``, and
the renewal of the session's tokens. The cases with ``credential:
application`` and a failed request apply to all four.

Skipped without fastapi and httpx.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlsplit

import pytest

pytest.importorskip("fastapi", reason="needs fastapi")
pytest.importorskip("httpx", reason="FastAPI's TestClient needs httpx")

import requests  # noqa: E402
from fastapi import Depends, FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from conftest import FakeResponse, FakeSession, load_vector  # noqa: E402
from lumoauth.errors import LumoAuthConfigError  # noqa: E402
from lumoauth.fastapi import LumoAuthFastAPI  # noqa: E402

VECTOR = load_vector("upstream-failure.json")

# Text that only LumoAuth's answer holds. None of it may reach the caller.
UPSTREAM_TEXT = "The client secret of web-app is wrong (trace 7f3a)"
TOKENS = {
    "access_token": "at-1", "refresh_token": "rt-1", "id_token": "id-1",
    "token_type": "Bearer", "scope": "openid", "expires_in": 3600,
}
USER = {"sub": "user-1", "email": "a@acme.com"}


class MemorySession:
    """Stands in for Starlette's SessionMiddleware: one session, kept in memory."""

    def __init__(self, app: Any) -> None:
        self.app = app
        self.store: Dict[str, Any] = {}

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] in ("http", "websocket"):
            scope["session"] = self.store
        await self.app(scope, receive, send)


def _app(**options: Any):
    cfg = LumoAuthFastAPI(
        base_url="https://app.lumoauth.dev", organization="acme-corp",
        client_id="web-app", client_secret="s3cr3t-value", **options,
    )
    app = FastAPI()
    app.include_router(cfg.router(), prefix="/auth")
    reached: List[str] = []

    @app.get("/api/token")
    def token(access_token: str = Depends(cfg.access_token)):
        reached.append("handler")
        return {"ok": True}

    session = MemorySession(app)
    return cfg, session, TestClient(session, follow_redirects=False), reached


def _start(client: TestClient) -> str:
    r = client.get("/auth/login")
    assert r.status_code == 302, r.text
    return parse_qs(urlsplit(r.headers["location"]).query)["state"][0]


def _sign_in(client: TestClient, fake_session: FakeSession) -> None:
    state = _start(client)
    fake_session.queue(FakeResponse(200, TOKENS), FakeResponse(200, USER))
    assert client.get(f"/auth/callback?code=abc&state={state}").status_code == 302
    fake_session.calls.clear()


def _upstream(case: Dict[str, Any]) -> Any:
    """LumoAuth's answer of a vector case, as the HTTP layer sees it."""
    upstream = case["upstream"]
    if upstream.get("network_error"):
        return requests.ConnectionError("connection refused")
    if upstream.get("timeout"):
        return requests.Timeout("timed out")
    body = upstream.get("body")
    headers = upstream.get("headers")
    if isinstance(body, str):
        return FakeResponse(upstream["status"], None, text=body, headers={"content-type": "text/html", **(headers or {})})
    if isinstance(body, dict) and upstream["status"] >= 400:
        body = {**body, "error_description": UPSTREAM_TEXT}
    if body is None and upstream["status"] >= 400:
        body = {"error": "upstream_code", "error_description": UPSTREAM_TEXT}
    return FakeResponse(upstream["status"], body, headers=headers)


def _failed(case: Dict[str, Any]) -> bool:
    """A case where the application's request to LumoAuth gave no result."""
    if case["credential"] != "application" or "caller_status" not in case:
        return False
    # 404 is a denial for a check about a named subject. A token request names
    # no subject, and the vector's table has 404 as "any other status 4xx".
    return case["caller_status"] in (502, 503) and case["upstream"].get("status") != 404


FAILED = [case for case in VECTOR["cases"] if _failed(case)]


def _body(response: Any) -> Dict[str, Any]:
    body = response.json()
    return body["detail"] if set(body) == {"detail"} else body


def _assert_answer(response: Any, case: Dict[str, Any], caplog: pytest.LogCaptureFixture) -> None:
    assert response.status_code == case["caller_status"], response.text
    body = _body(response)
    assert body["error"] == VECTOR["error_bodies"][str(case["caller_status"])]["error"]
    assert response.headers["cache-control"] == "no-store"
    for name, value in (case.get("caller_headers") or {}).items():
        assert response.headers[name] == value
    if "caller_headers" not in case:
        assert "retry-after" not in response.headers
    # Nothing of LumoAuth's answer: no message, no code, no status.
    text = response.text
    assert UPSTREAM_TEXT not in text and "trace 7f3a" not in text
    assert "upstream_code" not in text and "connection refused" not in text and "timed out" not in text
    upstream = case["upstream"]
    if isinstance(upstream.get("body"), dict) and "error" in upstream["body"]:
        assert upstream["body"]["error"] not in text
    if upstream.get("status") and upstream["status"] != case["caller_status"]:
        assert str(upstream["status"]) not in text
    # The reason is in the log once, at warning level, without a credential.
    reasons = [r for r in caplog.records if r.name == "lumoauth.fastapi" and r.levelno >= logging.WARNING]
    assert len(reasons) == 1, [r.getMessage() for r in reasons]
    logged = caplog.text
    for secret in ("s3cr3t-value", "at-1", "rt-1", "id-1"):
        assert secret not in logged


def test_the_vector_has_cases_for_this_package():
    assert len(FAILED) >= 10
    assert {case["caller_status"] for case in FAILED} == {502, 503}


@pytest.mark.parametrize("case", FAILED, ids=lambda case: case["name"])
def test_token_request_of_the_callback(case, fake_session: FakeSession, caplog):
    _, session, client, _ = _app()
    state = _start(client)
    fake_session.queue(_upstream(case))
    with caplog.at_level(logging.INFO, logger="lumoauth.fastapi"):
        r = client.get(f"/auth/callback?code=abc&state={state}")
    _assert_answer(r, case, caplog)
    assert "user" not in session.store.get("__lumoauth", {})
    assert "tokens" not in session.store.get("__lumoauth", {})


@pytest.mark.parametrize("case", FAILED, ids=lambda case: case["name"])
def test_userinfo_request_of_the_callback(case, fake_session: FakeSession, caplog):
    _, session, client, _ = _app()
    state = _start(client)
    fake_session.queue(FakeResponse(200, TOKENS), _upstream(case))
    with caplog.at_level(logging.INFO, logger="lumoauth.fastapi"):
        r = client.get(f"/auth/callback?code=abc&state={state}")
    _assert_answer(r, case, caplog)
    # Nobody is signed in, and no token of the failed sign-in is kept.
    assert "user" not in session.store.get("__lumoauth", {})
    assert "tokens" not in session.store.get("__lumoauth", {})


@pytest.mark.parametrize("case", FAILED, ids=lambda case: case["name"])
def test_pushed_authorization_request_of_the_login(case, fake_session: FakeSession, caplog):
    _, session, client, _ = _app(use_par=True)
    fake_session.queue(_upstream(case))
    with caplog.at_level(logging.INFO, logger="lumoauth.fastapi"):
        r = client.get("/auth/login")
    _assert_answer(r, case, caplog)
    assert "location" not in r.headers
    assert "flow" not in session.store.get("__lumoauth", {})


@pytest.mark.parametrize("case", FAILED, ids=lambda case: case["name"])
def test_renewal_of_the_session(case, fake_session: FakeSession, caplog):
    _, session, client, reached = _app()
    _sign_in(client, fake_session)
    session.store["__lumoauth"]["tokens"]["expires_at"] = int(time.time()) + 10
    fake_session.queue(_upstream(case))
    with caplog.at_level(logging.INFO, logger="lumoauth.fastapi"):
        r = client.get("/api/token")
    _assert_answer(r, case, caplog)
    assert reached == []                       # the handler did not run
    assert len(fake_session.calls) == 1        # and the request was not repeated
    if case["upstream"].get("status", 0) in range(400, 500) and case["caller_status"] == 502:
        # LumoAuth refused the request: the session ends, as it did before. Only the status is new.
        assert "__lumoauth" not in session.store
    else:
        # An outage or an answer that could not be read says nothing about
        # the sign-in: the session stays.
        assert session.store["__lumoauth"]["tokens"]["refresh_token"] == "rt-1"


def test_an_answer_that_could_not_be_read_is_not_kept(fake_session: FakeSession):
    cfg, _, client, _ = _app()
    _sign_in(client, fake_session)
    fake_session.queue(FakeResponse(200, {"token_type": "Bearer"}))
    with pytest.raises(Exception):
        cfg._refresh("rt-1")
    assert cfg._refreshed == {}


# ── The sign-in callback ──────────────────────────────────────────────


def test_invalid_grant_in_the_callback_is_400_with_a_fixed_text(fake_session: FakeSession, caplog):
    _, session, client, _ = _app()
    state = _start(client)
    fake_session.queue(FakeResponse(400, {"error": "invalid_grant", "error_description": UPSTREAM_TEXT}))
    with caplog.at_level(logging.WARNING, logger="lumoauth.fastapi"):
        r = client.get(f"/auth/callback?code=used-twice&state={state}")
    assert r.status_code == 400
    assert r.json()["detail"] == {
        "error": "invalid_grant",
        "error_description": "The sign-in could not be completed. Start the sign-in again.",
    }
    assert r.headers["cache-control"] == "no-store"
    assert UPSTREAM_TEXT not in r.text
    assert UPSTREAM_TEXT in caplog.text and "used-twice" not in caplog.text
    assert "user" not in session.store.get("__lumoauth", {})


@pytest.mark.parametrize("status", [401, 403, 404, 409, 422])
def test_the_callback_never_copies_the_status_of_lumoauth(status: int, fake_session: FakeSession):
    _, _, client, _ = _app()
    state = _start(client)
    fake_session.queue(FakeResponse(status, {"error": "invalid_client", "error_description": UPSTREAM_TEXT}))
    r = client.get(f"/auth/callback?code=abc&state={state}")
    assert r.status_code == 502 and _body(r)["error"] == "server_error"
    assert "invalid_client" not in r.text and UPSTREAM_TEXT not in r.text


@pytest.mark.parametrize("answer", [{}, {"token_type": "Bearer"}, {"access_token": 7}])
def test_a_token_answer_without_an_access_token_is_502(answer, fake_session: FakeSession):
    _, session, client, _ = _app()
    state = _start(client)
    fake_session.queue(FakeResponse(200, answer), FakeResponse(200, USER))
    r = client.get(f"/auth/callback?code=abc&state={state}")
    assert r.status_code == 502 and _body(r)["error"] == "server_error"
    assert "user" not in session.store.get("__lumoauth", {})


@pytest.mark.parametrize("answer", [{}, {"email": "a@acme.com"}, {"sub": ""}])
def test_a_userinfo_answer_without_a_user_is_502(answer, fake_session: FakeSession):
    _, session, client, _ = _app()
    state = _start(client)
    fake_session.queue(FakeResponse(200, TOKENS), FakeResponse(200, answer))
    r = client.get(f"/auth/callback?code=abc&state={state}")
    assert r.status_code == 502 and _body(r)["error"] == "server_error"
    assert "user" not in session.store.get("__lumoauth", {})


def test_an_exception_of_another_kind_gives_502_without_its_text(fake_session: FakeSession, monkeypatch, caplog):
    cfg, _, client, _ = _app()
    state = _start(client)

    def fail(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("secret detail 9c1e")

    monkeypatch.setattr(cfg, "exchange_code", fail)
    with caplog.at_level(logging.WARNING, logger="lumoauth.fastapi"):
        r = client.get(f"/auth/callback?code=abc&state={state}")
    assert r.status_code == 502 and r.json()["error"] == "server_error"
    assert "9c1e" not in r.text and "RuntimeError" not in r.text
    assert "RuntimeError" in caplog.text


def test_a_configuration_error_is_raised_and_nobody_is_signed_in(fake_session: FakeSession, monkeypatch):
    cfg, session, client, _ = _app()
    state = _start(client)

    def fail(*args: Any, **kwargs: Any) -> Any:
        raise LumoAuthConfigError("no client secret")

    monkeypatch.setattr(cfg.auth_resource(), "exchange_code", fail)
    with pytest.raises(LumoAuthConfigError):
        client.get(f"/auth/callback?code=abc&state={state}")
    assert "user" not in session.store.get("__lumoauth", {})


# ── The renewal of a session ──────────────────────────────────────────


def _expired_session(fake_session: FakeSession):
    cfg, session, client, reached = _app()
    _sign_in(client, fake_session)
    session.store["__lumoauth"]["tokens"]["expires_at"] = int(time.time()) + 10
    return cfg, session, client, reached


def test_a_refused_refresh_token_ends_the_session_with_401(fake_session: FakeSession):
    _, session, client, reached = _expired_session(fake_session)
    fake_session.queue(FakeResponse(400, {"error": "invalid_grant", "error_description": UPSTREAM_TEXT}))
    r = client.get("/api/token")
    assert r.status_code == 401 and r.json()["detail"]["error"] == "token_expired"
    assert UPSTREAM_TEXT not in r.text and reached == []
    assert "__lumoauth" not in session.store


@pytest.mark.parametrize("status", [500, 502, 503, 504, 429])
def test_an_outage_keeps_the_session_and_the_next_request_works(status: int, fake_session: FakeSession):
    _, session, client, reached = _expired_session(fake_session)
    fake_session.queue(FakeResponse(status, {"error": "server_error", "error_description": UPSTREAM_TEXT}))
    r = client.get("/api/token")
    assert r.status_code == 503 and r.json()["detail"]["error"] == "temporarily_unavailable"
    assert reached == [] and session.store["__lumoauth"]["user"]["sub"] == "user-1"
    # LumoAuth answers again: the same session gets new tokens.
    fake_session.queue(FakeResponse(200, {**TOKENS, "access_token": "at-2", "refresh_token": "rt-2"}))
    assert client.get("/api/token").status_code == 200
    assert session.store["__lumoauth"]["tokens"]["refresh_token"] == "rt-2"


def test_a_failed_refresh_is_not_kept_for_the_next_request(fake_session: FakeSession):
    cfg, session, client, _ = _expired_session(fake_session)
    fake_session.queue(requests.ConnectionError("connection refused"))
    assert client.get("/api/token").status_code == 503
    assert cfg._refreshed == {}
    fake_session.queue(FakeResponse(200, {**TOKENS, "access_token": "at-2"}))
    assert client.get("/api/token").status_code == 200


@pytest.mark.parametrize("retry_after, expected", [
    ("7", "7"), ("0", "0"), ("120", "120"),
    ("Wed, 21 Oct 2099 07:28:00 GMT", None), ("soon", None), ("-1", None), (None, None),
])
def test_retry_after_is_copied_only_as_a_whole_number_of_seconds(retry_after: Optional[str], expected, fake_session):
    _, _, client, _ = _expired_session(fake_session)
    headers = {"Retry-After": retry_after} if retry_after is not None else None
    fake_session.queue(FakeResponse(429, {"error": "rate_limited"}, headers=headers))
    r = client.get("/api/token")
    assert r.status_code == 503
    assert r.headers.get("retry-after") == expected


def test_no_other_header_of_lumoauth_reaches_the_caller(fake_session: FakeSession):
    _, _, client, _ = _expired_session(fake_session)
    fake_session.queue(FakeResponse(503, {"error": "down"}, headers={
        "WWW-Authenticate": 'Bearer error="invalid_token"', "X-Request-Id": "req-upstream-1", "Set-Cookie": "a=b",
    }))
    r = client.get("/api/token")
    assert r.status_code == 503
    assert "www-authenticate" not in r.headers and "x-request-id" not in r.headers and "set-cookie" not in r.headers
