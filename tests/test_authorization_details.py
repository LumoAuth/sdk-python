"""RFC 9396 ``authorization_details`` in the user authorization calls, the token
responses, introspection, the access-token verifier and the FastAPI router."""

from __future__ import annotations

import json
from typing import Any, Dict
from urllib.parse import parse_qs, urlsplit

import pytest

from conftest import FakeResponse, FakeSession
from lumoauth import LumoAuth
from lumoauth.errors import LumoAuthConfigError, LumoAuthValidationError

BASE = "https://app.lumoauth.dev"
ORG = "acme-corp"
API = f"{BASE}/orgs/{ORG}/api/v1"
DETAILS = [
    {
        "type": "payment_initiation",
        "actions": ["initiate"],
        "locations": ["https://bank.example.com/payments"],
        "instructedAmount": {"currency": "EUR", "amount": "123.50"},  # a field the SDK does not know
    }
]
BAD = [
    "payment_initiation",
    {"type": "payment_initiation"},
    [],
    ["payment_initiation"],
    [{"actions": ["read"]}],
    [{"type": ""}],
    [{"type": 7}],
    "not json",
    '{"type": "x"}',
]


def _client(**options) -> LumoAuth:
    options.setdefault("base_url", BASE)
    options.setdefault("org_id", ORG)
    return LumoAuth(**options)


def _sent(value: str):
    assert isinstance(value, str)
    assert " " not in value  # compact JSON
    return json.loads(value)


def test_authorization_url_sends_the_details_as_json():
    url = _client().auth.authorization_url(
        client_id="c", redirect_uri="https://a.example/cb", authorization_details=DETAILS
    )
    assert _sent(parse_qs(urlsplit(url).query)["authorization_details"][0]) == DETAILS


def test_a_json_string_is_accepted_after_a_check():
    url = _client().auth.authorization_url(
        client_id="c", redirect_uri="https://a.example/cb", authorization_details=json.dumps(DETAILS)
    )
    assert json.loads(parse_qs(urlsplit(url).query)["authorization_details"][0]) == DETAILS


@pytest.mark.parametrize("value", BAD)
def test_malformed_details_are_refused_before_anything_is_sent(fake_session: FakeSession, value):
    auth = _client(client_id="c", client_secret="s").auth
    with pytest.raises(LumoAuthValidationError):
        auth.authorization_url(redirect_uri="https://a.example/cb", authorization_details=value)
    with pytest.raises(LumoAuthValidationError):
        auth.push_authorization_request({"redirect_uri": "https://a.example/cb", "authorization_details": value})
    with pytest.raises(LumoAuthValidationError):
        auth.device_authorization(authorization_details=value)
    with pytest.raises(LumoAuthValidationError):
        auth.backchannel_authorize(login_hint="a@acme.com", authorization_details=value)
    assert fake_session.calls == []


def test_par_sends_the_details_as_one_json_member(fake_session: FakeSession):
    auth = _client(client_id="c", client_secret="s").auth
    fake_session.default_response = FakeResponse(201, {"request_uri": "urn:ietf:params:oauth:request_uri:x", "expires_in": 600})
    auth.push_authorization_request({"redirect_uri": "https://a.example/cb", "authorization_details": DETAILS})
    assert _sent(fake_session.last[2]["data"]["authorization_details"]) == DETAILS
    auth.push_authorization_request({"redirect_uri": "https://a.example/cb"}, authorization_details=DETAILS)
    assert _sent(fake_session.last[2]["data"]["authorization_details"]) == DETAILS
    with pytest.raises(LumoAuthValidationError):
        auth.push_authorization_request(
            {"redirect_uri": "https://a.example/cb", "authorization_details": DETAILS}, authorization_details=DETAILS
        )


def test_device_and_ciba_send_the_details(fake_session: FakeSession):
    auth = _client(client_id="c", client_secret="s").auth
    fake_session.queue(
        FakeResponse(200, {"device_code": "d", "user_code": "U", "verification_uri": "https://x/device"}),
        FakeResponse(200, {"auth_req_id": "a", "expires_in": 60, "interval": 5}),
    )
    auth.device_authorization(scope="openid", authorization_details=DETAILS)
    assert _sent(fake_session.last[2]["data"]["authorization_details"]) == DETAILS
    auth.backchannel_authorize(login_hint="a@acme.com", authorization_details=DETAILS)
    assert _sent(fake_session.last[2]["data"]["authorization_details"]) == DETAILS


def test_a_request_object_carries_the_details_as_a_json_array():
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import ec

    from lumoauth._jose import split_jws
    from lumoauth.jar import create_request_object

    key = ec.generate_private_key(ec.SECP256R1())
    auth = _client(client_id="c").auth
    claims = split_jws(auth.create_request_object({"redirect_uri": "https://a.example/cb"}, key=key, authorization_details=DETAILS))[1]
    assert claims["authorization_details"] == DETAILS
    claims = split_jws(create_request_object({"authorization_details": json.dumps(DETAILS)}, key=key, client_id="c", audience=API))[1]
    assert claims["authorization_details"] == DETAILS  # a JSON string becomes the array
    for value in BAD:
        with pytest.raises(LumoAuthValidationError):
            create_request_object({"authorization_details": value}, key=key, client_id="c", audience=API)


def test_token_responses_keep_the_details(fake_session: FakeSession):
    granted = {"access_token": "at", "token_type": "Bearer", "authorization_details": DETAILS}
    fake_session.queue(FakeResponse(200, granted))
    tokens = _client().auth.exchange_code("code", "https://a.example/cb", client_id="c", client_secret="s")
    assert tokens["authorization_details"] == DETAILS


def test_introspection_exposes_the_details(fake_session: FakeSession):
    fake_session.queue(
        FakeResponse(200, {"active": True, "sub": "u", "authorization_details": DETAILS}),
        FakeResponse(200, {"active": True, "sub": "u", "authorization_details": [{"type": "x"}, "junk", {"no": "type"}]}),
        FakeResponse(200, {"active": False}),
    )
    auth = _client(client_id="c", client_secret="s").auth
    assert auth.introspect("t").authorization_details == tuple(DETAILS)
    # Only objects with a type are kept; the SDK does not judge the rest.
    assert auth.introspect("t").authorization_details == ({"type": "x"},)
    assert auth.introspect("t").authorization_details == ()


def test_the_access_token_verifier_exposes_the_claim():
    pytest.importorskip("cryptography")
    from test_verify import make_token, verify  # type: ignore

    claims = verify(make_token({"authorization_details": DETAILS}))
    assert claims.authorization_details == tuple(DETAILS)


# ── FastAPI router ────────────────────────────────────────────────────

pytest.importorskip("fastapi", reason="needs fastapi")
pytest.importorskip("httpx", reason="FastAPI's TestClient needs httpx")

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from lumoauth.fastapi import LumoAuthFastAPI  # noqa: E402


class MemorySession:
    def __init__(self, app: Any) -> None:
        self.app = app
        self.store: Dict[str, Any] = {}

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] in ("http", "websocket"):
            scope["session"] = self.store
        await self.app(scope, receive, send)


def _router(**options):
    cfg = LumoAuthFastAPI(base_url=BASE, organization=ORG, client_id="web-app", client_secret="s", **options)
    app = FastAPI()
    app.include_router(cfg.router(), prefix="/auth")
    session = MemorySession(app)
    return session, TestClient(session, follow_redirects=False)


def test_router_sends_configured_details_and_ignores_a_query_parameter(fake_session: FakeSession):
    _, client = _router(authorization_details=DETAILS)
    other = json.dumps([{"type": "account_information"}])
    r = client.get("/auth/login", params={"authorization_details": other})
    assert _sent(parse_qs(urlsplit(r.headers["location"]).query)["authorization_details"][0]) == DETAILS


def test_router_without_details_sends_none_even_when_a_link_asks(fake_session: FakeSession):
    _, client = _router()
    r = client.get("/auth/login", params={"authorization_details": json.dumps(DETAILS)})
    assert "authorization_details" not in parse_qs(urlsplit(r.headers["location"]).query)


def test_router_takes_a_function_per_sign_in_and_pushes_the_details(fake_session: FakeSession):
    seen = []

    def details(request):
        seen.append(request.url.path)
        return DETAILS if request.query_params.get("return_to") == "/payments" else None

    fake_session.default_response = FakeResponse(201, {"request_uri": "urn:ietf:params:oauth:request_uri:x", "expires_in": 600})
    _, client = _router(authorization_details=details, use_par=True)
    client.get("/auth/login", params={"return_to": "/payments"})
    assert _sent(fake_session.last[2]["data"]["authorization_details"]) == DETAILS
    client.get("/auth/login")
    assert "authorization_details" not in fake_session.last[2]["data"]
    assert seen == ["/auth/login", "/auth/login"]


def test_router_puts_the_details_in_the_request_object(fake_session: FakeSession):
    pytest.importorskip("cryptography")
    from lumoauth import ClientAssertionSigner
    from lumoauth._jose import split_jws

    key = ClientAssertionSigner.generate("PS256")
    fake_session.default_response = FakeResponse(201, {"request_uri": "urn:ietf:params:oauth:request_uri:x", "expires_in": 600})
    cfg = LumoAuthFastAPI(
        base_url=BASE, organization=ORG, client_id="web-app", client_assertion=key,
        request_object_key=key, use_par=True, authorization_details=DETAILS,
    )
    app = FastAPI()
    app.include_router(cfg.router(), prefix="/auth")
    TestClient(MemorySession(app), follow_redirects=False).get("/auth/login")
    form = fake_session.last[2]["data"]
    assert "authorization_details" not in form
    assert split_jws(form["request"])[1]["authorization_details"] == DETAILS


@pytest.mark.parametrize("value", BAD)
def test_router_refuses_malformed_details_at_setup(value):
    with pytest.raises(LumoAuthConfigError):
        LumoAuthFastAPI(base_url=BASE, organization=ORG, client_id="web-app", authorization_details=value)


def test_router_session_keeps_the_granted_details_across_a_refresh(fake_session: FakeSession):
    import time

    session, client = _router(authorization_details=DETAILS)
    r = client.get("/auth/login")
    state = parse_qs(urlsplit(r.headers["location"]).query)["state"][0]
    fake_session.queue(
        FakeResponse(200, {"access_token": "at-1", "refresh_token": "rt-1", "expires_in": 3600, "authorization_details": DETAILS}),
        FakeResponse(200, {"sub": "u"}),
    )
    client.get(f"/auth/callback?code=abc&state={state}")
    assert session.store["__lumoauth"]["tokens"]["authorization_details"] == DETAILS

    from fastapi import Depends

    app = client.app.app
    session.store["__lumoauth"]["tokens"]["expires_at"] = int(time.time()) + 5
    cfg = LumoAuthFastAPI(base_url=BASE, organization=ORG, client_id="web-app", client_secret="s")
    app.get("/api/token")(lambda token=Depends(cfg.access_token): {"token": token})
    fake_session.queue(FakeResponse(200, {"access_token": "at-2", "refresh_token": "rt-2", "expires_in": 3600}))
    assert client.get("/api/token").json() == {"token": "at-2"}
    assert session.store["__lumoauth"]["tokens"]["authorization_details"] == DETAILS


# ── Token requests: ask for a subset of the grant ─────────────────────


SUBSET = [{"type": "payment_initiation", "actions": ["status"]}]


@pytest.mark.parametrize("call", ["exchange_code", "refresh_token", "poll_device_token"])
def test_token_requests_can_ask_for_a_subset(fake_session: FakeSession, call):
    auth = _client(client_id="c").auth
    fake_session.queue(FakeResponse(200, {"access_token": "at", "authorization_details": SUBSET}))
    if call == "exchange_code":
        tokens = auth.exchange_code("code", "https://a.example/cb", client_id="c", authorization_details=SUBSET)
    elif call == "refresh_token":
        tokens = auth.refresh_token("rt", client_id="c", authorization_details=SUBSET)
    else:
        tokens = auth.poll_device_token("dc", authorization_details=SUBSET, sleep=lambda s: None, clock=lambda: 0.0)
    assert _sent(fake_session.last[2]["data"]["authorization_details"]) == SUBSET
    assert tokens["authorization_details"] == SUBSET


def test_an_empty_list_in_a_token_request_asks_for_none(fake_session: FakeSession):
    fake_session.queue(FakeResponse(200, {"access_token": "at"}))
    _client().auth.refresh_token("rt", client_id="c", authorization_details=[])
    assert fake_session.last[2]["data"]["authorization_details"] == "[]"
    # Without the argument nothing is sent: the whole grant.
    fake_session.queue(FakeResponse(200, {"access_token": "at"}))
    _client().auth.refresh_token("rt", client_id="c")
    assert "authorization_details" not in fake_session.last[2]["data"]


@pytest.mark.parametrize("value", [v for v in BAD if v != []])
def test_malformed_subsets_are_refused_before_a_request(fake_session: FakeSession, value):
    with pytest.raises(LumoAuthValidationError):
        _client().auth.refresh_token("rt", client_id="c", authorization_details=value)
    assert fake_session.calls == []


def test_a_refusal_of_the_server_keeps_its_code(fake_session: FakeSession):
    from lumoauth.errors import LumoAuthApiError

    fake_session.queue(FakeResponse(400, {"error": "invalid_authorization_details", "error_description": "wider than the grant"}))
    with pytest.raises(LumoAuthApiError) as caught:
        _client().auth.refresh_token("rt", client_id="c", authorization_details=DETAILS)
    assert (caught.value.status_code, caught.value.code) == (400, "invalid_authorization_details")
