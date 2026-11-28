"""RFC 8628 device authorization grant: ``device_authorization`` and ``poll_device_token``."""

from __future__ import annotations

import threading

import pytest

from conftest import FakeResponse, FakeSession
from lumoauth import ClientAssertionSigner, DeviceAuthorization, LumoAuth
from lumoauth._jose import split_jws
from lumoauth.dpop import DpopProofSigner
from lumoauth.errors import (
    LumoAuthApiError,
    LumoAuthApprovalDeniedError,
    LumoAuthApprovalTimeoutError,
    LumoAuthValidationError,
)

BASE = "https://app.lumoauth.dev"
ORG = "acme-corp"
API = f"{BASE}/orgs/{ORG}/api/v1"
DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"

START = {
    "device_code": "dc_9f1e2d3c4b5a69788796a5b4c3d2e1f0",
    "user_code": "WDJB-MJHT",
    "verification_uri": f"{API}/oauth/device",
    "verification_uri_complete": f"{API}/oauth/device?user_code=WDJB-MJHT",
    "expires_in": 600,
    "interval": 5,
}
TOKENS = {"access_token": "eyJ.at", "token_type": "Bearer", "expires_in": 3600, "refresh_token": "rt_1"}


def pending() -> FakeResponse:
    return FakeResponse(400, {"error": "authorization_pending", "error_description": "The authorization request is still pending."})


def slow_down() -> FakeResponse:
    return FakeResponse(400, {"error": "slow_down", "error_description": "Polling too frequently."})


class FakeClock:
    """A monotonic clock that only moves when the poller sleeps."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def _client(**options) -> LumoAuth:
    options.setdefault("base_url", BASE)
    options.setdefault("org_id", ORG)
    return LumoAuth(**options)


def test_start_sends_the_public_client_id_and_returns_the_typed_answer(fake_session: FakeSession):
    fake_session.queue(FakeResponse(200, START))
    start = _client(api_key="lmk_not_sent").auth.device_authorization(
        client_id="lumo-cli", scope=["openid", "offline_access"], resource="https://api.acme.com"
    )
    assert isinstance(start, DeviceAuthorization)
    assert (start.user_code, start.verification_uri, start.verification_uri_complete) == (
        "WDJB-MJHT", START["verification_uri"], START["verification_uri_complete"],
    )
    assert (start.device_code, start.expires_in, start.interval) == (START["device_code"], 600, 5)
    assert start.raw == START
    assert START["device_code"] not in repr(start)

    method, url, kw = fake_session.last
    assert (method, url) == ("POST", f"{API}/oauth/device_authorization")
    assert kw["data"] == {"client_id": "lumo-cli", "scope": "openid offline_access", "resource": "https://api.acme.com"}
    assert "Authorization" not in kw["headers"] and "X-API-Key" not in kw["headers"]


def test_a_confidential_client_authenticates_with_basic(fake_session: FakeSession):
    fake_session.queue(FakeResponse(200, START))
    _client(client_id="client_tv", client_secret="s").auth.device_authorization(scope="openid")
    kw = fake_session.last[2]
    assert kw["data"] == {"scope": "openid"}
    assert kw["headers"]["Authorization"].startswith("Basic ")


def test_an_answer_without_a_device_code_is_refused(fake_session: FakeSession):
    fake_session.queue(FakeResponse(200, {"user_code": "X"}))
    with pytest.raises(LumoAuthValidationError):
        _client(client_id="lumo-cli").auth.device_authorization()


def test_poll_waits_the_interval_and_adds_five_seconds_on_slow_down(fake_session: FakeSession):
    clock = FakeClock()
    fake_session.queue(FakeResponse(200, START), pending(), slow_down(), pending(), FakeResponse(200, TOKENS))
    auth = _client(client_id="lumo-cli").auth
    start = auth.device_authorization()

    tokens = auth.poll_device_token(start, sleep=clock.sleep, clock=clock)

    assert tokens == TOKENS
    assert clock.sleeps == [5, 5, 10, 10]
    polls = fake_session.calls[1:]
    assert len(polls) == 4
    for method, url, kw in polls:
        assert (method, url) == ("POST", f"{API}/oauth/token")
        assert kw["data"] == {"grant_type": DEVICE_GRANT, "device_code": START["device_code"], "client_id": "lumo-cli"}


def test_poll_takes_a_device_code_and_defaults_to_five_seconds(fake_session: FakeSession):
    clock = FakeClock()
    fake_session.queue(pending(), FakeResponse(200, TOKENS))
    _client(client_id="lumo-cli").auth.poll_device_token("dc_1", sleep=clock.sleep, clock=clock)
    assert clock.sleeps == [5, 5]


def test_access_denied_raises_the_denied_error(fake_session: FakeSession):
    clock = FakeClock()
    fake_session.queue(pending(), FakeResponse(400, {"error": "access_denied", "error_description": "The user denied the authorization request"}))
    with pytest.raises(LumoAuthApprovalDeniedError) as caught:
        _client(client_id="lumo-cli").auth.poll_device_token("dc_1", sleep=clock.sleep, clock=clock)
    assert caught.value.message == "The user denied the authorization request"
    assert isinstance(caught.value.__cause__, LumoAuthApiError)


def test_expired_token_raises_the_timeout_error(fake_session: FakeSession):
    clock = FakeClock()
    fake_session.queue(FakeResponse(400, {"error": "expired_token", "error_description": "The device code has expired"}))
    with pytest.raises(LumoAuthApprovalTimeoutError):
        _client(client_id="lumo-cli").auth.poll_device_token("dc_1", sleep=clock.sleep, clock=clock)


def test_polling_stops_at_the_deadline(fake_session: FakeSession):
    clock = FakeClock()
    fake_session.default_response = pending()
    with pytest.raises(LumoAuthApprovalTimeoutError):
        _client(client_id="lumo-cli").auth.poll_device_token(
            "dc_1", interval=5, expires_in=12, sleep=clock.sleep, clock=clock
        )
    # Requests at +5 s and +10 s; a third one at +15 s would pass the deadline.
    assert len(fake_session.calls) == 2
    assert clock.now - 1000.0 <= 12


def test_another_error_is_raised_as_it_is(fake_session: FakeSession):
    clock = FakeClock()
    fake_session.queue(FakeResponse(400, {"error": "invalid_grant", "error_description": "Invalid device code"}))
    with pytest.raises(LumoAuthApiError) as caught:
        _client(client_id="lumo-cli").auth.poll_device_token("dc_1", sleep=clock.sleep, clock=clock)
    assert caught.value.code == "invalid_grant"
    assert not isinstance(caught.value, (LumoAuthApprovalDeniedError, LumoAuthApprovalTimeoutError))


def test_a_single_assertion_is_refused_for_polling(fake_session: FakeSession):
    with pytest.raises(LumoAuthValidationError):
        _client().auth.poll_device_token("dc_1", client_id="c", client_assertion="one.time.jwt")
    assert fake_session.calls == []


def test_a_signer_signs_a_new_assertion_for_each_poll(fake_session: FakeSession):
    clock = FakeClock()
    signer = ClientAssertionSigner.generate("ES256")
    fake_session.queue(pending(), FakeResponse(200, TOKENS))
    _client().auth.poll_device_token("dc_1", client_id="c", client_assertion=signer, sleep=clock.sleep, clock=clock)
    first, second = (kw["data"]["client_assertion"] for _, _, kw in fake_session.calls)
    assert first != second
    assert split_jws(first)[1]["aud"] == API


def test_cancel_stops_before_the_next_request(fake_session: FakeSession):
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(LumoAuthApprovalTimeoutError):
        _client(client_id="lumo-cli").auth.poll_device_token("dc_1", cancel=cancel)
    assert fake_session.calls == []


def test_poll_with_dpop_sends_a_proof(fake_session: FakeSession):
    clock = FakeClock()
    fake_session.queue(FakeResponse(200, {**TOKENS, "token_type": "DPoP"}))
    _client(client_id="lumo-cli").auth.poll_device_token(
        "dc_1", dpop=DpopProofSigner(), sleep=clock.sleep, clock=clock
    )
    header, claims, _, _ = split_jws(fake_session.last[2]["headers"]["DPoP"])
    assert header["typ"] == "dpop+jwt" and claims["htu"] == f"{API}/oauth/token"


def test_poll_needs_a_device_code(fake_session: FakeSession):
    with pytest.raises(LumoAuthValidationError):
        _client(client_id="lumo-cli").auth.poll_device_token("")
