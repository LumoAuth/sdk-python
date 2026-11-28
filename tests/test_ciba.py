"""OpenID CIBA for an application (poll mode): ``backchannel_authorize`` and
``poll_backchannel_token``."""

from __future__ import annotations

import pytest

from conftest import FakeResponse, FakeSession
from lumoauth import BackchannelAuthorization, ClientAssertionSigner, LumoAuth
from lumoauth.errors import (
    LumoAuthApiError,
    LumoAuthApprovalDeniedError,
    LumoAuthApprovalTimeoutError,
    LumoAuthAuthenticationError,
    LumoAuthPermissionDeniedError,
    LumoAuthValidationError,
)

BASE = "https://app.lumoauth.dev"
ORG = "acme-corp"
API = f"{BASE}/orgs/{ORG}/api/v1"
CIBA_GRANT = "urn:openid:params:grant-type:ciba"
STARTED = {"auth_req_id": "areq_1c9e7b3f5a2d", "expires_in": 120, "interval": 5}
TOKENS = {"access_token": "eyJ.at", "token_type": "Bearer", "expires_in": 3600, "id_token": "eyJ.id"}


class FakeClock:
    def __init__(self) -> None:
        self.now = 50.0
        self.sleeps = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def _client(**options) -> LumoAuth:
    options.setdefault("base_url", BASE)
    options.setdefault("org_id", ORG)
    options.setdefault("client_id", "client_callcentre")
    options.setdefault("client_secret", "s")
    return LumoAuth(**options)


def _error(code: str, status: int = 400) -> FakeResponse:
    return FakeResponse(status, {"error": code, "error_description": f"{code} from LumoAuth"})


def test_start_sends_the_hint_and_the_options(fake_session: FakeSession):
    fake_session.queue(FakeResponse(200, STARTED))
    started = _client(api_key="lmk_not_sent").auth.backchannel_authorize(
        login_hint="ada@acme.com",
        scope=["openid", "profile"],
        binding_message="Code 4821",
        requested_expiry=120,
        acr_values="urn:lumoauth:acr:mfa",
    )
    assert isinstance(started, BackchannelAuthorization)
    assert (started.auth_req_id, started.expires_in, started.interval, started.raw) == (
        "areq_1c9e7b3f5a2d", 120, 5, STARTED,
    )
    assert "areq_1c9e7b3f5a2d" not in repr(started)
    method, url, kw = fake_session.last
    assert (method, url) == ("POST", f"{API}/oauth/bc-authorize")
    assert kw["data"] == {
        "scope": "openid profile",
        "login_hint": "ada@acme.com",
        "binding_message": "Code 4821",
        "requested_expiry": "120",
        "acr_values": "urn:lumoauth:acr:mfa",
    }
    assert kw["headers"]["Authorization"].startswith("Basic ")
    assert "X-API-Key" not in kw["headers"]


@pytest.mark.parametrize("hint", ["id_token_hint", "login_hint_token"])
def test_other_hints_are_sent_as_named(fake_session: FakeSession, hint):
    fake_session.queue(FakeResponse(200, STARTED))
    _client().auth.backchannel_authorize(**{hint: "eyJ.hint"})
    data = fake_session.last[2]["data"]
    assert data[hint] == "eyJ.hint" and data["scope"] == "openid"


@pytest.mark.parametrize(
    "kwargs",
    [
        {},
        {"login_hint": "a@acme.com", "id_token_hint": "eyJ"},
        {"login_hint": "a@acme.com", "scope": ""},
        {"login_hint": "a@acme.com", "requested_expiry": 0},
        {"login_hint": "a@acme.com", "requested_expiry": True},
    ],
)
def test_bad_arguments_send_nothing(fake_session: FakeSession, kwargs):
    with pytest.raises(LumoAuthValidationError):
        _client().auth.backchannel_authorize(**kwargs)
    assert fake_session.calls == []


def test_unauthorized_client_and_invalid_client_are_mapped(fake_session: FakeSession):
    fake_session.queue(_error("unauthorized_client"), _error("invalid_client", 401))
    with pytest.raises(LumoAuthPermissionDeniedError) as caught:
        _client().auth.backchannel_authorize(login_hint="a@acme.com")
    # A 400 unauthorized_client is the permission error (sdk-contract body_code_map).
    assert (caught.value.code, caught.value.status_code) == ("unauthorized_client", 400)
    with pytest.raises(LumoAuthAuthenticationError):
        _client().auth.backchannel_authorize(login_hint="a@acme.com")


def test_poll_uses_the_ciba_grant_and_the_polling_rules(fake_session: FakeSession):
    clock = FakeClock()
    fake_session.queue(
        FakeResponse(200, STARTED), _error("authorization_pending"), _error("slow_down"), FakeResponse(200, TOKENS)
    )
    auth = _client().auth
    started = auth.backchannel_authorize(login_hint="ada@acme.com")
    assert auth.poll_backchannel_token(started, sleep=clock.sleep, clock=clock) == TOKENS
    assert clock.sleeps == [5, 5, 10]
    for method, url, kw in fake_session.calls[1:]:
        assert (method, url) == ("POST", f"{API}/oauth/token")
        assert kw["data"] == {"grant_type": CIBA_GRANT, "auth_req_id": "areq_1c9e7b3f5a2d"}
        assert kw["headers"]["Authorization"].startswith("Basic ")


@pytest.mark.parametrize(
    "code,error", [("access_denied", LumoAuthApprovalDeniedError), ("expired_token", LumoAuthApprovalTimeoutError)]
)
def test_poll_maps_the_answers_of_the_user(fake_session: FakeSession, code, error):
    clock = FakeClock()
    fake_session.queue(_error(code))
    with pytest.raises(error):
        _client().auth.poll_backchannel_token("areq_1", sleep=clock.sleep, clock=clock)


def test_poll_stops_at_the_deadline_of_the_request(fake_session: FakeSession):
    clock = FakeClock()
    fake_session.default_response = _error("authorization_pending")
    with pytest.raises(LumoAuthApprovalTimeoutError):
        _client().auth.poll_backchannel_token(
            BackchannelAuthorization(auth_req_id="areq_1", expires_in=20, interval=6), sleep=clock.sleep, clock=clock
        )
    assert clock.sleeps == [6, 6, 6]
    assert len(fake_session.calls) == 3


def test_poll_refuses_a_single_assertion_and_takes_a_signer(fake_session: FakeSession):
    clock = FakeClock()
    with pytest.raises(LumoAuthValidationError):
        _client().auth.poll_backchannel_token("areq_1", client_id="c", client_assertion="jwt.once.only")
    signer = ClientAssertionSigner.generate("ES256")
    fake_session.queue(_error("authorization_pending"), FakeResponse(200, TOKENS))
    _client().auth.poll_backchannel_token("areq_1", client_id="c", client_assertion=signer, sleep=clock.sleep, clock=clock)
    assertions = [kw["data"]["client_assertion"] for _, _, kw in fake_session.calls]
    assert len(set(assertions)) == 2


def test_poll_needs_the_request_id(fake_session: FakeSession):
    with pytest.raises(LumoAuthValidationError):
        _client().auth.poll_backchannel_token("")
