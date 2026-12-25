"""Identity Assertion Authorization Grant (``identity-assertion.json``)."""

from __future__ import annotations

import base64
from typing import Any, Dict

import pytest

import lumoauth
from conftest import FakeResponse, FakeSession, load_vector
from lumoauth.resources import auth as auth_module
from lumoauth import IdentityAssertion, LumoAuth, LumoAuthApiError, LumoAuthConfigError, LumoAuthValidationError

VECTOR = load_vector("identity-assertion.json")
CASES = VECTOR["cases"]
BASE = "https://app.lumoauth.dev"
ORG = "acme"
TOKEN_URL = f"{BASE}/orgs/{ORG}/api/v1/oauth/token"
BASIC = "Basic " + base64.b64encode(b"agent-app:APP_SECRET").decode()


def _client() -> LumoAuth:
    return LumoAuth(base_url=BASE, org_id=ORG, client_id="agent-app", client_secret="APP_SECRET")


def _request(client: LumoAuth, given: Dict[str, Any], **options: Any) -> IdentityAssertion:
    return client.auth.request_identity_assertion(
        given["id_token"], given["audience"], scopes=given.get("scope"), resource=given.get("resource"), **options
    )


def test_constants():
    constants = VECTOR["constants"]
    for member in ("token_type", "assertion_type"):
        assert getattr(lumoauth, constants[member]["names"]["python"]) == constants[member]["value"]
    assert auth_module.JWT_BEARER_GRANT == constants["grant_type"]["value"]
    assert auth_module.IDENTITY_ASSERTION_GRANT_PROFILE == constants["grant_profile"]["value"]


# ── Request ──────────────────────────────────────────────────────────


def test_request_case(fake_session):
    case = CASES["request"]
    fake_session.queue(FakeResponse(200, case["answer"]))
    result = _request(_client(), case["input"])
    method, url, kwargs = fake_session.last
    assert (method, url) == ("POST", TOKEN_URL)
    assert kwargs["data"] == case["form"]
    assert kwargs["headers"]["Authorization"] == BASIC
    assert {
        "assertion": result.assertion,
        "expires_in": result.expires_in,
        "scope": result.scope,
        "audience": result.audience,
    } == case["result"]
    assert result.assertion not in repr(result)


def test_request_with_client_authentication_in_the_form(fake_session):
    case = CASES["request"]
    fake_session.queue(FakeResponse(200, case["answer"]))
    _request(_client(), case["input"], client_auth_method="client_secret_post")
    form = dict(fake_session.last[2]["data"])
    assert form.pop("client_id") == "agent-app" and form.pop("client_secret") == "APP_SECRET"
    assert form == case["form"]
    assert "Authorization" not in fake_session.last[2]["headers"]


def test_request_with_resource_case_keeps_the_trailing_slash(fake_session):
    case = CASES["request_with_resource"]
    fake_session.queue(FakeResponse(200, CASES["request"]["answer"]))
    result = _request(_client(), case["input"])
    assert fake_session.last[2]["data"] == case["form"]
    assert result.audience == case["input"]["audience"]


def test_request_wrong_issued_type_case(fake_session):
    fake_session.queue(FakeResponse(200, CASES["request_wrong_issued_type"]["answer"]))
    with pytest.raises(LumoAuthValidationError) as raised:
        _request(_client(), CASES["request"]["input"])
    assert "SOME.ACCESS.TOKEN" not in str(raised.value)


def test_a_request_answer_without_an_assertion_raises(fake_session):
    fake_session.queue(FakeResponse(200, {"issued_token_type": lumoauth.IDENTITY_ASSERTION_TOKEN_TYPE}))
    with pytest.raises(LumoAuthValidationError):
        _request(_client(), CASES["request"]["input"])


# ── Redeem ───────────────────────────────────────────────────────────


def test_redeem_case(fake_session):
    case = CASES["redeem"]
    fake_session.queue(FakeResponse(200, case["answer"]))
    result = _client().auth.redeem_identity_assertion(case["input"]["assertion"])
    method, url, kwargs = fake_session.last
    assert (method, url) == ("POST", TOKEN_URL)
    assert kwargs["data"] == case["form"]
    assert not {"resource", "audience"} & set(kwargs["data"])
    assert kwargs["headers"]["Authorization"] == BASIC
    assert result == case["result"]


def test_redeem_narrowed_case(fake_session):
    case = CASES["redeem_narrowed"]
    fake_session.queue(FakeResponse(200, CASES["redeem"]["answer"]))
    _client().auth.redeem_identity_assertion(case["input"]["assertion"], scopes=case["input"]["scope"])
    assert fake_session.last[2]["data"] == case["form"]


def test_redeem_takes_the_answer_of_the_request(fake_session):
    fake_session.queue(FakeResponse(200, CASES["redeem"]["answer"]))
    _client().auth.redeem_identity_assertion(IdentityAssertion(assertion="ID.JAG.VALUE", audience="https://x"))
    assert fake_session.last[2]["data"]["assertion"] == "ID.JAG.VALUE"


def test_redeem_never_returns_a_refresh_token_member_of_its_own(fake_session):
    fake_session.queue(FakeResponse(200, dict(CASES["redeem"]["answer"], refresh_token="RT")))
    assert _client().auth.redeem_identity_assertion("ID.JAG.VALUE")["refresh_token"] is None


def test_a_redeem_answer_without_a_token_raises(fake_session):
    fake_session.queue(FakeResponse(200, {"token_type": "Bearer"}))
    with pytest.raises(LumoAuthValidationError):
        _client().auth.redeem_identity_assertion("ID.JAG.VALUE")


def test_redeem_with_a_dpop_signer_repeats_once_for_a_nonce(fake_session):
    pytest.importorskip("cryptography", reason="needs cryptography")
    from lumoauth._jose import split_jws
    from lumoauth.dpop import DpopProofSigner

    signer = DpopProofSigner()
    fake_session.queue(
        FakeResponse(400, {"error": "use_dpop_nonce"}, headers={"DPoP-Nonce": "n1"}),
        FakeResponse(200, dict(CASES["redeem"]["answer"], token_type="DPoP")),
    )
    result = _client().auth.redeem_identity_assertion("ID.JAG.VALUE", dpop=signer)
    assert result["token_type"] == "DPoP"
    assert [kwargs["data"]["assertion"] for _m, _u, kwargs in fake_session.calls] == ["ID.JAG.VALUE"] * 2
    _header, claims, _input, _signature = split_jws(fake_session.calls[1][2]["headers"]["DPoP"])
    assert claims["nonce"] == "n1" and claims["htu"] == TOKEN_URL


def test_an_error_answer_is_not_repeated(fake_session):
    fake_session.queue(FakeResponse(400, {"error": "invalid_grant", "error_description": "replayed"}))
    with pytest.raises(LumoAuthApiError):
        _client().auth.redeem_identity_assertion("ID.JAG.VALUE")
    assert len(fake_session.calls) == 1


# ── Inputs and credentials ───────────────────────────────────────────


@pytest.mark.parametrize("case", VECTOR["invalid_inputs"], ids=lambda c: c["why"])
def test_invalid_inputs_make_no_request(fake_session, case):
    client = _client()
    with pytest.raises(LumoAuthValidationError):
        if case["call"] == "request":
            _request(client, case["input"])
        else:
            client.auth.redeem_identity_assertion(case["input"]["assertion"])
    assert fake_session.calls == []


@pytest.mark.parametrize(
    "options",
    [{"api_key": "lmk_x"}, {"client_id": "public-app"}, {"token_provider": lambda: "user-token"}],
    ids=["API key", "public client", "token only"],
)
def test_both_calls_need_a_client_credential(fake_session, options):
    client = LumoAuth(base_url=BASE, org_id=ORG, **options)
    with pytest.raises(LumoAuthConfigError):
        _request(client, CASES["request"]["input"])
    with pytest.raises(LumoAuthConfigError):
        client.auth.redeem_identity_assertion("ID.JAG.VALUE")
    assert fake_session.calls == []


def test_a_client_assertion_is_a_credential(fake_session):
    client = LumoAuth(base_url=BASE, org_id=ORG, client_id="agent-app")
    fake_session.queue(FakeResponse(200, CASES["redeem"]["answer"]))
    client.auth.redeem_identity_assertion("ID.JAG.VALUE", client_assertion=lambda: "SIGNED.ASSERTION")
    form = fake_session.last[2]["data"]
    assert form["client_id"] == "agent-app" and form["client_assertion"] == "SIGNED.ASSERTION"
