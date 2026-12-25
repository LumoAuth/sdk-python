"""Transaction tokens (``transaction-tokens.json``): request one, verify one."""

from __future__ import annotations

import base64
import json
import time
from typing import Any, Dict

import pytest

pytest.importorskip("cryptography", reason="needs cryptography")

from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

import lumoauth  # noqa: E402
from conftest import FakeResponse, FakeSession, load_vector  # noqa: E402
from lumoauth import (  # noqa: E402
    AccessTokenVerifier,
    LumoAuth,
    LumoAuthAgent,
    LumoAuthConfigError,
    LumoAuthValidationError,
    TransactionToken,
    TransactionTokenVerifier,
    verify_transaction_token,
)
from lumoauth._jose import b64url_encode, public_jwk, sign  # noqa: E402
from lumoauth.errors import LumoAuthTokenError  # noqa: E402
from lumoauth.resources.auth import ID_TOKEN_TYPE, JWT_TOKEN_TYPE, REFRESH_TOKEN_TYPE  # noqa: E402

VECTOR = load_vector("transaction-tokens.json")
CASES = VECTOR["cases"]
VERIFY = VECTOR["verify_cases"]
BASE = "https://app.lumoauth.dev"
ORG = "acme"
TOKEN_URL = f"{BASE}/orgs/{ORG}/api/v1/oauth/token"
ISSUER = VERIFY["issuer"]

KEY = ec.generate_private_key(ec.SECP256R1())
OTHER_KEY = ec.generate_private_key(ec.SECP256R1())
JWKS = {"keys": [dict(public_jwk(KEY.public_key()), kid=VERIFY["good_header"]["kid"])]}


def _client() -> LumoAuth:
    return LumoAuth(base_url=BASE, org_id=ORG, client_id="gateway-client", client_secret="GATEWAY_SECRET")


def _basic(client_id: str, secret: str) -> str:
    return "Basic " + base64.b64encode(f"{client_id}:{secret}".encode()).decode()


# ── Constants ────────────────────────────────────────────────────────


def test_constants():
    constants = VECTOR["constants"]
    for member in ("token_type", "typ"):
        assert getattr(lumoauth, constants[member]["names"]["python"]) == constants[member]["value"]
    assert VERIFY["audience"] == ISSUER + constants["audience_suffix"]["value"]
    assert TransactionTokenVerifier(ISSUER, jwks=JWKS).audience == VERIFY["audience"]


# ── Request ──────────────────────────────────────────────────────────


def test_request_case(fake_session):
    case = CASES["request"]
    fake_session.queue(FakeResponse(200, case["answer"]))
    given = case["input"]
    result = _client().auth.request_transaction_token(
        given["subject_token"], purpose=given["purpose"], scopes=given["scope"]
    )
    method, url, kwargs = fake_session.last
    assert (method, url) == ("POST", TOKEN_URL)
    form = dict(kwargs["data"])
    assert json.loads(form["azd"]) == json.loads(case["form"]["azd"])
    assert form == case["form"]
    assert kwargs["headers"]["Authorization"] == _basic("gateway-client", "GATEWAY_SECRET")
    assert isinstance(result, TransactionToken)
    assert {
        "token": result.token,
        "expires_in": result.expires_in,
        "issued_token_type": result.issued_token_type,
    } == case["result"]
    assert result.token not in repr(result)


def test_request_minimal_case(fake_session):
    case = CASES["request_minimal"]
    fake_session.queue(FakeResponse(200, CASES["request"]["answer"]))
    _client().auth.request_transaction_token(case["input"]["subject_token"])
    form = fake_session.last[2]["data"]
    assert form == case["form"]
    assert not {"resource", "audience", "actor_token", "scope", "requested_token_lifetime", "purpose", "azd"} & set(form)


def test_request_two_scopes_case(fake_session):
    case = CASES["request_two_scopes"]
    fake_session.queue(FakeResponse(200, CASES["request"]["answer"]))
    _client().auth.request_transaction_token(case["input"]["subject_token"], scopes=case["input"]["scope"])
    assert json.loads(fake_session.last[2]["data"]["azd"]) == case["azd"]
    assert "scope" not in fake_session.last[2]["data"]


def test_wrong_issued_type_case(fake_session):
    fake_session.queue(FakeResponse(200, CASES["wrong_issued_type"]["answer"]))
    with pytest.raises(LumoAuthValidationError) as raised:
        _client().auth.request_transaction_token("USER_ACCESS_TOKEN")
    assert "SOME.ACCESS.TOKEN" not in str(raised.value)


def test_an_answer_without_a_token_raises(fake_session):
    fake_session.queue(FakeResponse(200, {"issued_token_type": lumoauth.TRANSACTION_TOKEN_TYPE}))
    with pytest.raises(LumoAuthValidationError):
        _client().auth.request_transaction_token("USER_ACCESS_TOKEN")


@pytest.mark.parametrize("subject_type", [ID_TOKEN_TYPE, JWT_TOKEN_TYPE])
def test_other_subject_token_types(fake_session, subject_type):
    fake_session.queue(FakeResponse(200, CASES["request"]["answer"]))
    _client().auth.request_transaction_token("SUBJECT", subject_token_type=subject_type)
    assert fake_session.last[2]["data"]["subject_token_type"] == subject_type


@pytest.mark.parametrize(
    "arguments",
    [
        {"subject_token": ""},
        {"subject_token": "T", "subject_token_type": REFRESH_TOKEN_TYPE},
        {"subject_token": "T", "purpose": ""},
        {"subject_token": "T", "purpose": "two words"},
        {"subject_token": "T", "purpose": "p" * 65},
        {"subject_token": "T", "purpose": "caf\u00e9"},
    ],
    ids=["no subject", "refresh token", "empty purpose", "space", "too long", "not ASCII"],
)
def test_invalid_inputs_make_no_request(fake_session, arguments):
    with pytest.raises(LumoAuthValidationError):
        _client().auth.request_transaction_token(**arguments)
    assert fake_session.calls == []


def test_a_client_without_a_client_id_cannot_ask(fake_session):
    with pytest.raises(LumoAuthConfigError):
        LumoAuth(base_url=BASE, org_id=ORG, api_key="lmk_x").auth.request_transaction_token("T")
    assert fake_session.calls == []


def test_the_agent_asks_as_itself(fake_session):
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_gateway", client_secret="AGENT_SECRET")
    case = CASES["request"]
    fake_session.queue(FakeResponse(200, case["answer"]))
    result = agent.request_transaction_token("USER_ACCESS_TOKEN", purpose="schedule-meeting", scopes=["calendar:read"])
    form = dict(fake_session.last[2]["data"])
    assert form.pop("client_id") == "agt_gateway" and form.pop("client_secret") == "AGENT_SECRET"
    assert form == case["form"]
    assert result.token == case["result"]["token"]
    # One request: the exchange needs no sign-in of the agent first.
    assert len(fake_session.calls) == 1


def test_an_agent_without_a_credential_cannot_ask(fake_session):
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG)
    with pytest.raises(LumoAuthConfigError):
        agent.request_transaction_token("USER_ACCESS_TOKEN")
    assert fake_session.calls == []


# ── Verify ───────────────────────────────────────────────────────────


def _value(value: Any, now: int) -> Any:
    if value == "<now>":
        return now
    if isinstance(value, str) and value.startswith("<now ") and value.endswith(">"):
        sign_, amount = value[5:-1].split()
        return now + int(amount) if sign_ == "+" else now - int(amount)
    return value


def _jws(header: Dict[str, Any], claims: Dict[str, Any], key: Any = KEY) -> str:
    h = b64url_encode(json.dumps(header).encode())
    p = b64url_encode(json.dumps(claims).encode())
    signing_input = f"{h}.{p}".encode()
    signature = sign(key, "ES256", signing_input) if header.get("alg") == "ES256" else b"not-a-signature"
    return f"{h}.{p}.{b64url_encode(signature)}"


def _token(change: Dict[str, Any]) -> str:
    now = int(time.time())
    header = dict(VERIFY["good_header"])
    claims = {name: _value(value, now) for name, value in VERIFY["good_claims"].items()}
    key = KEY
    for path, value in change.items():
        if path == "signature":
            key = OTHER_KEY
            continue
        target, name = path.split(".", 1)
        (header if target == "header" else claims)[name] = _value(value, now)
    return _jws(header, claims, key)


def test_a_good_token_gives_its_claims():
    claims = verify_transaction_token(_token({}), issuer=ISSUER, jwks=JWKS)
    good = VERIFY["good_claims"]
    assert claims.txn == good["txn"] and claims.sub == good["sub"] and claims.purp == good["purp"]
    assert claims.azd == good["azd"] and claims.req_ctx == good["req_ctx"]
    assert claims.aud == VERIFY["audience"] and claims.iss == ISSUER
    assert claims.exp - claims.iat == 300
    assert claims.scopes == ("calendar:read",)
    assert claims.requesting_workload == "gateway-client"


@pytest.mark.parametrize("case", VERIFY["refused"], ids=lambda c: c["why"])
def test_refused_tokens(case):
    with pytest.raises(LumoAuthTokenError):
        verify_transaction_token(_token(case["change"]), issuer=ISSUER, jwks=JWKS)


@pytest.mark.parametrize("token", ["", "a.b", "a.b.c.d", "not a token"])
def test_a_malformed_token_is_refused(token):
    with pytest.raises(LumoAuthTokenError):
        verify_transaction_token(token, issuer=ISSUER, jwks=JWKS)


def test_times_have_at_most_60_seconds_of_leeway():
    verifier = TransactionTokenVerifier(ISSUER, jwks=JWKS)
    verifier.verify(_token({"claims.exp": "<now - 30>"}))
    verifier.verify(_token({"claims.iat": "<now + 30>"}))
    for change in ({"claims.iat": "<now + 120>"}, {"claims.nbf": "<now + 120>"}, {"claims.exp": "soon"}):
        with pytest.raises(LumoAuthTokenError):
            verifier.verify(_token(change))
    with pytest.raises(LumoAuthConfigError):
        TransactionTokenVerifier(ISSUER, jwks=JWKS, clock_skew=61)
    with pytest.raises(LumoAuthConfigError):
        verify_transaction_token(_token({}), issuer=ISSUER, jwks=JWKS, clock_skew=600)


def test_the_typ_is_compared_exactly():
    for typ in ("TXN_TOKEN+JWT", "application/txn_token+jwt", None):
        with pytest.raises(LumoAuthTokenError):
            verify_transaction_token(_token({"header.typ": typ}), issuer=ISSUER, jwks=JWKS)


def test_the_access_token_verifier_refuses_a_transaction_token():
    verifier = AccessTokenVerifier(ISSUER, VERIFY["audience"], jwks=JWKS)
    with pytest.raises(LumoAuthTokenError):
        verifier.verify(_token({}))


def test_the_issuer_of_a_custom_domain():
    issuer = "https://auth.acme.com"
    now = int(time.time())
    claims = dict(VERIFY["good_claims"], iss=issuer, aud=issuer + "/txn", iat=now, exp=now + 300)
    token = _jws(dict(VERIFY["good_header"]), claims)
    assert verify_transaction_token(token, custom_domain="auth.acme.com", jwks=JWKS).txn == claims["txn"]


def test_no_issuer_is_a_configuration_error():
    with pytest.raises(LumoAuthConfigError):
        verify_transaction_token(_token({}), jwks=JWKS)
