"""RFC 9101 signed request objects: ``create_request_object``."""

from __future__ import annotations

import pytest

pytest.importorskip("cryptography", reason="request objects are signed with cryptography")

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa  # noqa: E402

from conftest import FakeResponse, FakeSession  # noqa: E402
from lumoauth import ClientAssertionSigner, LumoAuth  # noqa: E402
from lumoauth._jose import public_jwk, public_key_from_jwk, split_jws, verify  # noqa: E402
from lumoauth.errors import LumoAuthConfigError, LumoAuthValidationError  # noqa: E402
from lumoauth.jar import REQUEST_OBJECT_TYP, create_request_object  # noqa: E402

BASE = "https://app.lumoauth.dev"
ORG = "acme-corp"
ISSUER = f"{BASE}/orgs/{ORG}/api/v1"
NOW = 1_767_222_000
PARAMS = {
    "response_type": "code",
    "redirect_uri": "https://app.example.com/callback",
    "scope": ["openid", "profile"],
    "state": "st-1",
    "nonce": "n-1",
    "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    "code_challenge_method": "S256",
    "response_mode": "query.jwt",
    "max_age": 300,
    "authorization_details": [{"type": "payment_initiation", "actions": ["initiate"]}],
}


def _check_signature(jwt: str, key) -> None:
    header, _, signing_input, signature = split_jws(jwt)
    pub = public_key_from_jwk(public_jwk(key.public_key()))
    assert verify(pub, header["alg"], signing_input, signature)


@pytest.mark.parametrize(
    "alg,make",
    [
        ("PS256", lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048)),
        ("ES256", lambda: ec.generate_private_key(ec.SECP256R1())),
        ("RS256", lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048)),
        ("ES384", lambda: ec.generate_private_key(ec.SECP384R1())),
    ],
)
def test_the_request_object_has_the_header_and_claims_of_rfc_9101(alg, make):
    key = make()
    jwt = create_request_object(
        PARAMS, key=key, alg=alg, kid="app-key-1", client_id="client_fapi", audience=ISSUER, now=NOW
    )
    header, claims, _, _ = split_jws(jwt)
    assert header == {"alg": alg, "typ": REQUEST_OBJECT_TYP, "kid": "app-key-1"}
    assert REQUEST_OBJECT_TYP == "oauth-authz-req+jwt"
    assert (claims["iss"], claims["aud"], claims["client_id"]) == ("client_fapi", ISSUER, "client_fapi")
    assert (claims["iat"], claims["nbf"], claims["exp"]) == (NOW, NOW, NOW + 300)
    assert isinstance(claims["jti"], str) and len(claims["jti"]) >= 16
    assert claims["scope"] == "openid profile"
    assert claims["max_age"] == 300
    assert claims["authorization_details"] == PARAMS["authorization_details"]
    assert claims["response_mode"] == "query.jwt"
    _check_signature(jwt, key)


def test_each_request_object_has_its_own_jti():
    key = ec.generate_private_key(ec.SECP256R1())
    a = split_jws(create_request_object(PARAMS, key=key, client_id="c", audience=ISSUER))[1]["jti"]
    b = split_jws(create_request_object(PARAMS, key=key, client_id="c", audience=ISSUER))[1]["jti"]
    assert a != b


def test_a_pem_key_and_a_client_assertion_signer_work():
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    jwt = create_request_object(PARAMS, key=pem, client_id="c", audience=ISSUER)
    assert split_jws(jwt)[0]["alg"] == "ES256"
    _check_signature(jwt, key)

    signer = ClientAssertionSigner.generate("PS256", key_id="kid-ps")
    header = split_jws(create_request_object(PARAMS, key=signer, client_id="c", audience=ISSUER))[0]
    assert (header["alg"], header["kid"]) == ("PS256", "kid-ps")


@pytest.mark.parametrize(
    "kwargs",
    [
        {"lifetime": 0},
        {"lifetime": 601},
        {"alg": "HS256"},
        {"alg": "none"},
        {"alg": "ES256"},  # an RSA key cannot sign ES256
        {"client_id": ""},
        {"audience": ""},
    ],
)
def test_refused_options(kwargs):
    options = {"key": rsa.generate_private_key(public_exponent=65537, key_size=2048), "client_id": "c", "audience": ISSUER}
    options.update(kwargs)
    with pytest.raises((LumoAuthValidationError, LumoAuthConfigError)):
        create_request_object(PARAMS, **options)


def test_eddsa_is_refused_because_lumoauth_does_not_accept_it():
    with pytest.raises(LumoAuthValidationError):
        create_request_object(PARAMS, key=ed25519.Ed25519PrivateKey.generate(), client_id="c", audience=ISSUER)


@pytest.mark.parametrize(
    "extra",
    [{"client_id": "other"}, {"request": "x"}, {"request_uri": "urn:x"}, {"iss": "x"}, {"exp": 1}, {"aud": "x"}],
)
def test_refused_parameters(extra):
    key = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(LumoAuthValidationError):
        create_request_object({**PARAMS, **extra}, key=key, client_id="c", audience=ISSUER)


def test_the_auth_namespace_uses_the_issuer_and_the_configured_client():
    key = ec.generate_private_key(ec.SECP256R1())
    jwt = LumoAuth(base_url=BASE, org_id=ORG, client_id="client_fapi").auth.create_request_object(PARAMS, key=key)
    claims = split_jws(jwt)[1]
    assert (claims["iss"], claims["aud"]) == ("client_fapi", ISSUER)

    custom = LumoAuth(custom_domain="auth.acme.com").auth.create_request_object(PARAMS, key=key, client_id="c")
    assert split_jws(custom)[1]["aud"] == "https://auth.acme.com"

    with pytest.raises(LumoAuthConfigError):
        LumoAuth(base_url=BASE, org_id=ORG).auth.create_request_object(PARAMS, key=key)


def test_a_request_object_can_be_pushed(fake_session: FakeSession):
    key = ec.generate_private_key(ec.SECP256R1())
    fake_session.queue(FakeResponse(201, {"request_uri": "urn:ietf:params:oauth:request_uri:x", "expires_in": 600}))
    auth = LumoAuth(base_url=BASE, org_id=ORG, client_id="client_fapi", client_secret="s").auth
    request = auth.create_request_object(PARAMS, key=key)
    auth.push_authorization_request({"request": request})
    assert fake_session.last[2]["data"] == {"request": request, "client_id": "client_fapi"}
