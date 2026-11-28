"""Attestation-based client authentication: ``ClientAttestation``,
``client_attestation_headers`` and ``client_attestation=`` on the calls; and the
key-based client authentication of ``exchange_code`` / ``refresh_token``."""

from __future__ import annotations

import json

import pytest

pytest.importorskip("cryptography", reason="attestation proofs are signed with cryptography")

from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa  # noqa: E402

from conftest import FakeResponse, FakeSession  # noqa: E402
from lumoauth import ClientAssertionSigner, ClientAttestation, LumoAuth  # noqa: E402
from lumoauth._jose import b64url_encode, public_jwk, public_key_from_jwk, sign, split_jws, verify  # noqa: E402
from lumoauth.client_attestation import (  # noqa: E402
    ATTESTATION_HEADER,
    ATTESTATION_POP_HEADER,
    ATTESTATION_POP_TYP,
)
from lumoauth.dpop import DpopKey  # noqa: E402
from lumoauth.errors import LumoAuthValidationError  # noqa: E402

BASE = "https://app.lumoauth.dev"
ORG = "acme-corp"
ISSUER = f"{BASE}/orgs/{ORG}/api/v1"
CLIENT = "client-attest-1"
NOW = 1_767_222_000
ATTESTER = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _b64(value) -> str:
    return b64url_encode(json.dumps(value, separators=(",", ":")).encode())


def attestation_for(instance_key, *, sub=CLIENT, typ="oauth-client-attestation+jwt", cnf=True) -> str:
    """An attestation as the recipe's attester signs it (RS256, kid, iss, sub, cnf.jwk)."""
    claims = {"iss": "https://attester.example.com", "sub": sub, "iat": NOW, "exp": NOW + 3600}
    if cnf:
        claims["cnf"] = {"jwk": public_jwk(instance_key.public_key())}
    signing_input = f"{_b64({'alg': 'RS256', 'kid': 'attester-1', 'typ': typ})}.{_b64(claims)}"
    return f"{signing_input}.{b64url_encode(sign(ATTESTER, 'RS256', signing_input.encode()))}"


@pytest.fixture()
def instance_key():
    return ec.generate_private_key(ec.SECP256R1())


def _client(**options) -> LumoAuth:
    options.setdefault("base_url", BASE)
    options.setdefault("org_id", ORG)
    return LumoAuth(**options)


def check_pop_as_lumoauth_does(pop: str, instance_key, *, audience=ISSUER, now=NOW) -> dict:
    """The checks of ClientAuthenticator::verifyAttestationPop (server), in Python."""
    header, claims, signing_input, signature = split_jws(pop)
    assert header["typ"] == "oauth-client-attestation-pop+jwt"
    assert header["alg"] in ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512")
    key = public_key_from_jwk(public_jwk(instance_key.public_key()))
    assert verify(key, header["alg"], signing_input, signature)
    assert claims["iss"] == CLIENT
    assert claims["aud"] == audience  # one value, the issuer identifier
    assert claims["exp"] - now <= 600 + 60
    assert isinstance(claims["jti"], str) and claims["jti"]
    return claims


def test_the_proof_has_the_header_and_claims_that_lumoauth_checks(instance_key):
    made = ClientAttestation(attestation_for(instance_key), instance_key, clock=lambda: NOW)
    assert made.client_id == CLIENT and made.alg == "ES256"
    claims = check_pop_as_lumoauth_does(made.pop(ISSUER, challenge="ch-1"), instance_key)
    assert (claims["iat"], claims["exp"], claims["challenge"]) == (NOW, NOW + 60, "ch-1")
    assert "challenge" not in split_jws(made.pop(ISSUER))[1]
    assert ATTESTATION_POP_TYP == "oauth-client-attestation-pop+jwt"


def test_every_proof_is_new(instance_key):
    made = ClientAttestation(attestation_for(instance_key), instance_key)
    assert split_jws(made.pop(ISSUER))[1]["jti"] != split_jws(made.pop(ISSUER))[1]["jti"]


@pytest.mark.parametrize("alg", ["PS256", "RS256"])
def test_an_rsa_instance_key_signs_ps256_or_rs256(alg):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    made = ClientAttestation(attestation_for(key), key, alg=alg, clock=lambda: NOW)
    assert split_jws(made.pop(ISSUER))[0]["alg"] == alg
    check_pop_as_lumoauth_does(made.pop(ISSUER), key)


def test_a_dpop_key_and_a_pem_text_can_be_the_instance_key():
    dpop_key = DpopKey.generate()
    made = ClientAttestation(attestation_for(dpop_key._private_key), dpop_key)
    check_pop_as_lumoauth_does(made.pop(ISSUER, now=NOW), dpop_key._private_key)
    made = ClientAttestation(attestation_for(dpop_key._private_key), dpop_key.to_pem())
    assert made.alg == "ES256"


def test_refused_attestations_and_keys(instance_key):
    other = ec.generate_private_key(ec.SECP256R1())
    cases = [
        lambda: ClientAttestation("not-a-jwt", instance_key),
        lambda: ClientAttestation(attestation_for(instance_key, typ="JWT"), instance_key),
        lambda: ClientAttestation(attestation_for(instance_key, cnf=False), instance_key),
        lambda: ClientAttestation(attestation_for(other), instance_key),  # cnf.jwk names another key
        lambda: ClientAttestation(attestation_for(instance_key), instance_key, client_id="someone-else"),
        lambda: ClientAttestation(attestation_for(instance_key, sub=""), instance_key),
        lambda: ClientAttestation(attestation_for(instance_key), instance_key, lifetime=601),
        lambda: ClientAttestation(attestation_for(instance_key), instance_key, alg="PS256"),  # EC key
    ]
    for case in cases:
        with pytest.raises(LumoAuthValidationError):
            case()
    ed = ed25519.Ed25519PrivateKey.generate()
    with pytest.raises(LumoAuthValidationError):
        ClientAttestation(attestation_for(ed), ed)  # LumoAuth accepts no EdDSA proof


def test_client_attestation_headers_of_the_auth_namespace(instance_key):
    attestation = attestation_for(instance_key)
    headers = _client().auth.client_attestation_headers(attestation, instance_key, challenge="c")
    assert set(headers) == {ATTESTATION_HEADER, ATTESTATION_POP_HEADER}
    assert headers["OAuth-Client-Attestation"] == attestation
    claims = split_jws(headers["OAuth-Client-Attestation-PoP"])[1]
    assert (claims["aud"], claims["challenge"]) == (ISSUER, "c")
    custom = LumoAuth(custom_domain="auth.acme.com").auth.client_attestation_headers(attestation, instance_key)
    assert split_jws(custom[ATTESTATION_POP_HEADER])[1]["aud"] == "https://auth.acme.com"


def test_client_credentials_with_an_attestation(fake_session: FakeSession, instance_key):
    made = ClientAttestation(attestation_for(instance_key), instance_key)
    fake_session.queue(FakeResponse(200, {"access_token": "t", "token_type": "Bearer"}))
    _client(api_key="lmk_not_sent").auth.client_credentials(made.client_id, client_attestation=made, scopes=["reports:send"])
    method, url, kw = fake_session.last
    assert url == f"{ISSUER}/oauth/token"
    # The two headers take the place of a secret; client_id goes in the body too.
    assert kw["data"] == {"grant_type": "client_credentials", "client_id": CLIENT, "scope": "reports:send"}
    assert kw["headers"][ATTESTATION_HEADER] == made.attestation
    check_pop_as_lumoauth_does(kw["headers"][ATTESTATION_POP_HEADER], instance_key, now=split_jws(kw["headers"][ATTESTATION_POP_HEADER])[1]["iat"])
    assert "Authorization" not in kw["headers"] and "X-API-Key" not in kw["headers"]
    with pytest.raises(LumoAuthValidationError):
        _client().auth.client_credentials(CLIENT, "secret", client_attestation=made)


def test_introspection_and_par_sign_a_new_proof_per_request(fake_session: FakeSession, instance_key):
    made = ClientAttestation(attestation_for(instance_key), instance_key)
    fake_session.queue(
        FakeResponse(200, {"active": False}),
        FakeResponse(201, {"request_uri": "urn:ietf:params:oauth:request_uri:x", "expires_in": 600}),
    )
    auth = _client().auth
    auth.introspect("t", client_attestation=made)
    auth.push_authorization_request({"redirect_uri": "https://a.example/cb"}, client_attestation=made)
    (_, _, first), (_, _, second) = fake_session.calls
    assert first["data"]["client_id"] == second["data"]["client_id"] == CLIENT
    assert first["headers"][ATTESTATION_POP_HEADER] != second["headers"][ATTESTATION_POP_HEADER]


def test_ready_headers_work_once_and_polling_needs_the_object(fake_session: FakeSession, instance_key):
    made = ClientAttestation(attestation_for(instance_key), instance_key)
    headers = made.headers(ISSUER)
    fake_session.queue(FakeResponse(200, {"active": False}))
    _client().auth.introspect("t", client_id=CLIENT, client_attestation=headers)
    assert fake_session.last[2]["headers"][ATTESTATION_POP_HEADER] == headers[ATTESTATION_POP_HEADER]
    with pytest.raises(LumoAuthValidationError):
        _client().auth.poll_device_token("dc", client_id=CLIENT, client_attestation=headers)
    with pytest.raises(LumoAuthValidationError):
        _client().auth.introspect("t", client_id="other", client_attestation=made)

    slept = []
    fake_session.queue(
        FakeResponse(400, {"error": "authorization_pending"}), FakeResponse(200, {"access_token": "t"})
    )
    _client().auth.poll_device_token("dc", client_attestation=made, sleep=slept.append, clock=lambda: 0.0)
    pops = [kw["headers"][ATTESTATION_POP_HEADER] for _, _, kw in fake_session.calls[-2:]]
    assert pops[0] != pops[1]


def test_exchange_code_and_refresh_with_a_key(fake_session: FakeSession, instance_key):
    signer = ClientAssertionSigner.generate("PS256", key_id="k")
    made = ClientAttestation(attestation_for(instance_key), instance_key)
    fake_session.default_response = FakeResponse(200, {"access_token": "t"})
    auth = _client().auth
    auth.exchange_code("code-1", "https://a.example/cb", client_id="client_fapi", client_assertion=signer, code_verifier="v")
    data = fake_session.last[2]["data"]
    assert data["client_assertion_type"] == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    assert split_jws(data["client_assertion"])[1]["aud"] == ISSUER
    assert "client_secret" not in data and data["code_verifier"] == "v"

    auth.refresh_token("rt-1", client_id=CLIENT, client_attestation=made)
    kw = fake_session.last[2]
    assert kw["data"]["client_id"] == CLIENT and ATTESTATION_POP_HEADER in kw["headers"]

    # A secret still goes in the form body, as before.
    auth.exchange_code("code-1", "https://a.example/cb", client_id="c", client_secret="s")
    assert fake_session.last[2]["data"]["client_secret"] == "s"
    with pytest.raises(LumoAuthValidationError):
        auth.refresh_token("rt-1", client_id="c", client_secret="s", client_assertion=signer)


def test_token_exchange_takes_an_attestation(fake_session: FakeSession, instance_key):
    made = ClientAttestation(attestation_for(instance_key), instance_key)
    fake_session.queue(FakeResponse(200, {"access_token": "t"}))
    _client().auth.token_exchange("subject", client_attestation=made)
    kw = fake_session.last[2]
    assert kw["data"]["client_id"] == CLIENT and ATTESTATION_HEADER in kw["headers"]


def test_an_attestation_names_its_client_over_the_configured_one(fake_session: FakeSession, instance_key):
    made = ClientAttestation(attestation_for(instance_key), instance_key)
    fake_session.queue(FakeResponse(200, {"active": False}))
    _client(client_id="client_default", client_secret="default-secret").auth.introspect("t", client_attestation=made)
    kw = fake_session.last[2]
    assert kw["data"] == {"token": "t", "client_id": CLIENT}
    assert "Authorization" not in kw["headers"]
