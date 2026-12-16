"""``verify_id_token``: the checks of OpenID Connect Core 1.0, section 3.1.3.7."""

from __future__ import annotations

import json
from typing import Any, Dict

import pytest

pytest.importorskip("cryptography", reason="ID tokens are verified with cryptography")

from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402

from conftest import FakeResponse, FakeSession  # noqa: E402
from lumoauth import IdTokenClaims, IdTokenVerifier, LumoAuth, verify_id_token  # noqa: E402
from lumoauth._jose import b64url_encode, public_jwk, sign  # noqa: E402
from lumoauth.errors import LumoAuthConfigError, LumoAuthNetworkError, LumoAuthTokenError  # noqa: E402

BASE = "https://app.lumoauth.dev"
ISSUER = f"{BASE}/orgs/acme-corp/api/v1"
CLIENT = "client_web"
NOW = 1_767_222_000

RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
EC_KEY = ec.generate_private_key(ec.SECP256R1())
JWKS = {
    "keys": [
        {**public_jwk(RSA_KEY.public_key()), "kid": "org-rsa", "use": "sig", "alg": "RS256"},
        {**public_jwk(EC_KEY.public_key()), "kid": "org-ec", "use": "sig"},
    ]
}


def _b64(value: Dict[str, Any]) -> str:
    return b64url_encode(json.dumps(value, separators=(",", ":")).encode())


def make_token(*, alg="RS256", kid="org-rsa", key=None, typ: Any = "JWT", head=None, **claims: Any) -> str:
    payload = {"iss": ISSUER, "sub": "usr_1", "aud": CLIENT, "iat": NOW, "exp": NOW + 3600, "nonce": "n-1"}
    payload.update(claims)
    payload = {k: v for k, v in payload.items() if v is not None}
    header = {"alg": alg, "kid": kid, "typ": typ, **(head or {})}
    header = {k: v for k, v in header.items() if v is not None}
    signing_input = f"{_b64(header)}.{_b64(payload)}"
    if alg in ("none", "HS256"):
        return f"{signing_input}.{b64url_encode(b'sig')}"
    signature = sign(key or (EC_KEY if alg.startswith("ES") else RSA_KEY), alg, signing_input.encode())
    return f"{signing_input}.{b64url_encode(signature)}"


def verifier(**kwargs: Any) -> IdTokenVerifier:
    return IdTokenVerifier(ISSUER, client_id=CLIENT, jwks=JWKS, **kwargs)


@pytest.mark.parametrize("alg,kid", [("RS256", "org-rsa"), ("ES256", "org-ec")])
@pytest.mark.parametrize("typ", ["JWT", "jwt", None])
def test_a_valid_token_gives_the_person(alg, kid, typ):
    who = verifier().verify(
        make_token(alg=alg, kid=kid, typ=typ, email="ana@example.com", auth_time=NOW - 5, amr=["pwd", "otp"], sid="s-1"),
        nonce="n-1",
        now=NOW,
    )
    assert isinstance(who, IdTokenClaims)
    assert (who.sub, who.aud, who.nonce, who.auth_time, who.amr, who.sid) == (
        "usr_1", (CLIENT,), "n-1", NOW - 5, ("pwd", "otp"), "s-1",
    )
    assert who.claims["email"] == "ana@example.com"
    assert "ana@example.com" not in repr(who)


def test_azp_decides_when_the_token_names_several_audiences():
    assert verifier().verify(make_token(aud=[CLIENT, "other"], azp=CLIENT), now=NOW).azp == CLIENT
    assert verifier().verify(make_token(azp=CLIENT), now=NOW).azp == CLIENT


OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.mark.parametrize(
    "kwargs,code",
    [
        (dict(typ="at+jwt"), "ID_TOKEN_WRONG_TYPE"),
        (dict(typ="logout+jwt"), "ID_TOKEN_WRONG_TYPE"),
        (dict(alg="none"), "ID_TOKEN_BAD_ALG"),
        (dict(alg="HS256"), "ID_TOKEN_BAD_ALG"),
        (dict(alg="PS256"), "ID_TOKEN_BAD_ALG"),  # the key says RS256
        (dict(head={"alg": "ES256"}), "ID_TOKEN_BAD_ALG"),  # an RSA key
        (dict(head={"crit": ["x"]}), "ID_TOKEN_MALFORMED"),
        (dict(key=OTHER_KEY), "ID_TOKEN_BAD_SIGNATURE"),
        (dict(kid="gone"), "TOKEN_UNKNOWN_KEY"),
        (dict(iss="https://evil.example"), "ID_TOKEN_WRONG_ISSUER"),
        (dict(iss=None), "ID_TOKEN_WRONG_ISSUER"),
        (dict(aud="client_other"), "ID_TOKEN_WRONG_AUDIENCE"),
        (dict(aud=None), "ID_TOKEN_WRONG_AUDIENCE"),
        (dict(azp="client_other"), "ID_TOKEN_WRONG_AZP"),
        (dict(aud=[CLIENT, "other"]), "ID_TOKEN_WRONG_AZP"),
        (dict(sub=None), "ID_TOKEN_MISSING_CLAIM"),
        (dict(exp=None), "ID_TOKEN_MISSING_CLAIM"),
        (dict(iat=None), "ID_TOKEN_MISSING_CLAIM"),
        (dict(exp=True), "ID_TOKEN_MISSING_CLAIM"),
        (dict(exp=NOW - 60), "ID_TOKEN_EXPIRED"),
        (dict(iat=NOW + 61), "ID_TOKEN_NOT_YET_VALID"),
        (dict(nbf=NOW + 61), "ID_TOKEN_NOT_YET_VALID"),
        (dict(nonce="n-2"), "ID_TOKEN_NONCE_MISMATCH"),
        (dict(nonce=None), "ID_TOKEN_NONCE_MISMATCH"),
    ],
)
def test_refusals_have_a_stable_code(kwargs, code):
    with pytest.raises(LumoAuthTokenError) as e:
        verifier().verify(make_token(**kwargs), nonce="n-1", now=NOW)
    assert e.value.code == code


@pytest.mark.parametrize("token", ["", None, "a.b", "a.b.c", "not a token"])
def test_garbage_is_malformed(token):
    with pytest.raises(LumoAuthTokenError) as e:
        verifier().verify(token, now=NOW)
    assert e.value.code == "ID_TOKEN_MALFORMED"


def test_the_nonce_is_checked_only_when_given_and_never_empty():
    assert verifier().verify(make_token(), now=NOW).nonce == "n-1"
    # A lost session gives "": that is an error of the caller, not "no nonce".
    with pytest.raises(LumoAuthConfigError):
        verifier().verify(make_token(nonce=""), nonce="", now=NOW)


def test_the_function_and_the_custom_domain():
    token = make_token(iss="https://auth.acme.com")
    who = verify_id_token(token, client_id=CLIENT, custom_domain="auth.acme.com", jwks=JWKS, now=NOW)
    assert who.iss == "https://auth.acme.com"
    with pytest.raises(LumoAuthConfigError):
        verify_id_token(token, client_id="", issuer=ISSUER, jwks=JWKS)


def test_unreadable_keys_have_their_own_code():
    def fetch(url: str) -> Any:
        raise LumoAuthNetworkError("down")

    with pytest.raises(LumoAuthTokenError) as e:
        verify_id_token(make_token(), client_id=CLIENT, issuer=ISSUER, fetch=fetch, now=NOW)
    assert e.value.code == "TOKEN_KEYS_UNAVAILABLE"


def test_the_client_reads_the_keys_once(fake_session: FakeSession):
    client = LumoAuth(base_url=BASE, org_id="acme-corp", client_id=CLIENT)
    fake_session.queue(FakeResponse(200, {"issuer": ISSUER, "jwks_uri": f"{ISSUER}/jwks"}), FakeResponse(200, JWKS))
    for _ in range(2):
        assert client.auth.verify_id_token(make_token(), nonce="n-1", now=NOW).sub == "usr_1"
    assert [c[1] for c in fake_session.calls] == [f"{ISSUER}/.well-known/openid-configuration", f"{ISSUER}/jwks"]
    with pytest.raises(LumoAuthConfigError):
        LumoAuth(base_url=BASE, org_id="acme-corp").auth.verify_id_token(make_token())
