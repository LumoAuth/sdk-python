"""``lumoauth.fastapi.require_access_token`` against ``resource-server-bearer.json``.

Every token in this module is signed here with a generated key. Skipped
without ``cryptography``, ``fastapi`` or ``httpx``, and when the contract is
not checked out.
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any, Dict, List, Optional

import pytest

pytest.importorskip("cryptography", reason="needs cryptography")
pytest.importorskip("fastapi", reason="needs fastapi")
pytest.importorskip("httpx", reason="FastAPI's TestClient needs httpx")

from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from fastapi import Depends, FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from conftest import load_vector  # noqa: E402
from lumoauth._jose import b64url_encode, public_jwk, sign  # noqa: E402
from lumoauth.dpop import DpopProofSigner  # noqa: E402
from lumoauth.errors import LumoAuthConfigError, LumoAuthNetworkError  # noqa: E402
from lumoauth.fastapi import AccessTokenClaims, require_access_token  # noqa: E402

VECTOR = load_vector("resource-server-bearer.json")
CASES = VECTOR["request_cases"]
AUDIENCE = CASES["audience"]
ISSUER = CASES["issuer"]
ORIGIN = "https://api.acme.com"

KEY = ec.generate_private_key(ec.SECP256R1())
OTHER_KEY = ec.generate_private_key(ec.SECP256R1())
JWKS = {"keys": [dict(public_jwk(KEY.public_key()), kid=CASES["good_header"]["kid"])]}

ENV_NAMES = ("LUMOAUTH_AUDIENCE", "LUMOAUTH_URL", "LUMOAUTH_ORG_ID", "LUMOAUTH_CUSTOM_DOMAIN")


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    for name in ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("LUMO_ORG_ID", raising=False)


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
    if header.get("alg") in ("ES256",):
        signature = sign(key, "ES256", signing_input)
    else:
        # "none" and "HS256": no signature of ours can be valid for them.
        signature = b"not-a-signature"
    return f"{h}.{p}.{b64url_encode(signature)}"


def _token(case: Dict[str, Any], signer: Optional[DpopProofSigner]) -> str:
    if "token" in case:
        return case["token"]
    now = int(time.time())
    header = dict(CASES["good_header"])
    claims = {name: _value(value, now) for name, value in CASES["good_claims"].items()}
    key = KEY
    for path, value in (case.get("change") or {}).items():
        if path == "signature":
            key = OTHER_KEY
            continue
        target, name = path.split(".", 1)
        store = header if target == "header" else claims
        if name == "cnf":
            assert signer is not None
            value = {"jkt": signer.thumbprint}
        value = _value(value, now)
        if value is None:
            store.pop(name, None)
        else:
            store[name] = value
    return _jws(header, claims, key)


def _app(**options: Any) -> TestClient:
    options.setdefault("audience", AUDIENCE)
    options.setdefault("issuer", ISSUER)
    options.setdefault("jwks", JWKS)
    options.setdefault("public_origin", ORIGIN)
    app = FastAPI()
    auth = require_access_token(**options)

    @app.get("/orders")
    def orders(caller: AccessTokenClaims = Depends(auth)):
        return {"sub": caller.sub, "scope": caller.scope, "client_id": caller.client_id}

    return TestClient(app)


def _proof_headers(case: Dict[str, Any], signer: DpopProofSigner, token: str) -> List[Dict[str, str]]:
    """The request headers of the case: one entry for each request to send."""
    scheme = case.get("scheme", "Bearer")
    proof = case.get("proof")
    url = f"{ORIGIN}/orders"
    if proof is None:
        return [{"Authorization": f"{scheme} {token}"}]
    if proof == "valid":
        return [signer.headers("GET", url, token)]
    if proof == "signed with another key":
        return [DpopProofSigner().headers("GET", url, token)]
    if proof == "htu of another path":
        return [signer.headers("GET", f"{ORIGIN}/payments", token)]
    if proof == "no ath":
        headers = signer.headers("GET", url, token)
        headers["DPoP"] = signer.create_proof("GET", url)  # a proof without the token hash
        return [headers]
    if proof == "the same jti again":
        headers = signer.headers("GET", url, token)
        return [headers, headers]
    raise AssertionError(f"unknown proof kind {proof!r}")


# ── Start-up ──────────────────────────────────────────────────────────


@pytest.mark.parametrize("case", VECTOR["startup_cases"], ids=lambda c: c["result"])
def test_startup(case, monkeypatch):
    if case["env_LUMOAUTH_AUDIENCE"] is not None:
        monkeypatch.setenv("LUMOAUTH_AUDIENCE", case["env_LUMOAUTH_AUDIENCE"])
    options: Dict[str, Any] = {"issuer": ISSUER, "jwks": JWKS}
    if case["audience"] is not None:
        options["audience"] = case["audience"]
    if case["result"].startswith("LumoAuthConfigError"):
        with pytest.raises(LumoAuthConfigError) as caught:
            require_access_token(**options)
        message = str(caught.value)
        assert "Resource URI" in message and "LUMOAUTH_AUDIENCE" in message and "audience=" in message
        return
    options.setdefault("audience", None)  # None: the environment names the audience
    client = _app(**options)
    signer = DpopProofSigner()
    token = _token({}, signer)
    answer = client.get("/orders", headers={"Authorization": f"Bearer {token}"})
    # The good token names https://api.acme.com: it passes only when that is the audience.
    assert answer.status_code == 200, answer.text


def test_the_issuer_comes_from_the_base_url_and_the_organization(monkeypatch):
    monkeypatch.setenv("LUMOAUTH_URL", "https://app.lumoauth.dev")
    monkeypatch.setenv("LUMOAUTH_ORG_ID", "acme")
    monkeypatch.setenv("LUMOAUTH_AUDIENCE", AUDIENCE)
    client = _app(audience=None, issuer=None)
    token = _token({}, None)
    assert client.get("/orders", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    other = _token({"change": {"claims.iss": "https://app.lumoauth.dev/orgs/other/api/v1"}}, None)
    assert client.get("/orders", headers={"Authorization": f"Bearer {other}"}).status_code == 401


def test_the_earlier_name_of_the_organization_is_read(monkeypatch):
    monkeypatch.setenv("LUMO_ORG_ID", "acme")
    client = _app(issuer=None)
    token = _token({}, None)
    assert client.get("/orders", headers={"Authorization": f"Bearer {token}"}).status_code == 200


def test_no_organization_stops_the_start_up():
    with pytest.raises(LumoAuthConfigError, match="LUMOAUTH_ORG_ID"):
        require_access_token(audience=AUDIENCE)


@pytest.mark.parametrize("skew", [61, 300, -1, True, "60"])
def test_the_leeway_is_at_most_sixty_seconds(skew):
    with pytest.raises(LumoAuthConfigError):
        require_access_token(audience=AUDIENCE, issuer=ISSUER, jwks=JWKS, clock_skew=skew)


def test_resource_is_the_earlier_name_of_audience():
    client = _app(audience=None, resource=AUDIENCE)
    token = _token({}, None)
    assert client.get("/orders", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    with pytest.raises(LumoAuthConfigError):
        require_access_token(audience=AUDIENCE, resource="https://other.example", issuer=ISSUER, jwks=JWKS)


# ── Requests ──────────────────────────────────────────────────────────


@pytest.mark.parametrize("case", CASES["accepted"], ids=lambda c: c["name"])
def test_accepted(case):
    signer = DpopProofSigner()
    token = _token(case, signer)
    client = _app()
    for headers in _proof_headers(case, signer, token):
        answer = client.get("/orders", headers=headers)
    assert answer.status_code == case["status"], answer.text
    assert answer.json()["sub"] == CASES["good_claims"]["sub"]


@pytest.mark.parametrize("case", CASES["refused"], ids=lambda c: c["name"])
def test_refused(case, caplog):
    signer = DpopProofSigner()
    token = _token(case, signer)
    options: Dict[str, Any] = {}
    if case.get("required_scopes"):
        options["scopes"] = case["required_scopes"]
    if case.get("jwks") == "unreachable":

        def unreachable(url: str) -> Any:
            raise LumoAuthNetworkError("Request to the key set failed: connection refused")

        options["jwks"] = None
        options["fetch"] = unreachable
    client = _app(**options)
    with caplog.at_level(logging.DEBUG):
        for headers in _proof_headers(case, signer, token):
            answer = client.get("/orders", headers=headers)
    assert answer.status_code == case["status"], answer.text

    # The answer and the log never repeat the token.
    challenge = answer.headers.get("WWW-Authenticate", "")
    assert token not in answer.text and token not in challenge and token not in caplog.text

    detail = answer.json()["detail"]
    if case["status"] == 401:
        bound = "claims.cnf" in (case.get("change") or {})
        assert challenge == ('DPoP error="invalid_token"' if bound else 'Bearer error="invalid_token"')
        # Nothing more detailed than the error code.
        assert detail == {"error": "invalid_token"}
    elif case["status"] == 403:
        assert detail == {"error": "insufficient_scope", "scope": " ".join(case["required_scopes"])}
        assert challenge == 'Bearer error="insufficient_scope", scope="orders:write"'
    else:
        assert detail["error"] == "temporarily_unavailable"
        assert "connection refused" not in answer.text
        assert challenge == ""


def test_no_authorization_header_gets_the_challenge():
    answer = _app().get("/orders")
    assert answer.status_code == 401
    assert answer.headers["WWW-Authenticate"] == "Bearer"
    assert _app(require_dpop=True).get("/orders").headers["WWW-Authenticate"] == "DPoP"


def test_the_challenge_names_the_resource_metadata_when_it_is_configured():
    client = _app(resource_metadata="https://api.acme.com/.well-known/oauth-protected-resource")
    answer = client.get("/orders", headers={"Authorization": "Bearer opaque"})
    assert answer.headers["WWW-Authenticate"] == (
        'Bearer error="invalid_token", '
        'resource_metadata="https://api.acme.com/.well-known/oauth-protected-resource"'
    )


def test_the_long_form_of_typ_is_refused():
    token = _token({"change": {"header.typ": "application/at+jwt"}}, None)
    assert _app().get("/orders", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    token = _token({"change": {"header.typ": "AT+JWT"}}, None)
    assert _app().get("/orders", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_require_dpop_refuses_a_token_that_is_not_bound():
    token = _token({}, None)
    answer = _app(require_dpop=True).get("/orders", headers={"Authorization": f"Bearer {token}"})
    assert answer.status_code == 401
    assert answer.headers["WWW-Authenticate"] == 'DPoP error="invalid_token"'


def test_a_proof_older_than_sixty_seconds_is_refused():
    signer = DpopProofSigner()
    token = _token({"change": {"claims.cnf": {"jkt": "<thumbprint>"}}}, signer)
    url = f"{ORIGIN}/orders"

    def proof(age: int, jti: str) -> str:
        return signer.create_proof("GET", url, access_token=token, now=time.time() - age)

    client = _app()
    fresh = client.get("/orders", headers={"Authorization": f"DPoP {token}", "DPoP": proof(30, "j-1")})
    assert fresh.status_code == 200, fresh.text
    old = client.get("/orders", headers={"Authorization": f"DPoP {token}", "DPoP": proof(90, "j-2")})
    assert old.status_code == 401


def test_the_htu_check_uses_the_request_url_without_a_public_origin():
    signer = DpopProofSigner()
    token = _token({"change": {"claims.cnf": {"jkt": "<thumbprint>"}}}, signer)
    client = _app(public_origin=None)
    # TestClient calls http://testserver: a proof for the public name does not match.
    assert client.get("/orders", headers=signer.headers("GET", f"{ORIGIN}/orders", token)).status_code == 401
    assert client.get("/orders", headers=signer.headers("GET", "http://testserver/orders", token)).status_code == 200


@pytest.mark.parametrize("origin", ["api.acme.com", "https://api.acme.com/v1", "ftp://api.acme.com", "https://u:p@api.acme.com", ""])
def test_a_malformed_public_origin_stops_the_start_up(origin):
    with pytest.raises(LumoAuthConfigError):
        require_access_token(audience=AUDIENCE, issuer=ISSUER, jwks=JWKS, public_origin=origin)


def test_the_principal_comes_from_the_verified_claims():
    app = FastAPI()
    auth = require_access_token(audience=AUDIENCE, issuer=ISSUER, jwks=JWKS)
    seen: Dict[str, Any] = {}

    @app.get("/orders")
    def orders(caller: AccessTokenClaims = Depends(auth)):
        seen["caller"] = caller
        return {}

    now = int(time.time())
    details = [{"type": "payment", "actions": ["read"]}]
    claims = {name: _value(value, now) for name, value in CASES["good_claims"].items()}
    claims.update(
        sub="agent_agt_42",
        is_agent=True,
        roles=["billing", 7],
        capabilities=["orders:read"],
        act={"sub": "agent_agt_outer", "act": {"sub": "agent_agt_inner"}},
        authorization_details=details,
    )
    token = _jws(dict(CASES["good_header"]), claims)
    answer = TestClient(app).get("/orders", headers={"Authorization": f"Bearer {token}"})
    assert answer.status_code == 200, answer.text
    caller = seen["caller"]
    assert caller.sub == "agent_agt_42" and caller.agent_id == "agt_42" and caller.is_agent is True
    assert caller.scope == "orders:read" and caller.client_id == "client_abc"
    assert caller.roles == ("billing",)
    assert caller.capabilities == ("orders:read",)
    assert [a["sub"] for a in caller.act_chain] == ["agent_agt_outer", "agent_agt_inner"]
    assert caller.authorization_details == tuple(details)
    assert caller.token == token
    assert token not in repr(caller)


def test_the_reason_of_a_refusal_is_in_the_log_only(caplog):
    token = _token({"change": {"claims.aud": "https://billing.acme.com"}}, None)
    with caplog.at_level(logging.INFO, logger="lumoauth.fastapi"):
        answer = _app().get("/orders", headers={"Authorization": f"Bearer {token}"})
    assert answer.status_code == 401
    assert "TOKEN_WRONG_AUDIENCE" in caplog.text
    assert "audience" not in answer.text and "TOKEN_WRONG_AUDIENCE" not in answer.text
    assert token not in caplog.text


def test_user_info_is_never_asked():
    """With a fixed key set the dependency makes no HTTP request at all."""
    calls: List[str] = []

    def fetch(url: str) -> Any:
        calls.append(url)
        raise AssertionError("no request expected")

    client = _app(fetch=fetch)
    token = _token({}, None)
    assert client.get("/orders", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    assert calls == []
