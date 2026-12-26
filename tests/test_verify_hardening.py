"""Local verification: the age of the key set, malformed tokens and keys that are not usable."""

from __future__ import annotations

import json
import threading
import time
from typing import Any, Dict, List

import pytest

pytest.importorskip("cryptography", reason="verification needs cryptography")

from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from test_verify import EC_KEY, ISSUER, JWKS, NOW, RESOURCE, make_token, verify  # noqa: E402

from lumoauth._jose import b64url_encode, jwk_thumbprint, public_jwk, public_key_from_jwk, sign, split_jws  # noqa: E402
from lumoauth.dpop import DpopProofSigner  # noqa: E402
from lumoauth.errors import LumoAuthTokenError, LumoAuthValidationError  # noqa: E402
from lumoauth.verify import DpopRequest, JwksCache, TransactionTokenVerifier  # noqa: E402

URI = "https://keys.example/jwks"


class Source:
    """A key set that can fail, and that counts the reads."""

    def __init__(self) -> None:
        self.reads = 0
        self.answer: Any = JWKS

    def __call__(self, url: str) -> Any:
        self.reads += 1
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


@pytest.fixture()
def source() -> Source:
    return Source()


def cache_of(source: Any, **kw: Any) -> JwksCache:
    return JwksCache(ISSUER, fetch=source, jwks_uri=URI, **kw)


def unavailable(cache: JwksCache, now: float, kid: str = "rsa-1") -> None:
    with pytest.raises(LumoAuthTokenError) as info:
        cache.key_for(kid, now=now)
    assert info.value.code == "TOKEN_KEYS_UNAVAILABLE"


@pytest.mark.parametrize("ttl", [{}, {"ttl": 86400}])
def test_the_keys_are_read_again_after_ten_minutes(source: Source, ttl: Dict[str, float]) -> None:
    cache = cache_of(source, **ttl)
    cache.key_for("rsa-1", now=NOW)
    cache.key_for("rsa-1", now=NOW + 599)
    assert source.reads == 1
    source.answer = {"keys": [k for k in JWKS["keys"] if k["kid"] != "rsa-1"]}
    with pytest.raises(LumoAuthTokenError) as info:
        cache.key_for("rsa-1", now=NOW + 601)
    assert info.value.code == "TOKEN_UNKNOWN_KEY" and source.reads == 2


@pytest.mark.parametrize("failure", [OSError("down"), {"keys": "none"}, [], None])
def test_old_keys_are_used_for_an_hour_and_then_refused(source: Source, failure: Any) -> None:
    cache = cache_of(source)
    cache.key_for("rsa-1", now=NOW)
    source.answer = failure
    assert cache.key_for("rsa-1", now=NOW + 700)["kid"] == "rsa-1"
    assert cache.key_for("rsa-1", now=NOW + 3600)["kid"] == "rsa-1"
    unavailable(cache, NOW + 3601)
    unavailable(cache, NOW + 9000)
    source.answer = JWKS
    assert cache.key_for("rsa-1", now=NOW + 9031)["kid"] == "rsa-1"


def test_a_failed_read_is_remembered_for_30_seconds(source: Source) -> None:
    cache = cache_of(source)
    source.answer = OSError("down")
    for offset in (0, 1, 29):
        unavailable(cache, NOW + offset)
    assert source.reads == 1
    unavailable(cache, NOW + 30)
    assert source.reads == 2
    source.answer = JWKS
    assert cache.key_for("rsa-1", now=NOW + 60)


def test_unknown_key_ids_cause_one_read_in_30_seconds(source: Source) -> None:
    cache = cache_of(source)
    cache.key_for("rsa-1", now=NOW)
    for number in range(20):
        with pytest.raises(LumoAuthTokenError):
            cache.key_for(f"made-up-{number}", now=NOW + 31)
    assert source.reads == 2


def test_concurrent_callers_share_one_read() -> None:
    reads: List[int] = []

    def fetch(url: str) -> Any:
        reads.append(1)
        time.sleep(0.2)
        return JWKS

    cache = cache_of(fetch)
    found: List[Any] = []
    threads = [threading.Thread(target=lambda: found.append(cache.key_for("rsa-1"))) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(found) == 8 and len(reads) == 1


def test_a_caller_with_a_held_key_does_not_wait_for_a_read() -> None:
    release = threading.Event()
    calls: List[int] = []

    def fetch(url: str) -> Any:
        calls.append(1)
        if len(calls) > 1:
            release.wait(5)
        return JWKS

    cache = cache_of(fetch)
    cache.key_for("rsa-1", now=NOW)
    slow = threading.Thread(target=lambda: cache.key_for("rsa-1", now=NOW + 700))
    slow.start()
    deadline = time.monotonic() + 5
    while len(calls) < 2 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert len(calls) == 2, "the other caller is reading the keys"
    started = time.monotonic()
    assert cache.key_for("rsa-1", now=NOW + 700)
    assert time.monotonic() - started < 1
    release.set()
    slow.join()


# ── Malformed tokens ───────────────────────────────────────────────────


@pytest.mark.parametrize("header", [{"alg": []}, {"alg": {}}, {"alg": None}, {"kid": []}, {"kid": {}}, {"kid": 7}])
def test_a_malformed_header_is_a_token_error(header: Dict[str, Any]) -> None:
    with pytest.raises(LumoAuthTokenError):
        verify(make_token(header=header))
    with pytest.raises(LumoAuthTokenError):
        TransactionTokenVerifier(ISSUER, jwks=JWKS).verify(make_token(header={"typ": "txntoken+jwt", **header}))


def raw_token(payload: str, header: str = '{"typ":"at+jwt","alg":"RS256","kid":"rsa-1"}') -> str:
    return ".".join([b64url_encode(header.encode()), b64url_encode(payload.encode()), "c2ln"])


@pytest.mark.parametrize(
    "payload",
    ['{"a":' + "[" * depth + "]" * depth + "}" for depth in (100, 5_000, 100_000)]
    + ['{"exp": NaN}', '{"exp": Infinity}', '{"exp": -Infinity}', '{"exp": 1e999}'],
    ids=["deep-100", "deep-5000", "deep-100000", "nan", "infinity", "minus-infinity", "overflow"],
)
def test_json_that_cannot_be_used_is_a_token_error(payload: str) -> None:
    with pytest.raises(LumoAuthValidationError):
        split_jws(raw_token(payload))
    with pytest.raises(LumoAuthTokenError):
        verify(raw_token(payload))
    with pytest.raises(LumoAuthTokenError):
        verify(raw_token("{}", header=payload))


def test_the_fastapi_dependency_answers_401_to_a_malformed_header() -> None:
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi import Depends, FastAPI
    from fastapi.testclient import TestClient

    from lumoauth.fastapi import require_access_token

    app = FastAPI()
    guard = require_access_token(issuer=ISSUER, audience=RESOURCE, jwks=JWKS)

    @app.get("/", dependencies=[Depends(guard)])
    def index() -> Dict[str, bool]:
        return {"ok": True}

    client = TestClient(app, raise_server_exceptions=False)
    for header in ({"alg": []}, {"kid": []}):
        answer = client.get("/", headers={"Authorization": f"Bearer {make_token(header=header)}"})
        assert answer.status_code == 401


# ── Bindings and keys ──────────────────────────────────────────────────


@pytest.mark.parametrize("cnf", [{"x5t#S256": "abc"}, {}, {"jkt": ""}, {"jkt": 5}, "text", [], {"jwk": {}}])
def test_a_binding_that_cannot_be_checked_is_refused(cnf: Any) -> None:
    with pytest.raises(LumoAuthTokenError) as info:
        verify(make_token({"cnf": cnf}))
    assert info.value.code == "TOKEN_UNSUPPORTED_BINDING"


def rsa_jwk(bits: int) -> Dict[str, Any]:
    return {"kty": "RSA", "e": "AQAB", "n": b64url_encode(((1 << (bits - 1)) | 1).to_bytes((bits + 7) // 8, "big"))}


@pytest.mark.parametrize("bits", [1024, 2047, 8193, 16384])
def test_an_rsa_key_of_another_size_is_refused(bits: int) -> None:
    with pytest.raises(LumoAuthValidationError, match="2048 to 8192 bits"):
        public_key_from_jwk(rsa_jwk(bits))


@pytest.mark.parametrize("bits", [2048, 8192])
def test_an_rsa_key_of_an_allowed_size_is_used(bits: int) -> None:
    assert public_key_from_jwk(rsa_jwk(bits)).key_size == bits


def test_a_token_signed_with_a_small_key_is_refused() -> None:
    small = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    keys = {"keys": [dict(public_jwk(small.public_key()), kid="rsa-1", alg="RS256", use="sig")]}
    with pytest.raises(LumoAuthTokenError):
        verify(make_token(key=small), jwks=keys)


def test_a_proof_with_another_key_is_refused_before_its_signature(monkeypatch: pytest.MonkeyPatch) -> None:
    signer, stranger = DpopProofSigner(), DpopProofSigner()
    token = make_token({"cnf": {"jkt": signer.thumbprint}})
    proof = stranger.create_proof("GET", RESOURCE, access_token=token, now=NOW)
    built: List[Any] = []
    real = public_key_from_jwk

    def counted(jwk: Any) -> Any:
        built.append(jwk)
        return real(jwk)

    monkeypatch.setattr("lumoauth.verify.public_key_from_jwk", counted)
    with pytest.raises(LumoAuthTokenError) as info:
        verify(token, dpop=DpopRequest("GET", RESOURCE, proof))
    assert info.value.code == "DPOP_KEY_MISMATCH"
    assert len(built) == 1, "only the key of the issuer was used"


def test_a_proof_whose_time_is_not_a_number_is_refused() -> None:
    jwk = public_jwk(EC_KEY.public_key())
    token = make_token({"cnf": {"jkt": jwk_thumbprint(jwk)}})
    from lumoauth.dpop import access_token_hash

    head = b64url_encode(json.dumps({"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk}).encode())
    body = {"jti": "j" * 20, "htm": "GET", "htu": RESOURCE, "ath": access_token_hash(token), "iat": float("nan")}
    claims = b64url_encode(json.dumps(body).encode())
    proof = f"{head}.{claims}.{b64url_encode(sign(EC_KEY, 'ES256', f'{head}.{claims}'.encode()))}"
    with pytest.raises(LumoAuthTokenError):
        verify(token, dpop=DpopRequest("GET", RESOURCE, proof))


# ── The coverage of a JIT token ────────────────────────────────────────


def jit_claims(**entry: Any) -> Any:
    from lumoauth.verify import JitTokenClaims

    return JitTokenClaims(
        authorization_details=({"type": "file", **entry},), subject="u", agent_id="agt_1", exp=NOW + 60
    )


def test_a_malformed_value_is_not_covered() -> None:
    claims = jit_claims(actions=["*"], locations=["*"], identifier="*")
    assert claims.covers("file", actions=["read"], identifier="1")
    assert claims.covers("file", actions=[]) and claims.covers("file")
    assert not claims.covers("file", actions="read")  # type: ignore[arg-type]
    assert not claims.covers("file", actions=[5])  # type: ignore[list-item]
    assert not claims.covers("file", identifier="")
    assert not claims.covers("file", identifier=5)  # type: ignore[arg-type]
    assert not jit_claims(actions=[5]).covers("file", actions=["5"])
    assert not jit_claims(actions="read").covers("file", actions=["read"])
