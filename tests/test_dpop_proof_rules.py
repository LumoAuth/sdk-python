"""The rules of a DPoP proof (``sdk-contract/vectors/dpop-proof.json``).

The ``jti``, ``iat`` and replay cases run in both verifiers of this SDK: the
access token verifier and the FastAPI bearer middleware. A clock of the test
moves the verifier and its replay cache together.
"""

from __future__ import annotations

import json
import time
import types
from typing import Any, Callable, Dict, Optional

import pytest

pytest.importorskip("cryptography", reason="needs cryptography")
pytest.importorskip("fastapi", reason="needs fastapi")
pytest.importorskip("httpx", reason="FastAPI's TestClient needs httpx")

from fastapi import Depends, FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from conftest import load_vector  # noqa: E402
from lumoauth import AccessTokenVerifier, DpopRequest, verify_access_token  # noqa: E402
from lumoauth._jose import b64url_encode, split_jws  # noqa: E402
from lumoauth.dpop import DpopProofSigner, access_token_hash  # noqa: E402
from lumoauth.errors import LumoAuthConfigError, LumoAuthTokenError  # noqa: E402
from lumoauth.fastapi import AccessTokenClaims, require_access_token  # noqa: E402
from test_resource_server_bearer import AUDIENCE, ISSUER, JWKS, ORIGIN, _token  # noqa: E402

VECTOR = load_vector("dpop-proof.json")
VALUES = VECTOR["values"]
URL = f"{ORIGIN}/orders"
ABSENT = object()


class Clock:
    def __init__(self) -> None:
        self.start = float(int(time.time()))
        self.now = self.start

    def __call__(self) -> float:
        return self.now


@pytest.fixture()
def clock(monkeypatch) -> Clock:
    """One clock for the verifier and for the replay cache of ``lumoauth.verify``."""
    clock = Clock()
    fake = types.SimpleNamespace(time=clock, monotonic=time.monotonic, sleep=time.sleep)
    monkeypatch.setattr("lumoauth.verify.time", fake)
    return clock


def _bound_token(signer: DpopProofSigner) -> str:
    return _token({"change": {"claims.cnf": {"jkt": "<thumbprint>"}}}, signer)


def _proof(signer: DpopProofSigner, token: str, *, iat: float, jti: Any = ABSENT) -> str:
    """A proof of *signer* for GET /orders. ``jti`` replaces the signer's own value; ``None`` removes it."""
    proof = signer.create_proof("GET", URL, access_token=token, now=iat)
    if jti is ABSENT:
        return proof
    header, claims, _input, _signature = split_jws(proof)
    if jti is None:
        claims.pop("jti")
    else:
        claims["jti"] = jti
    signing_input = ".".join(b64url_encode(json.dumps(part).encode()) for part in (header, claims))
    return f"{signing_input}.{b64url_encode(signer.key.sign(signing_input.encode('ascii')))}"


Check = Callable[[str, str], bool]


def _verifier_check(clock: Clock, max_age: Optional[float] = None) -> Check:
    options: Dict[str, Any] = {} if max_age is None else {"proof_max_age": max_age}
    verifier = AccessTokenVerifier(ISSUER, AUDIENCE, jwks=JWKS, clock=clock, **options)

    def accepted(token: str, proof: str) -> bool:
        try:
            verifier.verify(token, dpop=DpopRequest("GET", URL, proof))
        except LumoAuthTokenError as error:
            assert error.code.startswith("DPOP_"), error.code
            # A refusal never repeats the proof or the token.
            assert proof not in str(error) and token not in str(error)
            return False
        return True

    return accepted


def _middleware_check(clock: Clock, max_age: Optional[float] = None) -> Check:
    options: Dict[str, Any] = {} if max_age is None else {"proof_max_age": max_age}
    verifier = AccessTokenVerifier(ISSUER, AUDIENCE, jwks=JWKS, clock=clock, exact_typ=True, **options)
    app = FastAPI()
    auth = require_access_token(verifier=verifier, public_origin=ORIGIN)

    @app.get("/orders")
    def orders(caller: AccessTokenClaims = Depends(auth)):
        return {"sub": caller.sub}

    client = TestClient(app)

    def accepted(token: str, proof: str) -> bool:
        answer = client.get("/orders", headers={"Authorization": f"DPoP {token}", "DPoP": proof})
        assert answer.status_code in (200, 401), answer.text
        if answer.status_code == 401:
            assert answer.headers["WWW-Authenticate"].startswith("DPoP ")
            assert proof not in answer.text and token not in answer.text
        return answer.status_code == 200

    return accepted


CHECKS = {"access token verifier": _verifier_check, "bearer middleware": _middleware_check}
checks = pytest.mark.parametrize("make", list(CHECKS.values()), ids=list(CHECKS))


def test_the_values_of_the_contract():
    from lumoauth import verify
    from lumoauth.fastapi import resource

    assert verify._JTI_MIN_CHARACTERS == VALUES["jti_min_characters"]
    assert verify._JTI_MAX_CHARACTERS == VALUES["jti_max_characters"]
    assert verify._DEFAULT_PROOF_MAX_AGE == resource.PROOF_MAX_AGE == VALUES["max_age_seconds_default"]
    assert verify._PROOF_MAX_AGE_LIMIT == VALUES["max_age_seconds_limit"]
    assert verify._PROOF_FUTURE_SKEW == resource.MAX_CLOCK_SKEW == VALUES["future_skew_seconds"]


@checks
@pytest.mark.parametrize("case", VECTOR["jti_cases"], ids=lambda c: c["why"])
def test_jti_cases(clock, make, case):
    signer = DpopProofSigner()
    token = _bound_token(signer)
    proof = _proof(signer, token, iat=clock.now, jti=case["jti"])
    assert make(clock)(token, proof) is case["accepted"]


@checks
@pytest.mark.parametrize("length, accepted", [(15, False), (16, True), (512, True), (513, False)])
def test_the_length_of_a_jti_is_16_to_512_characters(clock, make, length, accepted):
    signer = DpopProofSigner()
    token = _bound_token(signer)
    assert make(clock)(token, _proof(signer, token, iat=clock.now, jti="j" * length)) is accepted


@checks
def test_the_length_is_counted_in_characters_of_the_decoded_claim(clock, make):
    signer = DpopProofSigner()
    token = _bound_token(signer)
    # 16 characters that are 48 bytes in UTF-8, and 15 characters that are 45 bytes.
    assert make(clock)(token, _proof(signer, token, iat=clock.now, jti="\u6771" * 16)) is True
    assert make(clock)(token, _proof(signer, token, iat=clock.now, jti="\u6771" * 15)) is False


@checks
@pytest.mark.parametrize(
    "case", VECTOR["iat_cases"],
    ids=lambda c: f'{c["offset_seconds"]}s' + (f' max age {c["max_age_seconds"]}' if "max_age_seconds" in c else ""),
)
def test_iat_cases(clock, make, case):
    signer = DpopProofSigner()
    token = _bound_token(signer)
    proof = _proof(signer, token, iat=clock.now + case["offset_seconds"])
    max_age = case.get("max_age_seconds")
    if max_age is not None and max_age > VALUES["max_age_seconds_limit"]:
        # An option above the limit is refused when the verifier is created.
        with pytest.raises(LumoAuthConfigError):
            make(clock, max_age)
        assert case["accepted"] is False
        return
    assert make(clock, max_age)(token, proof) is case["accepted"]


@checks
@pytest.mark.parametrize("case", VECTOR["replay_cases"], ids=lambda c: f'second at {c["second_at"]}s' + (" other key" if c.get("other_key") else ""))
def test_replay_cases(clock, make, case):
    accepted = make(clock)
    signer = DpopProofSigner()
    token = _bound_token(signer)
    # An iat that is ahead: the proof is still inside the age window at the second time.
    iat = clock.start + case["second_at"] - VALUES["max_age_seconds_default"] if case["second_at"] > 60 else clock.start
    proof = _proof(signer, token, iat=iat)
    clock.now = clock.start + case["first_at"]
    assert accepted(token, proof) is True
    clock.now = clock.start + case["second_at"]
    if case.get("other_key"):
        other = DpopProofSigner()
        other_token = _bound_token(other)
        jti = split_jws(proof)[1]["jti"]
        assert accepted(other_token, _proof(other, other_token, iat=clock.now, jti=jti)) is True
    else:
        assert accepted(token, proof) is case["accepted_second"]


@checks
def test_the_replay_record_lives_for_the_age_plus_the_leeway(clock, make):
    """With a max age of 300 the record lives 360 seconds."""
    accepted = make(clock, 300)
    signer = DpopProofSigner()
    token = _bound_token(signer)
    proof = _proof(signer, token, iat=clock.start + 59)
    assert accepted(token, proof) is True
    clock.now = clock.start + 358
    assert accepted(token, proof) is False   # inside the age window: only the record refuses it
    clock.now = clock.start + 361
    assert accepted(token, proof) is False   # now the iat refuses it


class BrokenCache:
    def check_and_add(self, key: str, ttl: float) -> bool:
        raise OSError("the store is down: redis://user:store-password@cache:6379")


class OddCache:
    def __init__(self, answer: Any) -> None:
        self.answer = answer
        self.ttl: Optional[float] = None

    def check_and_add(self, key: str, ttl: float) -> Any:
        self.ttl = ttl
        return self.answer


def test_a_proof_is_refused_when_the_record_cannot_be_written(clock):
    signer = DpopProofSigner()
    token = _bound_token(signer)
    verifier = AccessTokenVerifier(ISSUER, AUDIENCE, jwks=JWKS, clock=clock, replay_cache=BrokenCache())
    with pytest.raises(LumoAuthTokenError) as caught:
        verifier.verify(token, dpop=DpopRequest("GET", URL, _proof(signer, token, iat=clock.now)))
    assert caught.value.code == "DPOP_INVALID" and "store-password" not in str(caught.value)


@pytest.mark.parametrize("answer, accepted", [(False, True), (True, False), (None, False), (0, False), ("", False), (1, False)])
def test_only_the_answer_false_of_a_replay_cache_accepts_a_proof(clock, answer, accepted):
    signer = DpopProofSigner()
    token = _bound_token(signer)
    cache = OddCache(answer)
    verifier = AccessTokenVerifier(ISSUER, AUDIENCE, jwks=JWKS, clock=clock, replay_cache=cache)
    proof = _proof(signer, token, iat=clock.now)
    if accepted:
        verifier.verify(token, dpop=DpopRequest("GET", URL, proof))
    else:
        with pytest.raises(LumoAuthTokenError):
            verifier.verify(token, dpop=DpopRequest("GET", URL, proof))
    assert cache.ttl == VALUES["max_age_seconds_default"] + VALUES["future_skew_seconds"]


@pytest.mark.parametrize("value", [301, 900, 0, -1, True, "60", None, float("nan"), float("inf")])
def test_a_max_age_outside_the_rule_stops_the_start_up(value):
    with pytest.raises(LumoAuthConfigError):
        AccessTokenVerifier(ISSUER, AUDIENCE, jwks=JWKS, proof_max_age=value)
    with pytest.raises(LumoAuthConfigError):
        require_access_token(audience=AUDIENCE, issuer=ISSUER, jwks=JWKS, proof_max_age=value)
    with pytest.raises(LumoAuthConfigError):
        verify_access_token("a.b.c", issuer=ISSUER, resource=AUDIENCE, jwks=JWKS, proof_max_age=value)


def test_an_attribute_that_is_set_later_never_widens_the_window(clock):
    signer = DpopProofSigner()
    token = _bound_token(signer)
    cache = OddCache(False)
    verifier = AccessTokenVerifier(ISSUER, AUDIENCE, jwks=JWKS, clock=clock, replay_cache=cache)
    verifier.proof_max_age = 9000.0
    verifier.clock_skew = 600.0
    for offset, accepted in ((-299, True), (-301, False), (59, True), (61, False)):
        proof = _proof(signer, token, iat=clock.now + offset)
        if accepted:
            verifier.verify(token, dpop=DpopRequest("GET", URL, proof))
        else:
            with pytest.raises(LumoAuthTokenError):
                verifier.verify(token, dpop=DpopRequest("GET", URL, proof))
    assert cache.ttl == VALUES["max_age_seconds_limit"] + VALUES["future_skew_seconds"]


def test_the_middleware_takes_the_max_age_as_an_option():
    signer = DpopProofSigner()
    token = _bound_token(signer)
    app = FastAPI()
    auth = require_access_token(audience=AUDIENCE, issuer=ISSUER, jwks=JWKS, public_origin=ORIGIN, proof_max_age=300)

    @app.get("/orders")
    def orders(caller: AccessTokenClaims = Depends(auth)):
        return {"sub": caller.sub}

    client = TestClient(app)
    for age, status in ((200, 200), (310, 401)):
        proof = _proof(signer, token, iat=time.time() - age)
        answer = client.get("/orders", headers={"Authorization": f"DPoP {token}", "DPoP": proof})
        assert answer.status_code == status, answer.text


def test_the_signer_writes_a_jti_of_at_least_22_characters():
    signer = DpopProofSigner()
    seen = set()
    for _ in range(50):
        claims = split_jws(signer.create_proof("POST", URL, access_token="t"))[1]
        assert isinstance(claims["jti"], str) and len(claims["jti"]) >= 22
        assert claims["iat"] == int(claims["iat"]) and abs(claims["iat"] - time.time()) < 5
        assert claims["ath"] == access_token_hash("t")
        seen.add(claims["jti"])
    assert len(seen) == 50, "a new jti for every proof"
