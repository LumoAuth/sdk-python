"""A ``use_dpop_nonce`` retry is a new request: every single-use value is made again.

LumoAuth spends the ``jti`` of a client assertion (and of an attestation
proof) on the first attempt, also when it then asks for a DPoP nonce. A retry
that sent the same assertion would get 401 ``invalid_client``. So the client
assertion, the attestation proof and the DPoP proof are signed again for the
second attempt, on every path that retries.
"""

from __future__ import annotations

import pytest

pytest.importorskip("cryptography", reason="assertions and proofs are signed with cryptography")

from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from conftest import FakeResponse, FakeSession  # noqa: E402
from lumoauth import ClientAssertionSigner, ClientAttestation, LumoAuth, LumoAuthAgent  # noqa: E402
from lumoauth._jose import split_jws  # noqa: E402
from lumoauth.client_attestation import ATTESTATION_POP_HEADER  # noqa: E402
from lumoauth.dpop import DpopProofSigner  # noqa: E402

from test_client_attestation import attestation_for  # noqa: E402

BASE = "https://app.lumoauth.dev"
ORG = "acme-corp"
API = f"{BASE}/orgs/{ORG}/api/v1"
TOKENS = {"access_token": "at", "token_type": "DPoP", "expires_in": 3600}


def nonce_please() -> FakeResponse:
    return FakeResponse(400, {"error": "use_dpop_nonce", "error_description": "Authorization server requires nonce in DPoP proof"}, headers={"DPoP-Nonce": "nonce-1"})


def _jti(jwt: str) -> str:
    return split_jws(jwt)[1]["jti"]


def _two_attempts(fake_session: FakeSession):
    assert len(fake_session.calls) == 2, fake_session.calls
    (_, url1, first), (_, url2, second) = fake_session.calls
    assert url1 == url2
    # The second DPoP proof carries the nonce, and is a new proof.
    assert "nonce" not in split_jws(first["headers"]["DPoP"])[1]
    assert split_jws(second["headers"]["DPoP"])[1]["nonce"] == "nonce-1"
    assert _jti(first["headers"]["DPoP"]) != _jti(second["headers"]["DPoP"])
    return first, second


def _client(**options) -> LumoAuth:
    options.setdefault("base_url", BASE)
    options.setdefault("org_id", ORG)
    return LumoAuth(**options)


def test_agent_with_a_private_key_signs_a_new_assertion_for_the_retry(fake_session: FakeSession):
    signer = ClientAssertionSigner.generate("ES256", key_id="k1")
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", private_key=signer, dpop=True)
    fake_session.queue(nonce_please(), FakeResponse(200, TOKENS))
    assert agent.authenticate() is True
    first, second = _two_attempts(fake_session)
    assert _jti(first["data"]["client_assertion"]) != _jti(second["data"]["client_assertion"])


@pytest.mark.parametrize("grant", ["client_credentials", "exchange_code", "refresh_token", "token_exchange"])
def test_token_calls_sign_a_new_assertion_for_the_retry(fake_session: FakeSession, grant):
    signer = ClientAssertionSigner.generate("ES256")
    dpop = DpopProofSigner()
    auth = _client().auth
    fake_session.queue(nonce_please(), FakeResponse(200, TOKENS))
    if grant == "client_credentials":
        auth.client_credentials("client_a", client_assertion=signer, dpop=dpop)
    elif grant == "exchange_code":
        auth.exchange_code("code", "https://a.example/cb", client_id="client_a", client_assertion=signer, dpop=dpop)
    elif grant == "refresh_token":
        auth.refresh_token("rt", client_id="client_a", client_assertion=signer, dpop=dpop)
    else:
        auth.token_exchange("subject", client_id="client_a", client_assertion=signer, dpop=dpop)
    first, second = _two_attempts(fake_session)
    assert first["data"]["client_id"] == second["data"]["client_id"] == "client_a"
    assert _jti(first["data"]["client_assertion"]) != _jti(second["data"]["client_assertion"])


def test_an_assertion_function_is_called_for_each_attempt(fake_session: FakeSession):
    made = []

    def assertion() -> str:
        made.append(len(made))
        return f"assertion.{len(made)}.jwt"

    fake_session.queue(nonce_please(), FakeResponse(200, TOKENS))
    _client().auth.client_credentials("client_a", client_assertion=assertion, dpop=DpopProofSigner())
    first, second = _two_attempts(fake_session)
    assert (first["data"]["client_assertion"], second["data"]["client_assertion"]) == ("assertion.1.jwt", "assertion.2.jwt")


def test_par_with_an_attestation_signs_a_new_proof_for_the_retry(fake_session: FakeSession):
    key = ec.generate_private_key(ec.SECP256R1())
    attestation = ClientAttestation(attestation_for(key), key)
    fake_session.queue(nonce_please(), FakeResponse(201, {"request_uri": "urn:ietf:params:oauth:request_uri:x", "expires_in": 600}))
    _client().auth.push_authorization_request(
        {"redirect_uri": "https://a.example/cb"}, client_attestation=attestation, dpop=DpopProofSigner()
    )
    first, second = _two_attempts(fake_session)
    assert first["headers"][ATTESTATION_POP_HEADER] != second["headers"][ATTESTATION_POP_HEADER]
    assert _jti(first["headers"][ATTESTATION_POP_HEADER]) != _jti(second["headers"][ATTESTATION_POP_HEADER])


def test_par_with_a_signer_signs_a_new_assertion_for_the_retry(fake_session: FakeSession):
    signer = ClientAssertionSigner.generate("PS256")
    fake_session.queue(nonce_please(), FakeResponse(201, {"request_uri": "urn:ietf:params:oauth:request_uri:x", "expires_in": 600}))
    _client(client_id="client_fapi").auth.push_authorization_request(
        {"request": "eyJ.request.object"}, client_assertion=signer, dpop=DpopProofSigner()
    )
    first, second = _two_attempts(fake_session)
    assert _jti(first["data"]["client_assertion"]) != _jti(second["data"]["client_assertion"])
    assert first["data"]["request"] == second["data"]["request"]


def test_a_poll_signs_a_new_assertion_for_the_retry(fake_session: FakeSession):
    signer = ClientAssertionSigner.generate("ES256")
    fake_session.queue(nonce_please(), FakeResponse(200, TOKENS))
    _client().auth.poll_device_token(
        "dc", client_id="client_tv", client_assertion=signer, dpop=DpopProofSigner(), sleep=lambda s: None, clock=lambda: 0.0
    )
    first, second = _two_attempts(fake_session)
    assert _jti(first["data"]["client_assertion"]) != _jti(second["data"]["client_assertion"])


def test_attest_takes_a_function_for_a_new_workload_token_per_attempt(fake_session: FakeSession):
    tokens = iter(["oidc.token.1", "oidc.token.2"])
    fake_session.queue(nonce_please(), FakeResponse(200, {**TOKENS, "scope": "a"}))
    result = _client().agents.attest("agt_1", lambda: next(tokens), dpop=DpopProofSigner())
    assert result.access_token == "at"
    first, second = _two_attempts(fake_session)
    assert (first["json"]["attestation_token"], second["json"]["attestation_token"]) == ("oidc.token.1", "oidc.token.2")


def test_a_secret_is_sent_again_as_it_is(fake_session: FakeSession):
    fake_session.queue(nonce_please(), FakeResponse(200, TOKENS))
    _client().auth.client_credentials("client_a", "s3cret", dpop=DpopProofSigner())
    first, second = _two_attempts(fake_session)
    assert first["data"] == second["data"] and first["data"]["client_secret"] == "s3cret"
