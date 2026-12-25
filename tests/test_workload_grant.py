"""Workload Authorization Grant (draft-carleton-workload-authz-grant-02).

Two calls: an agent asks LumoAuth for a grant that names it at another
authorization server (``request_workload_grant``), and a grant is presented
at a token endpoint for an access token (``redeem_workload_grant``).

The vector tests run ``sdk-contract/vectors/workload-grant.json`` through the
SDK. They are skipped when the contract is not checked out next to
``sdk-python`` (``LUMO_SDK_CONTRACT`` overrides). The behaviour tests below
them need no contract.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict

import pytest

import lumoauth
from conftest import FakeResponse, FakeSession
from lumoauth import LumoAuth, LumoAuthAgent, WorkloadGrant
from lumoauth._jose import split_jws
from lumoauth.errors import (
    LumoAuthApiError,
    LumoAuthConfigError,
    LumoAuthValidationError,
)
from lumoauth.resources import auth as auth_resource

BASE = "https://app.lumoauth.dev"
ORG = "acme-corp"
TOKEN_URL = f"{BASE}/orgs/{ORG}/api/v1/oauth/token"
AUDIENCE = "https://auth.tickets.example"
RESOURCE = "https://tickets.example/mcp"
WAG = "urn:ietf:params:oauth:token-type:wag"
GRANT_ANSWER = {
    "access_token": "GRANT.JWT.VALUE",
    "issued_token_type": WAG,
    "token_type": "N_A",
    "expires_in": 300,
    "scope": "tickets:read tickets:write",
}
TOKEN_ANSWER = {"access_token": "at-resource", "token_type": "Bearer", "expires_in": 900, "scope": "tickets:read"}

_CANDIDATES = [
    *([Path(os.environ["LUMO_SDK_CONTRACT"])] if os.environ.get("LUMO_SDK_CONTRACT") else []),
    Path(__file__).resolve().parents[2] / "sdk-contract",
]
_CONTRACT = next((c for c in _CANDIDATES if (c / "routes.json").is_file()), None)
VECTOR: Dict[str, Any] = (
    json.loads((_CONTRACT / "vectors" / "workload-grant.json").read_text()) if _CONTRACT else {}
)
needs_contract = pytest.mark.skipif(_CONTRACT is None, reason="sdk-contract not found")


def _client() -> LumoAuth:
    # An API key is configured, and neither call may send it.
    return LumoAuth(base_url=BASE, org_id=ORG, api_key="lmk_secret")


def _assert_no_credentials(kw: Dict[str, Any]) -> None:
    assert "Authorization" not in kw["headers"]
    assert "X-API-Key" not in kw["headers"]
    for field in ("client_id", "client_secret", "client_assertion", "client_assertion_type"):
        assert field not in kw["data"]


# ── The contract ──────────────────────────────────────────────────────


@needs_contract
def test_constants_match_the_contract() -> None:
    for key, spec in VECTOR["constants"].items():
        name = spec["names"]["python"]
        assert getattr(auth_resource, name) == spec["value"], f"{key}: {name}"


@needs_contract
def test_the_capability_is_claimed() -> None:
    features = json.loads((_CONTRACT / "features.json").read_text())
    assert "workload_authorization_grant" in features["sdks"]["python"]["capabilities"]


@needs_contract
@pytest.mark.parametrize("case", ["request", "request_with_scopes"])
def test_request_sends_the_form_of_the_contract(case: str, fake_session: FakeSession) -> None:
    spec = VECTOR["cases"][case]
    fake_session.queue(FakeResponse(200, spec["answer"]))

    grant = _client().auth.request_workload_grant(
        spec["input"]["subject_token"],
        spec["input"]["audience"],
        scopes=spec["input"].get("scopes"),
    )

    method, url, kw = fake_session.last
    assert (method, url) == ("POST", TOKEN_URL)
    assert kw["data"] == spec["form"]
    _assert_no_credentials(kw)
    assert isinstance(grant, WorkloadGrant)
    assert {
        "grant": grant.grant,
        "expires_in": grant.expires_in,
        "scope": grant.scope,
        "audience": grant.audience,
    } == spec["result"]


@needs_contract
def test_an_answer_that_is_not_a_grant_is_never_returned_as_one(fake_session: FakeSession) -> None:
    refused = VECTOR["refused_answers_of_request"]
    assert refused
    for entry in refused:
        fake_session.queue(FakeResponse(200, entry["answer"]))
        with pytest.raises(LumoAuthValidationError):
            _client().auth.request_workload_grant("AGENT_ACCESS_TOKEN", AUDIENCE)


@needs_contract
def test_redeem_sends_the_form_of_the_contract(fake_session: FakeSession) -> None:
    spec = VECTOR["cases"]["redeem"]
    fake_session.queue(FakeResponse(200, spec["answer"]))

    answer = _client().auth.redeem_workload_grant(spec["input"]["assertion"], spec["input"]["resource"])

    method, url, kw = fake_session.last
    assert (method, url) == ("POST", TOKEN_URL)
    assert kw["data"] == spec["form"]
    _assert_no_credentials(kw)
    assert answer == spec["answer"]


@needs_contract
def test_redeem_at_another_authorization_server(fake_session: FakeSession) -> None:
    spec = VECTOR["cases"]["redeem_elsewhere"]
    fake_session.queue(FakeResponse(200, spec["answer"]))

    answer = _client().auth.redeem_workload_grant(
        spec["input"]["assertion"],
        spec["input"]["resource"],
        scopes=spec["input"]["scopes"],
        token_endpoint=spec["input"]["token_endpoint"],
    )

    method, url, kw = fake_session.last
    assert (method, url) == ("POST", spec["url"])
    assert kw["data"] == spec["form"]
    _assert_no_credentials(kw)
    assert kw["allow_redirects"] is False, "the grant is never sent on to another address"
    assert answer == spec["answer"]
    assert len(fake_session.calls) == 1


@needs_contract
def test_token_endpoints_of_the_contract(fake_session: FakeSession) -> None:
    for url in VECTOR["token_endpoints"]["accepted"]:
        fake_session.queue(FakeResponse(200, TOKEN_ANSWER))
        _client().auth.redeem_workload_grant("GRANT.JWT.VALUE", RESOURCE, token_endpoint=url)
        assert fake_session.last[1] == url
    sent = len(fake_session.calls)
    for url in VECTOR["token_endpoints"]["refused"]:
        with pytest.raises(LumoAuthValidationError):
            _client().auth.redeem_workload_grant("GRANT.JWT.VALUE", RESOURCE, token_endpoint=url)
    assert len(fake_session.calls) == sent, "a refused URL is never requested"


# ── Request ───────────────────────────────────────────────────────────


def test_request_returns_the_grant(fake_session: FakeSession) -> None:
    fake_session.queue(FakeResponse(200, GRANT_ANSWER))

    grant = _client().auth.request_workload_grant("agent-token", AUDIENCE)

    assert grant == WorkloadGrant("GRANT.JWT.VALUE", 300, "tickets:read tickets:write", AUDIENCE)
    assert fake_session.last[2]["data"] == {
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "requested_token_type": WAG,
        "audience": AUDIENCE,
        "subject_token": "agent-token",
        "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
    }
    assert "GRANT.JWT.VALUE" not in repr(grant), "a grant is a credential: not in a log line"


def test_request_takes_scopes_as_a_list_or_a_string(fake_session: FakeSession) -> None:
    fake_session.queue(FakeResponse(200, GRANT_ANSWER), FakeResponse(200, GRANT_ANSWER), FakeResponse(200, GRANT_ANSWER))
    auth = _client().auth

    auth.request_workload_grant("agent-token", AUDIENCE, scopes=["b", "a"])
    assert fake_session.last[2]["data"]["scope"] == "b a"
    auth.request_workload_grant("agent-token", AUDIENCE, scopes="a b")
    assert fake_session.last[2]["data"]["scope"] == "a b"
    auth.request_workload_grant("agent-token", AUDIENCE, scopes=[])
    assert "scope" not in fake_session.last[2]["data"]


def test_the_audience_is_sent_as_given(fake_session: FakeSession) -> None:
    fake_session.queue(FakeResponse(200, GRANT_ANSWER))

    grant = _client().auth.request_workload_grant("agent-token", "https://Auth.Tickets.example/")

    assert fake_session.last[2]["data"]["audience"] == "https://Auth.Tickets.example/"
    assert grant.audience == "https://Auth.Tickets.example/"


@pytest.mark.parametrize("token, audience", [("", AUDIENCE), ("agent-token", ""), (None, AUDIENCE), ("agent-token", None)])
def test_request_needs_a_token_and_an_audience(token: Any, audience: Any, fake_session: FakeSession) -> None:
    with pytest.raises(LumoAuthValidationError):
        _client().auth.request_workload_grant(token, audience)
    assert fake_session.calls == []


def test_a_refusal_reaches_the_caller_unchanged(fake_session: FakeSession) -> None:
    fake_session.queue(
        FakeResponse(400, {"error": "invalid_target", "error_description": "This agent gets no Workload Authorization Grant for this authorization server."})
    )

    with pytest.raises(LumoAuthApiError) as caught:
        _client().auth.request_workload_grant("agent-token", AUDIENCE)

    assert caught.value.code == "invalid_target"
    assert caught.value.status_code == 400
    assert "this authorization server" in caught.value.message


def test_request_with_dpop_sends_a_proof_without_ath_and_retries_on_a_nonce(fake_session: FakeSession) -> None:
    from lumoauth.dpop import DpopKey, DpopProofSigner

    signer = DpopProofSigner(DpopKey.generate())
    fake_session.queue(
        FakeResponse(400, {"error": "use_dpop_nonce"}, headers={"DPoP-Nonce": "n-1"}),
        FakeResponse(200, GRANT_ANSWER),
    )

    grant = _client().auth.request_workload_grant("agent-token", AUDIENCE, dpop=signer)

    assert grant.grant == "GRANT.JWT.VALUE"
    assert len(fake_session.calls) == 2
    first = split_jws(fake_session.calls[0][2]["headers"]["DPoP"])[1]
    second = split_jws(fake_session.calls[1][2]["headers"]["DPoP"])[1]
    assert first["htu"] == TOKEN_URL and first["htm"] == "POST" and "ath" not in first
    assert second["nonce"] == "n-1"
    assert "Authorization" not in fake_session.calls[1][2]["headers"]


# ── Redeem ────────────────────────────────────────────────────────────


def test_redeem_takes_the_grant_object(fake_session: FakeSession) -> None:
    fake_session.queue(FakeResponse(200, TOKEN_ANSWER))

    answer = _client().auth.redeem_workload_grant(WorkloadGrant("GRANT.JWT.VALUE", 300, None, AUDIENCE), RESOURCE)

    assert answer["access_token"] == "at-resource"
    assert fake_session.last[2]["data"] == {
        "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "assertion": "GRANT.JWT.VALUE",
        "resource": RESOURCE,
    }


@pytest.mark.parametrize("assertion, resource", [("", RESOURCE), ("GRANT.JWT.VALUE", ""), (None, RESOURCE), ("GRANT.JWT.VALUE", None)])
def test_redeem_needs_a_grant_and_one_resource(assertion: Any, resource: Any, fake_session: FakeSession) -> None:
    with pytest.raises(LumoAuthValidationError):
        _client().auth.redeem_workload_grant(assertion, resource)
    assert fake_session.calls == []


def test_redeem_is_not_retried_after_a_refusal(fake_session: FakeSession) -> None:
    fake_session.queue(FakeResponse(400, {"error": "invalid_grant", "error_description": "The assertion was already used."}))

    with pytest.raises(LumoAuthApiError) as caught:
        _client().auth.redeem_workload_grant("GRANT.JWT.VALUE", RESOURCE)

    assert caught.value.code == "invalid_grant"
    assert len(fake_session.calls) == 1


def test_redeem_with_dpop_signs_for_the_endpoint_it_posts_to(fake_session: FakeSession) -> None:
    from lumoauth.dpop import DpopKey, DpopProofSigner

    signer = DpopProofSigner(DpopKey.generate())
    elsewhere = "https://auth.tickets.example/oauth/token"
    fake_session.queue(
        FakeResponse(400, {"error": "use_dpop_nonce"}, headers={"DPoP-Nonce": "n-1"}),
        FakeResponse(200, {**TOKEN_ANSWER, "token_type": "DPoP"}),
    )

    answer = _client().auth.redeem_workload_grant("GRANT.JWT.VALUE", RESOURCE, dpop=signer, token_endpoint=elsewhere)

    assert answer["token_type"] == "DPoP"
    assert len(fake_session.calls) == 2
    proofs = [split_jws(call[2]["headers"]["DPoP"])[1] for call in fake_session.calls]
    assert proofs[0]["htu"] == elsewhere and "ath" not in proofs[0]
    assert proofs[1]["nonce"] == "n-1"
    # The same grant on the retry: the server does not spend it on a nonce challenge.
    assert [call[2]["data"]["assertion"] for call in fake_session.calls] == ["GRANT.JWT.VALUE"] * 2


def test_redeem_on_a_custom_domain_uses_its_token_endpoint(fake_session: FakeSession) -> None:
    fake_session.queue(FakeResponse(200, TOKEN_ANSWER))

    LumoAuth(custom_domain="auth.acme.com").auth.redeem_workload_grant("GRANT.JWT.VALUE", RESOURCE)

    assert fake_session.last[1] == "https://auth.acme.com/api/v1/oauth/token"


# ── The agent client ──────────────────────────────────────────────────


@pytest.fixture()
def agent(fake_session: FakeSession, monkeypatch: pytest.MonkeyPatch) -> LumoAuthAgent:
    for var in ("LUMOAUTH_URL", "LUMOAUTH_ORG_ID", "LUMOAUTH_CUSTOM_DOMAIN", "AGENT_CLIENT_ID", "AGENT_CLIENT_SECRET"):
        monkeypatch.delenv(var, raising=False)
    return LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_client", client_secret="agt_secret")


def test_the_agent_signs_in_and_requests_a_grant_with_its_own_token(agent: LumoAuthAgent, fake_session: FakeSession) -> None:
    fake_session.queue(
        FakeResponse(200, {"access_token": "at-1", "token_type": "Bearer", "expires_in": 3600}),
        FakeResponse(200, GRANT_ANSWER),
    )

    grant = agent.request_workload_grant(AUDIENCE, scopes=["tickets:read"])

    assert grant.grant == "GRANT.JWT.VALUE" and grant.audience == AUDIENCE
    assert len(fake_session.calls) == 2
    method, url, kw = fake_session.last
    assert (method, url) == ("POST", TOKEN_URL)
    assert kw["data"] == {
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "requested_token_type": WAG,
        "audience": AUDIENCE,
        "subject_token": "at-1",
        "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "scope": "tickets:read",
    }
    _assert_no_credentials(kw)
    assert "DPoP" not in kw["headers"]


def test_the_agent_reuses_the_token_it_holds(agent: LumoAuthAgent, fake_session: FakeSession) -> None:
    fake_session.queue(
        FakeResponse(200, {"access_token": "at-1", "token_type": "Bearer", "expires_in": 3600}),
        FakeResponse(200, GRANT_ANSWER),
        FakeResponse(200, GRANT_ANSWER),
    )

    agent.request_workload_grant(AUDIENCE)
    agent.request_workload_grant(AUDIENCE)

    assert len(fake_session.calls) == 3, "one sign-in, then one request per grant (a grant is never cached)"


def test_the_agent_cannot_request_a_grant_when_it_cannot_sign_in(agent: LumoAuthAgent, fake_session: FakeSession) -> None:
    fake_session.queue(FakeResponse(401, {"error": "invalid_client"}))

    # The error of the sign-in itself, and no grant request after it.
    with pytest.raises(LumoAuthApiError) as caught:
        agent.request_workload_grant(AUDIENCE)
    assert caught.value.status_code == 401

    assert len(fake_session.calls) == 1


def test_the_agent_needs_an_audience(agent: LumoAuthAgent, fake_session: FakeSession) -> None:
    with pytest.raises(LumoAuthValidationError):
        agent.request_workload_grant("")
    assert fake_session.calls == []


def test_a_dpop_agent_proves_its_key_on_both_calls(fake_session: FakeSession) -> None:
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s", dpop=True)
    elsewhere = "https://auth.tickets.example/oauth/token"
    fake_session.queue(
        FakeResponse(200, {"access_token": "at-1", "token_type": "DPoP", "expires_in": 3600}),
        FakeResponse(200, GRANT_ANSWER),
        FakeResponse(200, {**TOKEN_ANSWER, "token_type": "DPoP"}),
    )

    grant = agent.request_workload_grant(AUDIENCE)
    token = agent.redeem_workload_grant(grant, RESOURCE, token_endpoint=elsewhere)

    request_call, redeem_call = fake_session.calls[1], fake_session.calls[2]
    request_proof = split_jws(request_call[2]["headers"]["DPoP"])
    redeem_proof = split_jws(redeem_call[2]["headers"]["DPoP"])
    assert request_proof[1]["htu"] == TOKEN_URL and "ath" not in request_proof[1]
    assert redeem_proof[1]["htu"] == elsewhere and "ath" not in redeem_proof[1]
    assert request_proof[0]["jwk"] == redeem_proof[0]["jwk"] == agent.dpop.key.public_jwk
    assert "Authorization" not in request_call[2]["headers"]
    assert "Authorization" not in redeem_call[2]["headers"]
    assert redeem_call[1] == elsewhere
    assert redeem_call[2]["data"]["assertion"] == "GRANT.JWT.VALUE"
    assert token["token_type"] == "DPoP"


def test_an_agent_with_a_bearer_token_sends_no_proof_with_the_request(fake_session: FakeSession) -> None:
    # The agent has a key, but the server answered Bearer: the token is not bound.
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s", dpop=True)
    fake_session.queue(
        FakeResponse(200, {"access_token": "at-1", "token_type": "Bearer", "expires_in": 3600}),
        FakeResponse(200, GRANT_ANSWER),
    )

    agent.request_workload_grant(AUDIENCE)

    assert "DPoP" not in fake_session.last[2]["headers"]


def test_the_agent_redeems_at_its_own_organization_by_default(agent: LumoAuthAgent, fake_session: FakeSession) -> None:
    fake_session.queue(FakeResponse(200, TOKEN_ANSWER))

    token = agent.redeem_workload_grant("GRANT.JWT.VALUE", RESOURCE, scopes="tickets:read")

    method, url, kw = fake_session.last
    assert (method, url) == ("POST", TOKEN_URL)
    assert kw["data"]["scope"] == "tickets:read"
    _assert_no_credentials(kw)
    assert token == TOKEN_ANSWER


def test_the_type_is_exported() -> None:
    assert lumoauth.WorkloadGrant is WorkloadGrant
    assert "WorkloadGrant" in lumoauth.__all__
