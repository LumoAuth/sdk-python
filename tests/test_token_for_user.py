"""An agent acts for a user of an outside identity provider.

``LumoAuthAgent.token_for_user()`` against a mocked token endpoint, and the
typed claim ``subject_origin``. The request is the one of
``sdk-contract/vectors/token-for-user.json``; the tests that read the vector
skip when the contract is not checked out, and the others hold the same form.
"""

from __future__ import annotations

import json
from typing import Any, Dict

import pytest

from conftest import FakeResponse, FakeSession, contract_path
from lumoauth import (
    LumoAuthAgent,
    LumoAuthApiError,
    LumoAuthConfigError,
    LumoAuthPermissionDeniedError,
    LumoAuthValidationError,
    SubjectOrigin,
    UserToken,
)
from lumoauth.resources.auth import ACCESS_TOKEN_TYPE, JWT_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT

BASE = "https://app.lumoauth.dev"
ORG = "acme"
TOKEN_URL = f"{BASE}/orgs/{ORG}/api/v1/oauth/token"
OUTSIDE_JWT = "OUTSIDE.USER.JWT"
SIGN_IN = {"access_token": "AGENT_ACCESS_TOKEN", "token_type": "Bearer", "expires_in": 3600}
ANSWER = {
    "access_token": "USER.ACCESS.TOKEN",
    "issued_token_type": ACCESS_TOKEN_TYPE,
    "token_type": "Bearer",
    "expires_in": 600,
    "scope": "invoices:read invoices:pay",
}


def _vector() -> Dict[str, Any]:
    path = contract_path("vectors/token-for-user.json")
    if path is None:
        pytest.skip("sdk-contract/vectors/token-for-user.json not found")
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture()
def agent(fake_session: FakeSession) -> LumoAuthAgent:
    return LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_client", client_secret="agt_secret")


# ── The request ──────────────────────────────────────────────────────


def test_the_agent_signs_in_and_exchanges_the_outside_token(agent: LumoAuthAgent, fake_session: FakeSession) -> None:
    fake_session.queue(FakeResponse(200, SIGN_IN), FakeResponse(200, ANSWER))

    token = agent.token_for_user(
        OUTSIDE_JWT, scope=["invoices:read", "invoices:pay"], resource="https://api.example.com"
    )

    assert len(fake_session.calls) == 2  # the sign-in, then one exchange
    method, url, kwargs = fake_session.last
    assert (method, url) == ("POST", TOKEN_URL)
    assert dict(kwargs["data"]) == {
        "grant_type": TOKEN_EXCHANGE_GRANT,
        "subject_token": OUTSIDE_JWT,
        "subject_token_type": JWT_TOKEN_TYPE,
        "actor_token": "AGENT_ACCESS_TOKEN",
        "actor_token_type": ACCESS_TOKEN_TYPE,
        "scope": "invoices:read invoices:pay",
        "resource": "https://api.example.com",
    }
    # The actor token authenticates the agent: no Authorization header, no proof, no JSON body.
    assert "Authorization" not in kwargs["headers"] and "DPoP" not in kwargs["headers"]
    assert kwargs.get("json") is None

    assert isinstance(token, UserToken)
    assert token.access_token == "USER.ACCESS.TOKEN"
    assert (token.token_type, token.expires_in, token.scope) == ("Bearer", 600, "invoices:read invoices:pay")
    assert token.issued_token_type == ACCESS_TOKEN_TYPE
    assert token.scopes == ("invoices:read", "invoices:pay")
    assert token.resource == "https://api.example.com"
    assert token.headers("GET", "https://api.example.com/invoices") == {"Authorization": "Bearer USER.ACCESS.TOKEN"}


def test_the_token_is_not_part_of_the_repr(agent: LumoAuthAgent, fake_session: FakeSession) -> None:
    fake_session.queue(FakeResponse(200, SIGN_IN), FakeResponse(200, ANSWER))
    token = agent.token_for_user(OUTSIDE_JWT)
    assert "USER.ACCESS.TOKEN" not in repr(token)


def test_without_scope_and_resource_the_form_has_five_members(agent: LumoAuthAgent, fake_session: FakeSession) -> None:
    fake_session.queue(FakeResponse(200, SIGN_IN), FakeResponse(200, {"access_token": "t", "token_type": "Bearer"}))

    token = agent.token_for_user(OUTSIDE_JWT)

    assert dict(fake_session.last[2]["data"]) == {
        "grant_type": TOKEN_EXCHANGE_GRANT,
        "subject_token": OUTSIDE_JWT,
        "subject_token_type": JWT_TOKEN_TYPE,
        "actor_token": "AGENT_ACCESS_TOKEN",
        "actor_token_type": ACCESS_TOKEN_TYPE,
    }
    assert (token.expires_in, token.scope, token.issued_token_type, token.resource) == (None, None, None, None)
    assert token.scopes == ()


@pytest.mark.parametrize(
    "scope, sent",
    [
        ("invoices:read", "invoices:read"),
        ("invoices:read invoices:pay", "invoices:read invoices:pay"),
        ("invoices:read  invoices:pay ", "invoices:read invoices:pay"),  # empty parts are dropped
        (("invoices:pay", "invoices:read"), "invoices:pay invoices:read"),  # the caller's order
        (["invoices:read", ""], "invoices:read"),
    ],
)
def test_scope_is_one_value(agent: LumoAuthAgent, fake_session: FakeSession, scope: Any, sent: str) -> None:
    fake_session.queue(FakeResponse(200, SIGN_IN), FakeResponse(200, ANSWER))
    agent.token_for_user(OUTSIDE_JWT, scope=scope)
    assert fake_session.last[2]["data"]["scope"] == sent


@pytest.mark.parametrize("scope", ["", "  ", []])
def test_an_empty_scope_is_not_sent(agent: LumoAuthAgent, fake_session: FakeSession, scope: Any) -> None:
    fake_session.queue(FakeResponse(200, SIGN_IN), FakeResponse(200, ANSWER))
    agent.token_for_user(OUTSIDE_JWT, scope=scope)
    assert "scope" not in fake_session.last[2]["data"]


def test_a_signed_in_agent_makes_one_request_per_call(agent: LumoAuthAgent, fake_session: FakeSession) -> None:
    fake_session.queue(FakeResponse(200, SIGN_IN), FakeResponse(200, ANSWER), FakeResponse(200, ANSWER))
    agent.token_for_user(OUTSIDE_JWT)
    agent.token_for_user("ANOTHER.USER.JWT")
    # One sign-in, then one exchange for each call: no token of a user is kept.
    assert len(fake_session.calls) == 3
    assert fake_session.last[2]["data"]["subject_token"] == "ANOTHER.USER.JWT"


# ── Input that is refused before any request ─────────────────────────


@pytest.mark.parametrize(
    "subject_token",
    ["", "   ", None, 42, "line\nbreak", "not-a-jwt", "TWO.PARTS", "FOUR.PARTS.OF.TEXT", "A.B.", "A.B C.D", "A.B+.C"],
)
def test_a_missing_or_malformed_subject_token_sends_nothing(
    agent: LumoAuthAgent, fake_session: FakeSession, subject_token: Any
) -> None:
    with pytest.raises(LumoAuthValidationError):
        agent.token_for_user(subject_token)
    assert fake_session.calls == []


@pytest.mark.parametrize(
    "resource",
    [["https://api.example.com", "https://other.example.com"], [], "", 7],
)
def test_resource_is_one_value(agent: LumoAuthAgent, fake_session: FakeSession, resource: Any) -> None:
    with pytest.raises(LumoAuthValidationError):
        agent.token_for_user(OUTSIDE_JWT, resource=resource)
    assert fake_session.calls == []


def test_a_list_of_one_resource_is_that_resource(agent: LumoAuthAgent, fake_session: FakeSession) -> None:
    fake_session.queue(FakeResponse(200, SIGN_IN), FakeResponse(200, ANSWER))
    agent.token_for_user(OUTSIDE_JWT, resource=["https://api.example.com"])
    assert fake_session.last[2]["data"]["resource"] == "https://api.example.com"


@pytest.mark.parametrize("scope", [7, {"invoices:read": True}, ["invoices:read", 3]])
def test_a_scope_that_is_not_text_sends_nothing(agent: LumoAuthAgent, fake_session: FakeSession, scope: Any) -> None:
    with pytest.raises(LumoAuthValidationError):
        agent.token_for_user(OUTSIDE_JWT, scope=scope)
    assert fake_session.calls == []


def test_an_api_key_agent_is_refused_and_its_key_is_never_sent(fake_session: FakeSession) -> None:
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, api_key="agk_0123456789abcdef")
    with pytest.raises(LumoAuthConfigError) as caught:
        agent.token_for_user(OUTSIDE_JWT)
    assert "agk_" not in str(caught.value)
    assert fake_session.calls == []


# ── Answers ──────────────────────────────────────────────────────────


def test_a_refusal_keeps_the_oauth_error_the_description_and_the_address(
    agent: LumoAuthAgent, fake_session: FakeSession
) -> None:
    body = {
        "error": "invalid_grant",
        "error_description": "The issuer of the subject token is not registered for this organization",
        "error_uri": "https://docs.lumoauth.dev/api-reference/errors",
    }
    fake_session.queue(FakeResponse(200, SIGN_IN), FakeResponse(400, body))

    with pytest.raises(LumoAuthApiError) as caught:
        agent.token_for_user(OUTSIDE_JWT)

    error = caught.value
    assert (error.status_code, error.code) == (400, "invalid_grant")
    assert error.message == body["error_description"]
    assert error.body["error_uri"] == body["error_uri"]
    assert OUTSIDE_JWT not in str(error) and "AGENT_ACCESS_TOKEN" not in str(error)


def test_access_denied_is_the_permission_error(agent: LumoAuthAgent, fake_session: FakeSession) -> None:
    body = {"error": "access_denied", "error_description": "The agent may not use this issuer"}
    fake_session.queue(FakeResponse(200, SIGN_IN), FakeResponse(403, body))
    with pytest.raises(LumoAuthPermissionDeniedError) as caught:
        agent.token_for_user(OUTSIDE_JWT)
    assert caught.value.code == "access_denied"


@pytest.mark.parametrize("answer", [{"token_type": "Bearer", "expires_in": 600}, {"access_token": ""}, {"access_token": 7}])
def test_an_answer_without_a_token_is_an_error(agent: LumoAuthAgent, fake_session: FakeSession, answer: Any) -> None:
    fake_session.queue(FakeResponse(200, SIGN_IN), FakeResponse(200, answer))
    with pytest.raises(LumoAuthValidationError):
        agent.token_for_user(OUTSIDE_JWT)


def test_a_failed_sign_in_raises_and_sends_no_exchange(agent: LumoAuthAgent, fake_session: FakeSession) -> None:
    fake_session.queue(FakeResponse(401, {"error": "invalid_client", "error_description": "Client authentication failed"}))
    with pytest.raises(LumoAuthApiError):
        agent.token_for_user(OUTSIDE_JWT)
    assert len(fake_session.calls) == 1
    assert "subject_token" not in fake_session.last[2]["data"]


# ── DPoP ─────────────────────────────────────────────────────────────


def test_a_dpop_bound_agent_proves_its_key_and_gets_a_bound_token(fake_session: FakeSession) -> None:
    pytest.importorskip("cryptography", reason="DPoP needs cryptography")
    from lumoauth._jose import split_jws

    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s", dpop=True)
    fake_session.queue(
        FakeResponse(200, {**SIGN_IN, "token_type": "DPoP"}),
        FakeResponse(200, {**ANSWER, "token_type": "DPoP"}),
    )

    token = agent.token_for_user(OUTSIDE_JWT, resource="https://api.example.com")

    proof = split_jws(fake_session.last[2]["headers"]["DPoP"])[1]
    assert proof["htm"] == "POST" and proof["htu"] == TOKEN_URL and "ath" not in proof
    assert token.is_dpop and token.dpop is agent.dpop
    headers = token.headers("GET", "https://api.example.com/invoices")
    assert headers["Authorization"] == "DPoP USER.ACCESS.TOKEN"
    request_proof = split_jws(headers["DPoP"])[1]
    assert request_proof["htu"] == "https://api.example.com/invoices" and request_proof["ath"]


def test_a_bearer_agent_with_a_key_sends_no_proof(fake_session: FakeSession) -> None:
    pytest.importorskip("cryptography", reason="DPoP needs cryptography")
    # The agent has a key, but the server answered Bearer: the agent's token is not bound.
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s", dpop=True)
    fake_session.queue(FakeResponse(200, SIGN_IN), FakeResponse(200, ANSWER))

    token = agent.token_for_user(OUTSIDE_JWT)

    assert "DPoP" not in fake_session.last[2]["headers"]
    assert not token.is_dpop and token.dpop is None


def test_a_bound_token_without_a_signer_cannot_build_headers() -> None:
    token = UserToken(access_token="t", token_type="DPoP")
    with pytest.raises(LumoAuthConfigError):
        token.headers("GET", "https://api.example.com/invoices")


# ── The delegation resource keeps its default ────────────────────────


def test_the_on_behalf_of_exchange_still_declares_an_access_token(agent: LumoAuthAgent, fake_session: FakeSession) -> None:
    fake_session.queue(FakeResponse(200, {"access_token": "delegated"}))
    agent.delegation.exchange("USER_ACCESS_TOKEN", "AGENT_ACCESS_TOKEN")
    assert fake_session.last[2]["data"]["subject_token_type"] == ACCESS_TOKEN_TYPE


# ── The contract vector ──────────────────────────────────────────────


@pytest.mark.parametrize("name", ["request", "request_minimal"])
def test_the_form_of_the_vector(agent: LumoAuthAgent, fake_session: FakeSession, name: str) -> None:
    case = _vector()["cases"][name]
    fake_session.queue(
        FakeResponse(200, {**SIGN_IN, "access_token": case["agent_access_token"]}),
        FakeResponse(200, case.get("answer", ANSWER)),
    )
    given = case["input"]

    token = agent.token_for_user(given["subject_token"], scope=given.get("scope"), resource=given.get("resource"))

    assert dict(fake_session.last[2]["data"]) == case["form"]
    assert "Authorization" not in fake_session.last[2]["headers"]
    if "result" in case:
        result = case["result"]
        assert {
            "access_token": token.access_token,
            "issued_token_type": token.issued_token_type,
            "token_type": token.token_type,
            "expires_in": token.expires_in,
            "scope": token.scope,
        } == result


def test_the_other_cases_of_the_vector(agent: LumoAuthAgent, fake_session: FakeSession) -> None:
    vector = _vector()
    cases = vector["cases"]
    assert vector["constants"]["subject_token_type"]["value"] == JWT_TOKEN_TYPE
    assert vector["constants"]["actor_token_type"]["value"] == ACCESS_TOKEN_TYPE

    fake_session.queue(FakeResponse(200, SIGN_IN))
    for name in ("request_scope_string", "request_scope_string_of_two"):
        fake_session.queue(FakeResponse(200, ANSWER))
        agent.token_for_user(cases[name]["input"]["subject_token"], scope=cases[name]["input"]["scope"])
        assert fake_session.last[2]["data"]["scope"] == cases[name]["scope"]

    refused = cases["refused"]
    fake_session.queue(FakeResponse(refused["status"], refused["answer"]))
    with pytest.raises(LumoAuthApiError) as caught:
        agent.token_for_user(OUTSIDE_JWT)
    expected = refused["result"]
    assert (caught.value.status_code, caught.value.code, caught.value.message) == (
        expected["status"], expected["code"], expected["message"],
    )
    assert caught.value.body["error_uri"] == expected["error_uri"]

    fake_session.queue(FakeResponse(cases["no_token_in_answer"]["status"], cases["no_token_in_answer"]["answer"]))
    with pytest.raises(LumoAuthValidationError):
        agent.token_for_user(OUTSIDE_JWT)

    sent = len(fake_session.calls)
    for entry in vector["invalid_input"]:
        given = entry["input"]
        with pytest.raises(LumoAuthValidationError):
            agent.token_for_user(given["subject_token"], scope=given.get("scope"), resource=given.get("resource"))
    assert len(fake_session.calls) == sent, "invalid input must not send a request"


def test_the_contract_lists_the_capability_for_python() -> None:
    path = contract_path("features.json")
    if path is None:
        pytest.skip("sdk-contract/features.json not found")
    features = json.loads(path.read_text(encoding="utf-8"))
    assert "agent.tokenForUser" in features["sdks"]["python"]["capabilities"]
    assert features["sdks"]["python"]["support"] == "full"


# ── The claim subject_origin ─────────────────────────────────────────


def _verified(claims: Dict[str, Any]):
    pytest.importorskip("cryptography", reason="the verifier needs cryptography")
    import test_verify

    return test_verify.verify(test_verify.make_token(claims))


def test_a_token_for_an_external_user_has_the_typed_claim() -> None:
    claims = _verified(
        {
            "sub": "0195f3c2-0000-7000-8000-000000000001",
            "is_agent": False,
            "act": {"sub": "agent_agt_0123"},
            "subject_origin": {"iss": "https://idp.example.com", "sub": "user_2abc"},
        }
    )
    assert claims.subject_origin == SubjectOrigin(iss="https://idp.example.com", sub="user_2abc")
    assert claims.is_external_user
    assert claims.sub == "0195f3c2-0000-7000-8000-000000000001"  # the LumoAuth id, not the outside subject
    assert claims.actor == "agent_agt_0123" and claims.is_delegated
    assert claims.claims["subject_origin"] == {"iss": "https://idp.example.com", "sub": "user_2abc"}


def test_a_token_without_the_claim_has_none() -> None:
    claims = _verified({})
    assert claims.subject_origin is None and not claims.is_external_user


@pytest.mark.parametrize(
    "value",
    [
        "https://idp.example.com|user_2abc",
        {"iss": "https://idp.example.com"},
        {"iss": "", "sub": "user_2abc"},
        {"iss": "https://idp.example.com", "sub": 42},
        ["https://idp.example.com", "user_2abc"],
        True,
    ],
)
def test_a_claim_of_another_shape_is_never_read_as_an_outside_user(value: Any) -> None:
    claims = _verified({"subject_origin": value})
    assert claims.subject_origin is None and not claims.is_external_user
    assert claims.claims["subject_origin"] == value  # the raw value stays readable


def test_the_claim_cases_of_the_vector() -> None:
    cases = _vector()["claim_cases"]
    for entry in cases["typed"]:
        claims = _verified(entry["claims"])
        origin = entry["subject_origin"]
        assert claims.subject_origin == SubjectOrigin(iss=origin["iss"], sub=origin["sub"])
    for entry in cases["not_typed"]:
        value = entry["subject_origin"]
        claims = _verified({} if value is None else {"subject_origin": value})
        assert claims.subject_origin is None, entry["why"]
