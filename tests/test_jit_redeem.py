"""``jit.redeem``: one use of a JIT grant is counted before the action runs.

The cases come from ``sdk-contract/vectors/jit-redeem.json``.
"""

from __future__ import annotations

import pytest

from conftest import FakeResponse, load_vector, redeemed, transport_error
from lumoauth import JitRedemption, LumoAuth, LumoAuthAgent, call_digest, errors
from lumoauth.dpop import DpopProofSigner
from lumoauth.errors import LumoAuthApprovalDeniedError, LumoAuthConfigError, LumoAuthValidationError

VECTOR = load_vector("jit-redeem.json")

BASE = "https://app.lumoauth.dev"
ORG = "acme"
URL = f"{BASE}/orgs/{ORG}/api/v1/jit/redeem"
DIGEST = "cdb69efee075576200f287e74c491964f528c8adb20ba9aaaad28df9db5d4652"
GRANT = "9e0c27d4a1b35f6c8d7e2f4a6b8c0d1e"


def _client(**options) -> LumoAuth:
    options.setdefault("token_provider", lambda: "agent-access-token")
    return LumoAuth(base_url=BASE, org_id=ORG, **options)


def test_the_route_is_the_route_of_the_contract():
    from lumoauth._routes import ROUTES

    assert VECTOR["route"] == "jit.redeem"
    assert ROUTES["jit.redeem"] == ("POST", "/orgs/{org_id}/api/v1/jit/redeem")


@pytest.mark.parametrize("case", VECTOR["request_cases"], ids=lambda c: c["name"])
def test_request_cases(fake_session, case):
    client = _client()
    if "raises" in case:
        with pytest.raises(getattr(errors, case["raises"])):
            client.jit.redeem(**case["input"])
        assert len(fake_session.calls) == case["requests"]
        return
    fake_session.queue(redeemed())
    client.jit.redeem(**case["input"])
    assert len(fake_session.calls) == 1
    method, url, kwargs = fake_session.last
    assert (method, url) == ("POST", URL)
    assert kwargs["json"] == case["body"]
    headers = kwargs["headers"]
    if case["authorization"].startswith("Bearer "):
        # The JIT token is the credential: no credential of the client, no DPoP proof.
        assert headers["Authorization"] == case["authorization"]
        assert "agent-access-token" not in str(kwargs)
    else:
        assert headers["Authorization"] == "Bearer agent-access-token"
    assert "DPoP" not in headers and "X-API-Key" not in headers


def test_a_jit_token_goes_without_the_credential_and_the_dpop_key_of_the_client(fake_session):
    for options, signer in (
        ({"api_key": "lmk_org_key", "token_provider": None}, None),
        ({"token_provider": lambda: "bound-token"}, DpopProofSigner()),
    ):
        fake_session.calls.clear()
        fake_session.queue(redeemed())
        client = _client(**options)
        client._http.dpop = signer
        client.jit.redeem(token="JIT_TOKEN", call_sha256=DIGEST)
        headers = fake_session.last[2]["headers"]
        assert headers["Authorization"] == "Bearer JIT_TOKEN"
        assert "DPoP" not in headers and "X-API-Key" not in headers
        assert "lmk_org_key" not in str(fake_session.last) and "bound-token" not in str(fake_session.last)


def test_a_client_without_a_credential_redeems_with_the_jit_token(fake_session):
    fake_session.queue(redeemed(grant_id=GRANT))
    redemption = LumoAuth(base_url=BASE, org_id=ORG).jit.redeem(token="JIT_TOKEN")
    assert isinstance(redemption, JitRedemption) and redemption.grant_id == GRANT
    assert fake_session.last[2]["json"] == {}


def test_the_agent_client_sends_its_own_credential_with_a_proof_for_a_bound_token(fake_session):
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s", dpop=True)
    fake_session.queue(
        FakeResponse(200, {"access_token": "at-bound", "token_type": "DPoP", "expires_in": 3600}),
        redeemed(),
    )
    agent.jit.redeem(grant_id=GRANT, call_sha256=DIGEST)
    headers = fake_session.last[2]["headers"]
    assert headers["Authorization"] == "DPoP at-bound" and "DPoP" in headers
    assert fake_session.last[2]["json"] == {"grant_id": GRANT, "call_sha256": DIGEST}


def test_an_api_key_agent_redeems_with_a_grant_id(fake_session):
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, api_key="agk_test_key_0001")
    fake_session.queue(redeemed())
    agent.jit.redeem(grant_id=GRANT, amount="50.00", currency="USD")
    assert len(fake_session.calls) == 1
    assert fake_session.last[2]["headers"]["Authorization"] == "Bearer agk_test_key_0001"
    assert fake_session.last[2]["json"] == {"grant_id": GRANT, "amount": "50.00", "currency": "USD"}


def test_the_sdk_computes_the_digest_of_a_call(fake_session):
    arguments = {"order_id": "order_8841", "amount": "50.00", "currency": "USD"}
    assert call_digest("create_refund", arguments) == DIGEST
    fake_session.queue(redeemed(), redeemed())
    client = _client()
    client.jit.redeem(token="JIT_TOKEN", call={"name": "create_refund", "arguments": arguments})
    assert fake_session.last[2]["json"] == {"call_sha256": DIGEST}
    # The arguments never leave the machine.
    assert "order_8841" not in str(fake_session.last)
    # The digest and the call together must agree.
    client.jit.redeem(token="JIT_TOKEN", call={"name": "create_refund", "arguments": arguments}, call_sha256=DIGEST)
    with pytest.raises(LumoAuthValidationError):
        client.jit.redeem(token="JIT_TOKEN", call={"name": "create_refund", "arguments": {}}, call_sha256=DIGEST)
    assert len(fake_session.calls) == 2


@pytest.mark.parametrize(
    "arguments",
    [
        {},
        {"grant_id": ""},
        {"grant_id": 7},
        {"token": ""},
        {"token": "two words"},
        {"token": "line\nbreak"},
        {"token": 7},
        {"token": "JIT_TOKEN", "grant_id": GRANT},
        {"token": "JIT_TOKEN", "call_sha256": DIGEST[:-1]},
        {"token": "JIT_TOKEN", "call_sha256": DIGEST + "0"},
        {"token": "JIT_TOKEN", "call_sha256": "g" * 64},
        {"token": "JIT_TOKEN", "call_sha256": 7},
        {"token": "JIT_TOKEN", "call": "create_refund"},
        {"token": "JIT_TOKEN", "call": {"name": "x", "arguments": "{}"}},
        {"token": "JIT_TOKEN", "amount": "50.00"},
        {"token": "JIT_TOKEN", "amount": 50, "currency": "USD"},
        {"token": "JIT_TOKEN", "amount": "", "currency": "USD"},
        {"token": "JIT_TOKEN", "amount": "50.00", "currency": "usd"},
        {"token": "JIT_TOKEN", "amount": "50.00", "currency": "US"},
        {"token": "JIT_TOKEN", "amount": "50.00", "currency": "DOLLAR"},
        {"grant_id": GRANT, "currency": 840},
    ],
)
def test_a_bad_argument_is_refused_before_any_request(fake_session, arguments):
    with pytest.raises(LumoAuthValidationError) as caught:
        _client().jit.redeem(**arguments)
    assert fake_session.calls == []
    assert "two words" not in str(caught.value) and "line" not in str(caught.value)


@pytest.mark.parametrize(
    "case", VECTOR["answer_cases"],
    ids=lambda c: "transport error" if c.get("transport_error") else f'{c["status"]} {c["body"].get("error", c["body"].get("redeemed"))}',
)
def test_answer_cases(fake_session, case):
    if case.get("transport_error"):
        fake_session.queue(transport_error())
    else:
        fake_session.queue(FakeResponse(case["status"], case["body"], headers=case.get("headers")))
    client = _client()
    if "returns" in case:
        redemption = client.jit.redeem(grant_id=GRANT)
        for member, value in case["returns"].items():
            assert getattr(redemption, member) == value
        for member in ("grant_id", "agent_id", "task_id", "expires_at"):
            assert getattr(redemption, member) == case["body"].get(member)
        assert redemption.raw == case["body"]
        return
    with pytest.raises(getattr(errors, case["raises"])) as caught:
        client.jit.redeem(grant_id=GRANT)
    error = caught.value
    if case["raises"] != "LumoAuthApiError":
        assert type(error).__name__ == case["raises"]
    if "code" in case:
        assert error.code == case["code"]
    if "retry_after" in case:
        assert error.retry_after == case["retry_after"]
        assert error.limit == case["body"]["limit"]
        assert str(error) == case["body"]["error_description"]
    if case.get("body", {}).get("error_description"):
        assert str(error) == case["body"]["error_description"]
    # One request, never repeated: also after a 429 and after a transport error.
    assert len(fake_session.calls) == 1


def test_a_200_answer_that_is_not_json_is_not_a_redemption(fake_session):
    fake_session.queue(FakeResponse(200, text="OK"))
    with pytest.raises(LumoAuthApprovalDeniedError):
        _client().jit.redeem(grant_id=GRANT)


def test_the_redemption_carries_every_member_of_the_answer(fake_session):
    details = {"type": "refunds", "actions": ["create"], "amount": "50.00", "currency": "USD", "max_uses": 1}
    fake_session.queue(redeemed(
        grant_id=GRANT, agent_id="agt_support-bot", task_id="task_1", authorization_details=details,
        call_sha256=DIGEST, amount="50.00", currency="USD", expires_at="2026-12-24T15:25:00+00:00",
    ))
    redemption = _client().jit.redeem(grant_id=GRANT, call_sha256=DIGEST)
    assert redemption == JitRedemption(
        grant_id=GRANT, agent_id="agt_support-bot", task_id="task_1", authorization_details=details,
        call_sha256=DIGEST, amount="50.00", currency="USD", use=1, max_uses=1, uses_remaining=0,
        expires_at="2026-12-24T15:25:00+00:00",
    )


def test_a_jit_token_is_never_in_an_error_or_a_debug_form(fake_session):
    fake_session.queue(FakeResponse(401, {"redeemed": False, "error": "invalid_token"}), transport_error())
    client = _client()
    for _ in range(2):
        with pytest.raises(errors.LumoAuthError) as caught:
            client.jit.redeem(token="JIT_TOKEN_SECRET_VALUE", call_sha256=DIGEST)
        assert "JIT_TOKEN_SECRET_VALUE" not in str(caught.value) + repr(caught.value)


def test_an_agent_without_a_credential_cannot_use_the_grant_form(fake_session):
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG)
    with pytest.raises(LumoAuthConfigError):
        agent.jit.redeem(grant_id=GRANT)
    assert fake_session.calls == []
