"""``JITContext`` and ``DelegationChain`` with an agent whose tokens are DPoP-bound."""

from __future__ import annotations

import json
from typing import Any, Dict

import pytest

pytest.importorskip("cryptography", reason="DPoP proofs need cryptography")

from conftest import FakeResponse, FakeSession  # noqa: E402
from lumoauth import DelegationChain, JITContext, LumoAuthAgent, LumoAuthConfigError  # noqa: E402
from lumoauth._jose import b64url_encode, split_jws  # noqa: E402
from lumoauth.dpop import DpopProofSigner, access_token_hash  # noqa: E402

BASE = "https://auth.example.com"


def bound_token(signer: DpopProofSigner, name: str) -> str:
    parts = [{"typ": "at+jwt", "alg": "RS256"}, {"sub": name, "cnf": {"jkt": signer.thumbprint}}]
    return ".".join([*(b64url_encode(json.dumps(p).encode()) for p in parts), "c2ln"])


@pytest.fixture()
def agent(fake_session: FakeSession) -> LumoAuthAgent:
    made = LumoAuthAgent(base_url=BASE, org_id="acme", client_id="agt_1", client_secret="s", dpop=True)
    fake_session.queue(
        FakeResponse(200, {"access_token": bound_token(made.dpop, "agent"), "token_type": "DPoP", "expires_in": 3600})
    )
    assert made.authenticate() is True
    return made


def proof_claims(call: Any) -> Dict[str, Any]:
    return split_jws(call[2]["headers"]["DPoP"])[1]


def assert_presented(call: Any, token: str) -> None:
    headers = call[2]["headers"]
    assert headers["Authorization"] == f"DPoP {token}"
    assert proof_claims(call)["ath"] == access_token_hash(token)
    assert (proof_claims(call)["htm"], proof_claims(call)["htu"]) == (call[0], call[1])


def test_jit_calls_carry_a_proof(agent, fake_session):
    jit = JITContext(agent)
    fake_session.queue(FakeResponse(200, {"task_id": "task_1"}))
    jit.create_task(name="Analyse")
    assert_presented(fake_session.last, agent.access_token)

    # On behalf of a person: the exchange carries a proof of the agent's key
    # (no ath), and the delegated token is bound to it too.
    delegated = bound_token(agent.dpop, "person")
    fake_session.queue(FakeResponse(200, {"access_token": delegated, "token_type": "DPoP"}))
    assert jit.delegate_on_behalf_of("user-token") is True
    assert fake_session.last[2]["data"]["actor_token"] == agent.access_token
    assert "ath" not in proof_claims(fake_session.last)
    assert "Authorization" not in fake_session.last[2]["headers"]
    fake_session.queue(FakeResponse(200, {"task_id": "task_2"}))
    jit.create_task()
    assert_presented(fake_session.last, delegated)

    # The first try of an escalation is the same token; a JIT token is a bearer token.
    fake_session.queue(FakeResponse(403, {}))
    jit.call_with_escalation("GET", "https://storage.example.com/f", allowed_origins=["https://storage.example.com"])
    assert_presented(fake_session.last, delegated)
    jit.call("jit-token", "GET", "https://storage.example.com/f")
    sent = dict(fake_session.last[2]["headers"])
    assert sent.pop("traceparent")  # every request carries the trace header
    assert sent == {"Authorization": "Bearer jit-token"}


def test_a_bearer_token_stays_a_bearer_token(agent, fake_session):
    jit = JITContext(agent, delegated_token="opaque-delegated")
    fake_session.queue(FakeResponse(200, {"task_id": "task_1"}))
    jit.create_task()
    assert fake_session.last[2]["headers"]["Authorization"] == "Bearer opaque-delegated"
    assert "DPoP" not in fake_session.last[2]["headers"]


def test_delegation_chain_carries_a_proof_but_not_for_a_sub_agent(agent, fake_session):
    chain = DelegationChain(agent)
    chain.set_user_token("s1", "user-token")
    delegated = bound_token(agent.dpop, "person")
    fake_session.queue(FakeResponse(200, {"access_token": delegated, "token_type": "DPoP"}), FakeResponse(200, {}))
    chain.request("s1", "GET", "/files")
    assert "ath" not in proof_claims(fake_session.calls[-2])
    assert_presented(fake_session.last, delegated)

    # A proof of this agent's key would bind the sub-agent's token to it.
    fake_session.queue(FakeResponse(200, {"access_token": "sub"}))
    chain.delegate_to_sub_agent("s1", "sub-agent-token")
    assert fake_session.last[2]["data"]["actor_token"] == "sub-agent-token"
    assert "DPoP" not in (fake_session.last[2]["headers"] or {})


def test_a_reviewer_call_goes_out_with_the_token_of_the_reviewer(agent, fake_session):
    """LumoAuth answers 401 to the agent's own token there, so the context never sends it."""
    jit = JITContext(agent)
    jit.task_id = "task_1"
    calls = len(fake_session.calls)
    for refused in (jit.list_pending_requests, jit.evaluate_task):
        with pytest.raises(LumoAuthConfigError, match="user_token"):
            refused()
    assert len(fake_session.calls) == calls, "no request is made with the agent's credential"

    fake_session.queue(FakeResponse(200, {"data": [{"request_id": "jr_1"}], "count": 1}))
    assert jit.list_pending_requests(user_token="reviewer-token") == [{"request_id": "jr_1"}]
    headers = fake_session.last[2]["headers"]
    assert headers["Authorization"] == "Bearer reviewer-token" and "DPoP" not in headers

    fake_session.queue(FakeResponse(200, {"action": "continue"}))
    assert jit.evaluate_task(user_token="reviewer-token") == {"action": "continue"}
    assert fake_session.last[1].endswith("/orgs/acme/api/v1/jit/task/task_1/evaluate")
    assert fake_session.last[2]["headers"]["Authorization"] == "Bearer reviewer-token"
    assert jit.task_id == "task_1", "the evaluation does not end the task"
