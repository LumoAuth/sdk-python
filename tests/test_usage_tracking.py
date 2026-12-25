"""Usage tracking of the agent client (``usage-tracking.json``): off by default."""

from __future__ import annotations

import logging
import types
from typing import Any, List

import pytest

from conftest import FakeResponse, FakeSession, load_vector, transport_error
from lumoauth import LumoAuthAgent, LumoAuthApiError, LumoAuthNetworkError, LumoAuthValidationError, tokens_from_usage

VECTOR = load_vector("usage-tracking.json")
SWITCH = VECTOR["switch"]
BASE = "https://app.lumoauth.dev"
ORG = "acme"
URL = f"{BASE}/orgs/{ORG}/api/v1/agents/me/usage"


class Clock:
    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t


def _agent(session: FakeSession, **options: Any) -> LumoAuthAgent:
    agent = LumoAuthAgent(base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s", **options)
    session.queue(FakeResponse(200, {"access_token": "at-1", "expires_in": 3600}))
    agent.authenticate()
    session.calls.clear()
    return agent


def _tracking(session: FakeSession) -> "tuple[LumoAuthAgent, Clock]":
    agent = _agent(session, report_usage_automatically=True)
    clock = Clock()
    agent._usage.clock = clock
    return agent, clock


def _bodies(session: FakeSession) -> List[Any]:
    return [kwargs["json"] for _m, _u, kwargs in session.calls]


# ── The switch ───────────────────────────────────────────────────────


def test_the_switch_is_off_by_default(fake_session):
    assert SWITCH["default"] is False
    agent = _agent(fake_session)
    assert agent.reports_usage_automatically is False
    agent.track_usage(500_000)
    agent.track_usage({"usage": {"total_tokens": 900_000}}, cost_usd=3.5)
    assert agent.flush_usage() is None
    assert fake_session.calls == []
    assert agent._usage.pending_tokens == 0 and agent._usage.pending_cost_usd == 0


@pytest.mark.parametrize("value", SWITCH["env_values_on"])
def test_environment_values_that_switch_it_on(fake_session, monkeypatch, value):
    monkeypatch.setenv(SWITCH["env"], value)
    assert _agent(fake_session).reports_usage_automatically is True


@pytest.mark.parametrize("value", SWITCH["env_values_off"])
def test_environment_values_that_leave_it_off(fake_session, monkeypatch, value):
    monkeypatch.setenv(SWITCH["env"], value)
    assert _agent(fake_session).reports_usage_automatically is False


def test_the_option_wins_over_the_environment(fake_session, monkeypatch):
    monkeypatch.setenv(SWITCH["env"], "1")
    assert _agent(fake_session, report_usage_automatically=False).reports_usage_automatically is False
    monkeypatch.setenv(SWITCH["env"], "0")
    assert _agent(fake_session, report_usage_automatically=True).reports_usage_automatically is True


@pytest.mark.parametrize("value", ["yes", 1, "true"])
def test_only_true_switches_the_option_on(fake_session, value):
    assert _agent(fake_session, report_usage_automatically=value).reports_usage_automatically is False


@pytest.mark.parametrize("on", [False, True])
@pytest.mark.parametrize("arguments", [(-1,), (10, -0.5), (1.5,), (True,), (10, float("nan")), (10, "1")])
def test_a_bad_count_or_cost_raises_also_when_off(fake_session, on, arguments):
    agent = _agent(fake_session, report_usage_automatically=on)
    with pytest.raises(LumoAuthValidationError):
        agent.track_usage(*arguments)
    assert fake_session.calls == []


# ── Reading a model answer ───────────────────────────────────────────


@pytest.mark.parametrize("case", VECTOR["tokens_from_cases"], ids=lambda c: str(c["answer"])[:40])
def test_tokens_from_cases(case):
    assert tokens_from_usage(case["answer"]) == case["tokens"]


def _as_object(value: Any) -> Any:
    if isinstance(value, dict):
        return types.SimpleNamespace(**{name: _as_object(member) for name, member in value.items()})
    return value


@pytest.mark.parametrize("case", VECTOR["tokens_from_cases"], ids=lambda c: str(c["answer"])[:40])
def test_tokens_from_cases_with_attributes(case):
    assert tokens_from_usage(_as_object(case["answer"])) == case["tokens"]


def test_a_boolean_or_a_fraction_is_not_a_count():
    assert tokens_from_usage({"usage": {"total_tokens": True}}) == 0
    assert tokens_from_usage({"usage": {"total_tokens": 1.5, "input_tokens": 3, "output_tokens": 4}}) == 7


def test_track_reads_the_count_of_a_model_answer(fake_session):
    agent, _clock = _tracking(fake_session)
    agent.track_usage({"usage": {"input_tokens": 900, "output_tokens": 120}, "content": "the text of the answer"})
    assert agent._usage.pending_tokens == 1020
    fake_session.queue(FakeResponse(200, {"recorded": True, "budget": {}}))
    agent.flush_usage()
    assert _bodies(fake_session) == [{"tokens": 1020, "cost_usd": 0}]


# ── When a report is sent ────────────────────────────────────────────


def test_sequence(fake_session):
    agent, clock = _tracking(fake_session)
    for step in VECTOR["sequence"]["steps"]:
        clock.t = float(step["t"])
        before = len(fake_session.calls)
        if step["request"] is not None:
            status = step["answer_status"]
            fake_session.queue(
                FakeResponse(200, {"recorded": True, "budget": {}})
                if status == 200
                else FakeResponse(status, {"error": "unavailable"})
            )
        call = step["call"]
        if call.startswith("track("):
            agent.track_usage(int(call[6:-1]))
        elif step["request"] is not None and step["answer_status"] != 200:
            with pytest.raises(LumoAuthApiError):
                agent.flush_usage()
        else:
            agent.flush_usage()
        made = fake_session.calls[before:]
        if step["request"] is None:
            assert made == [], step
        else:
            assert len(made) == 1, step
            method, url, kwargs = made[0]
            assert (method, url) == ("POST", URL)
            assert kwargs["json"] == step["request"], step
        assert agent._usage.pending_tokens == step["pending_tokens"], step


def test_a_report_is_sent_when_the_pending_tokens_reach_the_limit(fake_session):
    agent, _clock = _tracking(fake_session)
    agent.track_usage(99_999)
    assert fake_session.calls == []
    fake_session.queue(FakeResponse(200, {"recorded": True, "budget": {}}))
    agent.track_usage(1, cost_usd=0.25)
    assert _bodies(fake_session) == [{"tokens": 100_000, "cost_usd": 0.25}]
    assert agent._usage.pending_tokens == 0 and agent._usage.pending_cost_usd == 0


def test_no_automatic_report_for_60_seconds_after_a_failure(fake_session, caplog):
    agent, clock = _tracking(fake_session)
    fake_session.queue(FakeResponse(503, {"error": "unavailable"}))
    with caplog.at_level(logging.WARNING, logger="lumoauth.usage"):
        agent.track_usage(150_000)  # never raises for a failed report
    assert len(fake_session.calls) == 1 and agent._usage.pending_tokens == 150_000
    clock.t = 59
    agent.track_usage(10)
    assert len(fake_session.calls) == 1
    clock.t = 61
    fake_session.queue(FakeResponse(200, {"recorded": True, "budget": {}}))
    agent.track_usage(10)
    assert _bodies(fake_session)[1] == {"tokens": 150_020, "cost_usd": 0}
    assert agent._usage.pending_tokens == 0


def test_track_does_not_raise_when_no_answer_arrives(fake_session):
    agent, _clock = _tracking(fake_session)
    fake_session.queue(transport_error())
    agent.track_usage(100_000)
    assert agent._usage.pending_tokens == 100_000
    fake_session.queue(transport_error())
    with pytest.raises(LumoAuthNetworkError):
        agent.flush_usage()
    assert agent._usage.pending_tokens == 100_000


def test_pending_usage_is_dropped_after_a_400_answer(fake_session):
    agent, _clock = _tracking(fake_session)
    agent.track_usage(10)
    fake_session.queue(FakeResponse(400, {"error": "invalid_request"}))
    with pytest.raises(LumoAuthApiError):
        agent.flush_usage()
    assert agent._usage.pending_tokens == 0
    assert agent.flush_usage() is None
    assert len(fake_session.calls) == 1


def test_zero_usage_is_never_reported(fake_session):
    agent, clock = _tracking(fake_session)
    agent.track_usage(0)
    agent.track_usage({"choices": []})
    clock.t = 500
    agent.track_usage(0)
    assert agent.flush_usage() is None
    assert fake_session.calls == []


def test_a_cost_alone_is_reported(fake_session):
    agent, _clock = _tracking(fake_session)
    agent.track_usage(0, cost_usd=0.5)
    fake_session.queue(FakeResponse(200, {"recorded": True, "budget": {}}))
    agent.flush_usage()
    assert _bodies(fake_session) == [{"tokens": 0, "cost_usd": 0.5}]


def test_flush_returns_the_answer_and_refreshes_the_cached_budget(fake_session):
    agent, _clock = _tracking(fake_session)
    fake_session.queue(FakeResponse(200, {"identity": {}, "budget_policy": {"tokens_used": 0, "max_tokens": 100}}))
    agent.get_agent_info()
    agent.track_usage(100)
    budget = {"tokens_used": 100, "max_tokens": 100}
    fake_session.queue(FakeResponse(200, {"recorded": True, "budget": budget}))
    assert agent.flush_usage() == {"recorded": True, "budget": budget}
    assert agent._agent_info["budget_policy"] == budget


def test_a_report_signs_the_agent_in_when_it_holds_no_token(fake_session):
    agent = LumoAuthAgent(
        base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s", report_usage_automatically=True
    )
    agent.track_usage(10)
    assert fake_session.calls == []
    fake_session.queue(
        FakeResponse(200, {"access_token": "at-1", "expires_in": 3600}),
        FakeResponse(200, {"recorded": True, "budget": {}}),
    )
    agent.flush_usage()
    assert [url.rsplit("/", 1)[-1] for _m, url, _k in fake_session.calls] == ["token", "usage"]


def test_track_does_not_raise_when_the_sign_in_fails(fake_session):
    agent = LumoAuthAgent(
        base_url=BASE, org_id=ORG, client_id="agt_1", client_secret="s", report_usage_automatically=True
    )
    fake_session.queue(FakeResponse(401, {"error": "invalid_client"}))
    agent.track_usage(100_000)
    assert agent._usage.pending_tokens == 100_000
