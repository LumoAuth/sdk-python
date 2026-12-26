"""The Guard core against the vectors of the agent-guard contract (tests/guard/vectors)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from lumoauth.guard._core import approval_text, hard_rules
from lumoauth.guard._core.budget import (
    REASONS as SDK_REASONS,
    RECEIPT_DECISIONS,
    ApprovalLimits,
    ApprovalMeter,
    check_run,
    limits_from_policy,
)
from lumoauth.guard._core.canonical import arguments_sha256, call_canonical, call_sha256
from lumoauth.guard._core.classify import ToolInfo, ToolLabel, classify
from lumoauth.guard._core.decide import REASONS, DecisionConfig, SnapshotView, TaintPolicy, decide
from lumoauth.guard._core.environment import Env
from lumoauth.guard._core.words import mcp_risk
from lumoauth.guard.settings import for_preset
from lumoauth.guard._core import contract
from lumoauth.capabilities import any_capability_covers, capability_covers, normalize_capability

VECTORS = Path(__file__).parent / "vectors"


def vectors(name: str) -> dict:
    return json.loads((VECTORS / f"{name}.json").read_text(encoding="utf-8"))


def vector_env(os_name: str = "posix") -> Env:
    data = vectors("environment")
    windows = os_name == "windows"
    if windows:
        data = data["windows"]
    sdk = data["sdk"]
    return Env(home=data["home"], lumoauth_home=sdk["lumoauthHome"], cwd=sdk["cwd"],
               package_dirs=tuple(sdk["packageDirs"]), resolve_symlinks=False,
               windows=windows, case_insensitive=windows)


def arguments_of(case: dict) -> dict:
    """The arguments of a case; ``fill`` states a list that would be long in the file."""
    fill = case.get("fill")
    return case["args"] if fill is None else {fill["argument"]: [fill["value"]] * fill["count"], **case["args"]}


def tool_of(case: dict) -> ToolInfo:
    return ToolInfo(case["tool"], case.get("description", ""), case.get("annotations") or {},
                    ToolLabel.from_mapping(case.get("label")), case.get("server"))


_DEFAULTS = {"ingestsUntrusted": False, "persistsInstructions": False, "egress": False, "publicResult": False,
             "paths": [], "command": None, "server": None, "mcpTool": None}
_CLASSIFY = [c for c in vectors("classify")["cases"] if c["host"] == "sdk"]


@pytest.mark.parametrize("case", _CLASSIFY, ids=lambda c: f"{c['tool']}-{c.get('server', '')}-{len(json.dumps(c))}")
def test_classify(case):
    got = classify(tool_of(case), arguments_of(case), vector_env(case.get("os", "posix"))).as_dict()
    for key, value in {**_DEFAULTS, **case["expected"]}.items():
        assert got[key] == value, (key, got)
    assert got["tool"] == case["tool"]


def test_classify_vectors_cover_the_sdk_host():
    assert len(_CLASSIFY) >= 50


_HARD = [c for c in vectors("hard-rules")["cases"] if c["host"] == "sdk"]


@pytest.mark.parametrize("case", _HARD, ids=lambda c: c["id"])
def test_hard_rules(case):
    env, args = vector_env(case.get("os", "posix")), arguments_of(case)
    cls = classify(tool_of(case), args, env)
    result = hard_rules.evaluate(cls, args, env, tainted=case.get("tainted", False))
    assert result.rule == case["expected"]["rule"], result
    if case["expected"]["rule"] is not None:
        assert result.cls == case["expected"]["class"], result


def test_hard_rule_vectors_cover_the_sdk_host():
    assert len(_HARD) >= 40


def _config(raw: dict) -> DecisionConfig:
    taint = raw.get("taint", {"enabled": True, "windowSeconds": 1800, "escalate": ["external"]})
    return DecisionConfig(
        approvals=raw.get("approvals", "auto"),
        on_ungranted=raw.get("onUngranted", "ask"),
        refresh_seconds=raw.get("refreshSeconds", 60),
        offline_grace_seconds=raw.get("offlineGraceSeconds", 300),
        taint=TaintPolicy(taint["enabled"], taint["windowSeconds"], tuple(taint["escalate"])),
        block_ungranted=tuple(raw.get("blockUngranted", ())),
    )


def _decide(case: dict):
    cls = case["classification"]
    state = case.get("state", {})
    snapshot = case.get("snapshot", {})
    view = None if snapshot is None else SnapshotView(
        tuple(snapshot.get("capabilities", [])), snapshot.get("status", "active"), snapshot.get("ageSeconds", 10))
    return decide(
        capability=cls["capability"], risk=cls["risk"], tier_capability=cls.get("tierCapability"),
        egress=cls.get("egress", False), persists_instructions=cls.get("persistsInstructions", False),
        hard_rule=case.get("hardRule"), locked=state.get("locked", False), set_up=state.get("setUp", True),
        snapshot=view, tainted=case.get("tainted", False), holds_private_data=case.get("holdsPrivateData", False),
        config=_config(case.get("config", {})),
    )


_DECIDE = vectors("decide")
_SDK = vectors("sdk-guard")


@pytest.mark.parametrize("case", _DECIDE["cases"] + _SDK["decide"], ids=lambda c: c["id"])
def test_decide(case):
    decision = _decide(case)
    assert (decision.outcome, decision.reason) == (case["expected"]["outcome"], case["expected"]["reason"])


def test_decide_runs_the_host_neutral_cases_and_the_sdk_cases():
    assert len(_DECIDE["cases"]) >= 37 and len(_SDK["decide"]) >= 19


def test_reason_texts_are_the_texts_of_the_contract():
    assert REASONS == _DECIDE["reasons"]
    assert SDK_REASONS == _SDK["reasons"]
    assert RECEIPT_DECISIONS == _SDK["receiptDecisions"]


@pytest.mark.parametrize("case", _SDK["budget"], ids=lambda c: c["id"])
def test_budget(case):
    reason = check_run(limits_from_policy(case["policy"]), case["stepsRun"], case["elapsedSeconds"])
    assert reason == case["expected"]["reason"]


@pytest.mark.parametrize("case", _SDK["approvalLimits"], ids=lambda c: c["id"])
def test_approval_limits(case):
    limits = contract.sdk_catalog()["approvalLimits"]
    meter = ApprovalMeter(ApprovalLimits(limits["perMinute"], limits["lockAfterRefusals"], limits["lockSeconds"]))
    got = []
    for event in case["events"]:
        if event["event"] == "request":
            reason = meter.check(event["at"])
            got.append(reason)
            if reason is None:
                meter.requested(event["at"])
        else:
            meter.answered(event["event"] == "approved", event["at"])
    assert got == case["expected"]["requests"]


@pytest.mark.parametrize("case", _SDK["binding"], ids=lambda c: c["id"])
def test_approval_binding(case):
    def digest(call):
        text = call["arguments_json"]
        return call_sha256(call["name"], None if text is None else json.loads(text))

    approved = digest(case["approved"])
    assert approved == case["expected"]["approved_sha256"]
    assert (approved == digest(case["resumed"])) is case["expected"]["same"]


@pytest.mark.parametrize("case", _SDK["presets"], ids=lambda c: c["id"])
def test_presets(case):
    from lumoauth.guard.setup import enrollment_capabilities

    expected = case["expected"]
    assert enrollment_capabilities(case["preset"]) == [
        {"scope": c["name"], "label": c["description"], "risk": c["risk"], "checked": c["checked"]}
        for c in expected["capabilities"]
    ]
    settings = for_preset(case["preset"])
    assert list(settings.block_ungranted) == expected["blockUngranted"]
    # The effect on an own tool of each tier right after set-up: only the ticked tiers are granted.
    granted = [c["name"] for c in expected["capabilities"] if c["checked"]]
    for risk, effect in expected["effects"].items():
        decision = decide(capability="tool:example", risk=risk, tier_capability=f"tier:{risk}",
                          snapshot=SnapshotView(tuple(granted), "active", 1.0), config=settings.decision_config())
        got = {"allow": "allow", "approve": "ask", "block": "block"}[decision.outcome]
        assert got == effect, (risk, decision)


@pytest.mark.parametrize("case", vectors("call-digest")["cases"], ids=lambda c: c["description"][:60])
def test_call_digest(case):
    arguments = None if case["arguments_json"] is None else json.loads(case["arguments_json"])
    assert call_canonical(case["name"], arguments) == case["canonical"]
    assert call_sha256(case["name"], arguments) == case["call_sha256"]


def test_call_digest_is_the_digest_of_the_sdk():
    """The Guard and ``lumoauth.call_digest`` give one digest for one call."""
    lumoauth = pytest.importorskip("lumoauth")
    sdk_digest = getattr(lumoauth, "call_digest", None)
    if sdk_digest is None:
        pytest.skip("this SDK has no call_digest")
    for case in vectors("call-digest")["cases"]:
        arguments = None if case["arguments_json"] is None else json.loads(case["arguments_json"])
        assert sdk_digest(case["name"], arguments) == call_sha256(case["name"], arguments), case["description"]


@pytest.mark.parametrize("case", _SDK["names"], ids=lambda c: c["id"])
def test_names_that_lumoauth_can_authorize(case):
    from lumoauth.guard._core.classify import name_problem

    problem = name_problem(case["name"], case["server"])
    assert (problem is None) == case["expected"]["valid"], problem


@pytest.mark.parametrize("case", vectors("mcp-risk")["cases"], ids=lambda c: f"{c['server']}-{c['tool']}")
def test_mcp_risk(case):
    assert mcp_risk(case["server"], case["tool"]) == (case["risk"], case["ingestsUntrusted"])


_TEXT = vectors("approval-text")


@pytest.mark.parametrize("case", _TEXT["cases"], ids=lambda c: c["id"])
def test_approval_text(case):
    c = case["classification"]
    text = approval_text.build(
        tool=c["tool"], capability=c["capability"], risk=c["risk"], why=case["why"], args=case["args"],
        server=c.get("server"), mcp_tool=c.get("mcpTool"), command=c.get("command"),
        declared=case.get("declared", ()), hard_rule=case.get("hardRule") == "approve",
    )
    expected = case["expected"]
    assert text.title == expected["title"]
    assert text.description == expected["description"]
    assert text.impact == expected["impact"]
    assert text.severity == expected["severity"]


def test_capability_vectors():
    data = vectors("agent-capabilities")
    for case in data["normalize"]:
        assert normalize_capability(case["input"]) == case["expected"], case
    for case in data["covers"]:
        assert capability_covers(case["capability"], case["action"]) is case["expected"], case
    for case in data["any_covers"]:
        assert any_capability_covers(case["capabilities"], case["action"]) is case["expected"], case


def test_receipt_digest_of_arguments_without_a_json_form():
    import hashlib

    unserializable = hashlib.sha256(b'"[unserializable]"').hexdigest()
    assert arguments_sha256({"a": object()}) == unserializable
    assert arguments_sha256({}) == arguments_sha256(None) == hashlib.sha256(b"{}").hexdigest()


def test_tier_list_is_the_normative_list():
    tiers = contract.capabilities_catalog()["tiers"]
    assert tuple(tiers) == contract.RISKS
    assert contract.tier_meaning("read") == "Reads data. Changes nothing."
    assert list(contract.capabilities_catalog()["effects"]) == ["allow", "ask", "block"]
