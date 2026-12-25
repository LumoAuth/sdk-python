"""The Guard's settings (SPEC §3.1, §11.2) and the file that holds them.

The settings file is ``<profile>.guard.json`` next to the stored enrollment
``<profile>.json``. Values given in code replace the values of the file.
An unknown key is ignored. A value that is out of range falls back to the
default, and :attr:`GuardSettings.issues` names it.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, replace
from typing import Any, Dict, List, Mapping, Optional, Tuple

from ._core import contract
from ._core.decide import DecisionConfig, TaintPolicy

SETTINGS_VERSION = 1
APPROVAL_CHANNELS = ("auto", "lumoauth", "host", "off")
_ESCALATE = contract.RISKS + ("egress",)

#: The camelCase keys of the file, and the member that each one sets.
_KEYS = {
    "preset": "preset",
    "approvals": "approvals",
    "onUngranted": "on_ungranted",
    "blockUngranted": "block_ungranted",
    "refreshSeconds": "refresh_seconds",
    "offlineGraceSeconds": "offline_grace_seconds",
    "receipts": "receipts",
    "reportUsage": "report_usage",
    "rememberApprovals": "remember_approvals",
    "approvalDetails": "approval_details",
    "approvalTimeoutSeconds": "approval_timeout_seconds",
    "extraProtectedPaths": "extra_protected_paths",
}


@dataclass(frozen=True)
class GuardSettings:
    """Every setting of the Guard. The defaults are the defaults of the contract."""

    preset: str = field(default_factory=contract.default_preset)
    #: Where a person approves: ``auto``, ``lumoauth``, ``host`` or ``off``.
    approvals: str = "auto"
    #: ``ask`` or ``block``: what happens to a call whose capability is not granted.
    on_ungranted: str = "ask"
    #: Risk tiers that are blocked, not asked, while their capability is not granted.
    block_ungranted: Tuple[str, ...] = ()
    taint: TaintPolicy = field(default_factory=TaintPolicy)
    #: How often the snapshot is read again, 30 to 600 seconds. This is the delay of the kill switch.
    refresh_seconds: int = 60
    #: How long a snapshot may be used while LumoAuth cannot be reached, 0 to 3600 seconds.
    offline_grace_seconds: int = 300
    #: Send one receipt for each decision. Off unless the owner said yes.
    receipts: bool = False
    #: Send model token counts. Off unless the owner said yes.
    report_usage: bool = False
    remember_approvals: bool = True
    #: ``arguments`` or ``none``: what a LumoAuth approval request carries.
    approval_details: str = "arguments"
    #: How long a person may answer, 60 to 600 seconds.
    approval_timeout_seconds: int = 120
    extra_protected_paths: Tuple[str, ...] = ()
    #: What was wrong in the file or in the values given in code.
    issues: Tuple[str, ...] = field(default=(), compare=False)

    def decision_config(self) -> DecisionConfig:
        return DecisionConfig(
            approvals=self.approvals,
            on_ungranted=self.on_ungranted,
            refresh_seconds=self.refresh_seconds,
            offline_grace_seconds=self.offline_grace_seconds,
            taint=self.taint,
            block_ungranted=self.block_ungranted,
        )

    def to_json(self) -> Dict[str, Any]:
        return {
            "version": SETTINGS_VERSION,
            "preset": self.preset,
            "approvals": self.approvals,
            "onUngranted": self.on_ungranted,
            "blockUngranted": list(self.block_ungranted),
            "taint": {
                "enabled": self.taint.enabled,
                "windowSeconds": self.taint.window_seconds,
                "escalate": list(self.taint.escalate),
            },
            "refreshSeconds": self.refresh_seconds,
            "offlineGraceSeconds": self.offline_grace_seconds,
            "receipts": self.receipts,
            "reportUsage": self.report_usage,
            "rememberApprovals": self.remember_approvals,
            "approvalDetails": self.approval_details,
            "approvalTimeoutSeconds": self.approval_timeout_seconds,
            "extraProtectedPaths": list(self.extra_protected_paths),
        }

    def with_values(self, **values: Any) -> "GuardSettings":
        """A copy with these members replaced (snake_case names), checked like the file."""
        raw = {camel: values[snake] for camel, snake in _KEYS.items() if snake in values}
        if "taint" in values:
            taint = values["taint"]
            raw["taint"] = taint if isinstance(taint, Mapping) else {
                "enabled": taint.enabled, "windowSeconds": taint.window_seconds, "escalate": list(taint.escalate)}
        unknown = sorted(set(values) - set(_KEYS.values()) - {"taint"})
        if unknown:
            raise TypeError(f"unknown Guard setting: {', '.join(unknown)}")
        return parse_settings(raw, base=self)


def for_preset(name: str) -> GuardSettings:
    """The settings that setup stores for a preset (SPEC §11.5)."""
    preset = contract.preset(name)
    return GuardSettings(preset=name, block_ungranted=tuple(preset["block"]))


def _risk_list(value: Any, allowed: Tuple[str, ...]) -> Optional[Tuple[str, ...]]:
    if not isinstance(value, (list, tuple)) or any(item not in allowed for item in value):
        return None
    return tuple(dict.fromkeys(value))


def _whole(value: Any, low: int, high: int) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        return None
    return value


def parse_settings(raw: Any, base: Optional[GuardSettings] = None) -> GuardSettings:
    """Settings from the content of the file. Never raises for a bad value."""
    base = base if base is not None else for_preset(contract.default_preset())
    if not isinstance(raw, Mapping):
        return replace(base, issues=base.issues + ("the settings are not a JSON object",))
    values: Dict[str, Any] = {}
    issues: List[str] = list(base.issues)

    def take(key: str, parsed: Any) -> None:
        if parsed is None:
            issues.append(f"{key} has a value that is not valid; the default is used")
        else:
            values[_KEYS[key]] = parsed

    if "preset" in raw:
        name = raw["preset"]
        known = isinstance(name, str) and name in contract.presets()["presets"]
        take("preset", name if known else None)
        if known and "blockUngranted" not in raw and base.preset != name:
            values["block_ungranted"] = tuple(contract.preset(name)["block"])
    if "approvals" in raw:
        take("approvals", raw["approvals"] if raw["approvals"] in APPROVAL_CHANNELS else None)
    if "onUngranted" in raw:
        take("onUngranted", raw["onUngranted"] if raw["onUngranted"] in ("ask", "block") else None)
    if "blockUngranted" in raw:
        take("blockUngranted", _risk_list(raw["blockUngranted"], contract.RISKS))
    if "refreshSeconds" in raw:
        take("refreshSeconds", _whole(raw["refreshSeconds"], 30, 600))
    if "offlineGraceSeconds" in raw:
        take("offlineGraceSeconds", _whole(raw["offlineGraceSeconds"], 0, 3600))
    if "approvalTimeoutSeconds" in raw:
        take("approvalTimeoutSeconds", _whole(raw["approvalTimeoutSeconds"], 60, 600))
    for key in ("receipts", "reportUsage", "rememberApprovals"):
        if key in raw:
            take(key, raw[key] if isinstance(raw[key], bool) else None)
    if "approvalDetails" in raw:
        take("approvalDetails", raw["approvalDetails"] if raw["approvalDetails"] in ("arguments", "none") else None)
    if "extraProtectedPaths" in raw:
        paths = raw["extraProtectedPaths"]
        valid = isinstance(paths, (list, tuple)) and all(isinstance(p, str) and p for p in paths)
        take("extraProtectedPaths", tuple(paths) if valid else None)
    if "taint" in raw:
        taint = raw["taint"]
        parsed: Optional[TaintPolicy] = None
        if isinstance(taint, Mapping):
            enabled = taint.get("enabled", True)
            window = _whole(taint.get("windowSeconds", 1800), 60, 86400)
            escalate = _risk_list(taint.get("escalate", ["external"]), _ESCALATE)
            if isinstance(enabled, bool) and window is not None and escalate is not None:
                parsed = TaintPolicy(enabled, window, escalate)
        if parsed is None:
            issues.append("taint has a value that is not valid; the default is used")
        else:
            values["taint"] = parsed
    return replace(base, issues=tuple(issues), **values)


# ── The file ────────────────────────────────────────────────────────────────

def settings_path(enrollment_json_path: str) -> str:
    """``<profile>.guard.json`` next to ``<profile>.json``."""
    stem = enrollment_json_path[:-5] if enrollment_json_path.endswith(".json") else enrollment_json_path
    return stem + ".guard.json"


def lock_path(enrollment_json_path: str) -> str:
    """``<profile>.guard.lock``: while this file exists, every call is blocked (SPEC §6.1 step 1)."""
    stem = enrollment_json_path[:-5] if enrollment_json_path.endswith(".json") else enrollment_json_path
    return stem + ".guard.lock"


def seals_path(enrollment_json_path: str) -> str:
    """``<profile>.guard.seals``: one empty file for each sealed approval that was used (SPEC §11.7)."""
    stem = enrollment_json_path[:-5] if enrollment_json_path.endswith(".json") else enrollment_json_path
    return stem + ".guard.seals"


def load_settings(path: str) -> GuardSettings:
    """The settings of the file, or the defaults when there is no file."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
    except FileNotFoundError:
        return for_preset(contract.default_preset())
    except (OSError, ValueError) as exc:
        base = for_preset(contract.default_preset())
        return replace(base, issues=(f"{path} cannot be read ({exc.__class__.__name__}); the defaults are used",))
    name = raw.get("preset") if isinstance(raw, Mapping) else None
    base = for_preset(name) if isinstance(name, str) and name in contract.presets()["presets"] else None
    return parse_settings(raw, base=base)


def save_settings(path: str, settings: GuardSettings) -> None:
    """Write the file for this user only (mode 0600), through a temporary file."""
    text = json.dumps(settings.to_json(), indent=2) + "\n"
    temporary = f"{path}.{os.getpid()}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
