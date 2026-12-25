"""The LumoAuth Guard contract data that this package carries (catalog files).

The files under ``lumoauth/guard/contract/`` are a byte-for-byte copy of the
``agent-guard`` repository (``scripts/sync_guard_contract.py`` makes the copy
and checks it). They are read once and cached. The test vectors are copied to
``tests/guard/vectors``: they hold hostile example commands, so they stay out
of the installed package.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

PACKAGE_DIR = Path(__file__).resolve().parent.parent
CONTRACT_DIR = PACKAGE_DIR / "contract"

#: The host name of this Guard in the contract (SPEC §11).
HOST = "sdk"
#: The six risk tiers, in the order of the contract (SPEC §4.2).
RISKS = ("read", "write", "execute", "external", "destructive", "admin")


@lru_cache(maxsize=None)
def load(relative: str) -> Any:
    """Parse one JSON file of the contract, for example ``catalog/sdk.json``."""
    return json.loads((CONTRACT_DIR / relative).read_text(encoding="utf-8"))


def sdk_catalog() -> dict:
    return load("catalog/sdk.json")


def capabilities_catalog() -> dict:
    return load("catalog/capabilities.json")


def mcp_verbs() -> dict:
    return load("catalog/mcp-verbs.json")


def presets() -> dict:
    return load("catalog/presets.json")


def tier_capability(risk: str) -> str:
    """The tier capability of a risk tier: ``tier:read`` (SPEC §11.3)."""
    return f"{sdk_catalog()['tierCapabilityPrefix']}:{risk}"


def tier_meaning(risk: str) -> str:
    """The normative sentence for a tier (SPEC §4.2)."""
    return capabilities_catalog()["tiers"][risk]["meaning"]


def preset(name: str) -> dict:
    """The ``sdk`` part of a preset: ``label``, ``allow`` and ``block``."""
    data = presets()
    entry = data["presets"].get(name)
    if entry is None:
        raise KeyError(name)
    return entry["sdk"]


def default_preset() -> str:
    return presets()["sdkDefault"]
