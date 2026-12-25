"""MCP tool names against sdk-contract/vectors/tool-names.json."""

import json
from pathlib import Path

import pytest

from lumoauth import LumoAuthValidationError
from lumoauth.resources.mcp import validate_tool_name

VECTOR = json.loads(
    (Path(__file__).resolve().parents[2] / "sdk-contract" / "vectors" / "tool-names.json").read_text(encoding="utf-8")
)


@pytest.mark.parametrize("case", VECTOR["authorization_cases"], ids=lambda c: c.get("why") or c["tool"][:20] or "empty")
def test_tool_name_of_an_authorization_check(case):
    if case["valid"]:
        validate_tool_name(case["tool"])
    else:
        with pytest.raises(LumoAuthValidationError):
            validate_tool_name(case["tool"])


def test_the_limit_is_counted_in_bytes():
    limit = next(entry for entry in VECTOR["limits"] if entry["place"].startswith("MCP tool authorization"))
    assert limit["max"] == 80 and limit["counted_in"].startswith("bytes")
    validate_tool_name("a" * 80)
    with pytest.raises(LumoAuthValidationError, match="bytes"):
        validate_tool_name("ä" * 41)
