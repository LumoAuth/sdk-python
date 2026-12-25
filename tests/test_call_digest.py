"""``call_digest``: the digest of one exact call (``sdk-contract/vectors/call-digest.json``)."""

from __future__ import annotations

import json
import pathlib

import pytest

from conftest import load_vector
from lumoauth import LumoAuthValidationError, arguments_sha256, call_digest
from lumoauth import _canonical

VECTOR = load_vector("call-digest.json")


def _arguments(case):
    return None if case["arguments_json"] is None else json.loads(case["arguments_json"])


def test_the_vector_has_the_27_cases_of_the_contract():
    assert len(VECTOR["cases"]) == 27


@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda c: c["description"])
def test_call_digest(case):
    arguments = _arguments(case)
    assert _canonical.call_canonical(case["name"], arguments) == case["canonical"]
    assert call_digest(case["name"], arguments) == case["call_sha256"]


def test_a_call_without_arguments():
    assert call_digest("ping") == call_digest("ping", None) == call_digest("ping", {})


def test_the_name_is_not_trimmed_and_its_case_is_kept():
    assert len({call_digest("Ping"), call_digest("ping"), call_digest(" ping"), call_digest("ping ")}) == 4


def test_a_tuple_counts_as_a_list():
    assert call_digest("t", {"to": ("a", "b")}) == call_digest("t", {"to": ["a", "b"]})


def _cycle():
    value = {}
    value["self"] = value
    return value


@pytest.mark.parametrize(
    "name, arguments",
    [
        (None, {}),
        (7, {}),
        (b"send", {}),
        ("send", "{}"),
        ("send", []),
        ("send", [("to", "a")]),
        ("send", {"n": float("nan")}),
        ("send", {"n": float("inf")}),
        ("send", {"n": -float("inf")}),
        ("send", {"n": 10**400}),
        ("send", {1: "a"}),
        ("send", {"when": object()}),
        ("send", {"data": b"bytes"}),
        ("send", {"items": {1, 2}}),
        ("send", {"text": "\ud800"}),
        ("send", {"\udfff": "a"}),
        ("send", _cycle()),
    ],
)
def test_a_call_without_a_json_form_has_no_digest(name, arguments):
    with pytest.raises(LumoAuthValidationError) as caught:
        call_digest(name, arguments)
    # The message names a kind of value and never an argument.
    assert "object at" not in str(caught.value) and "b'bytes'" not in str(caught.value)


def test_an_argument_is_never_in_the_error():
    with pytest.raises(LumoAuthValidationError) as caught:
        call_digest("send", {"secret": "hunter2-value", "n": float("nan")})
    assert "hunter2" not in str(caught.value) and "secret" not in str(caught.value)


def test_deep_nesting_is_refused_and_does_not_crash():
    value = {}
    for _ in range(5000):
        value = {"a": value}
    with pytest.raises(LumoAuthValidationError):
        call_digest("deep", value)


def test_the_receipt_digest_uses_the_same_routine():
    arguments = {"b": [1.0, 1e21, "é"], "a": {"z": None, "y": True}}
    canonical = _canonical.canonical_json(arguments)
    assert canonical == '{"a":{"y":true,"z":null},"b":[1,1e+21,"é"]}'
    import hashlib

    assert arguments_sha256(arguments) == hashlib.sha256(canonical.encode()).hexdigest()


def test_there_is_one_implementation_of_the_call_digest():
    """The receipts module and the Guard core hold no canonical JSON of their own for a call."""
    source = pathlib.Path(_canonical.__file__).parent
    assert "_canonical import" in (source / "receipts.py").read_text()
    guard = source / "guard" / "_core" / "canonical.py"
    if not guard.exists():
        pytest.skip("this checkout has no Guard package")
    from lumoauth.guard._core.canonical import Unserializable, call_sha256

    for case in VECTOR["cases"]:
        assert call_sha256(case["name"], _arguments(case)) == case["call_sha256"]
    assert "from lumoauth._canonical import call_canonical" in guard.read_text()
    with pytest.raises(Unserializable):
        call_sha256("send", {"n": float("nan")})
