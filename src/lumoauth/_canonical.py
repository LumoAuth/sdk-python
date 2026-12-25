"""Canonical JSON (RFC 8785) and the digest of one exact call.

This module is the SDK's one implementation of the JSON Canonicalization
Scheme. Two digests use it:

- :func:`call_digest`: the ``call_sha256`` that binds an approval or a JIT
  grant to one call (``sdk-contract/vectors/call-digest.json``).
- :func:`lumoauth.receipts.arguments_sha256`: the digest of a tool call's
  arguments in a receipt.

The text has no white space. Object members are sorted by their names as
UTF-16 code units. Strings and numbers are written as ECMAScript's
``JSON.stringify`` writes them.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any, Dict, Optional, Union

from lumoauth.errors import LumoAuthValidationError

__all__ = ["NoJsonForm", "call_canonical", "call_digest", "canonical_json"]

_SURROGATE = re.compile("[\ud800-\udfff]")
_MAX_SAFE_INTEGER = 2**53
_MAX_DEPTH = 200
_DIGEST = re.compile(r"[0-9a-f]{64}")


class NoJsonForm(ValueError):
    """A value without a canonical JSON form: a cycle, a number that is not finite, an object."""


def _string(value: str) -> str:
    if _SURROGATE.search(value):
        raise NoJsonForm("a string with a lone surrogate has no UTF-8 form")
    # json.dumps writes the short escapes and \u00xx in lower case, as JSON.stringify does.
    return json.dumps(value, ensure_ascii=False)


def _number(value: Union[int, float]) -> str:
    """A finite number as ECMAScript's ``Number.prototype.toString`` writes it."""
    if isinstance(value, int):
        if -_MAX_SAFE_INTEGER <= value <= _MAX_SAFE_INTEGER:
            return str(value)
        try:
            value = float(value)
        except OverflowError as exc:
            raise NoJsonForm("a whole number that is too large") from exc
    if not math.isfinite(value):
        raise NoJsonForm("a number that is not finite")
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    # repr() gives the shortest digits that read back as the same number.
    mantissa, _, exponent = repr(abs(value)).lower().partition("e")
    whole, _, fraction = mantissa.partition(".")
    digits = (whole + fraction).lstrip("0")
    # The number is 0.<digits> * 10 ** point.
    point = len(whole) + int(exponent or 0) - (len(whole + fraction) - len(digits))
    digits = digits.rstrip("0") or "0"
    count = len(digits)
    if count <= point <= 21:
        return sign + digits + "0" * (point - count)
    if 0 < point <= 21:
        return sign + digits[:point] + "." + digits[point:]
    if -6 < point <= 0:
        return sign + "0." + "0" * -point + digits
    power = point - 1
    head = digits if count == 1 else digits[0] + "." + digits[1:]
    return f"{sign}{head}e{'+' if power >= 0 else '-'}{abs(power)}"


def _canonical(value: Any, open_containers: set, depth: int) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, (int, float)):
        return _number(value)
    if not isinstance(value, (dict, list, tuple)) or depth > _MAX_DEPTH:
        raise NoJsonForm("a value without a JSON form")
    if id(value) in open_containers:
        raise NoJsonForm("a cycle")
    open_containers.add(id(value))
    try:
        if isinstance(value, dict):
            if any(not isinstance(key, str) for key in value):
                raise NoJsonForm("an object key that is not a string")
            # JavaScript sorts strings by UTF-16 code unit.
            keys = sorted(value, key=lambda key: key.encode("utf-16-be", "surrogatepass"))
            members = (f"{_string(key)}:{_canonical(value[key], open_containers, depth + 1)}" for key in keys)
            return "{" + ",".join(members) + "}"
        return "[" + ",".join(_canonical(item, open_containers, depth + 1) for item in value) + "]"
    finally:
        open_containers.discard(id(value))


def canonical_json(value: Any) -> str:
    """The RFC 8785 text of *value*.

    Raises:
        NoJsonForm: The value has no canonical form (a cycle, a number that
            is not finite, a key that is not a string, an object of another
            type, a string with a lone surrogate).
    """
    try:
        return _canonical(value, set(), 0)
    except RecursionError as exc:
        raise NoJsonForm("a value that is nested too deeply") from exc


def call_canonical(name: str, arguments: Optional[Dict[str, Any]] = None) -> str:
    """The canonical text of one call: ``{"arguments": A, "name": N}``.

    Raises:
        LumoAuthValidationError: As :func:`call_digest`.
    """
    if not isinstance(name, str):
        raise LumoAuthValidationError("The name of a call must be a string.")
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise LumoAuthValidationError(
            "The arguments of a call must be a dict (a JSON object). Use None or {} for a call without arguments."
        )
    try:
        return canonical_json({"arguments": arguments, "name": name})
    except NoJsonForm as exc:
        # The reason names a kind of value. It never repeats an argument.
        raise LumoAuthValidationError(
            f"The call has no canonical JSON form ({exc}), so it has no digest. "
            "Use strings, finite numbers, booleans, None, lists and dicts with string keys."
        ) from None


def digest_of_call(call: Any, *, max_name_length: Optional[int] = None) -> "tuple[str, str]":
    """Check a ``call`` option and return ``(name, digest)``.

    A ``call`` is a dict with ``name`` (a string) and ``arguments`` (a dict,
    or absent for a call without arguments). An error never repeats a value
    of the call.
    """
    if not isinstance(call, dict) or any(key not in ("name", "arguments") for key in call):
        raise LumoAuthValidationError(
            'call must be a dict with the keys "name" and "arguments", such as '
            '{"name": "send_email", "arguments": {"to": "ada@example.com"}}.'
        )
    name = call.get("name")
    if not isinstance(name, str) or not name:
        raise LumoAuthValidationError('call["name"] must be the name of the tool or action, a string that is not empty.')
    if max_name_length is not None and len(name) > max_name_length:
        raise LumoAuthValidationError(f'call["name"] must have at most {max_name_length} characters.')
    arguments = call.get("arguments")
    if arguments is not None and not isinstance(arguments, dict):
        raise LumoAuthValidationError(
            'call["arguments"] must be a dict (a JSON object). Parse a JSON string first, with json.loads().'
        )
    return name, call_digest(name, arguments)


def is_call_digest(value: Any) -> bool:
    """``True`` for 64 lower-case hexadecimal characters."""
    return isinstance(value, str) and _DIGEST.fullmatch(value) is not None


def call_digest(name: str, arguments: Optional[Dict[str, Any]] = None) -> str:
    """The digest of one exact call (``call_sha256``), as LumoAuth computes it.

    The digest is the lower-case hex SHA-256 of the RFC 8785 text of
    ``{"arguments": arguments, "name": name}``. The order of the keys does
    not change it. A changed name or a changed argument gives another
    digest::

        from lumoauth import call_digest

        digest = call_digest("create_refund", {"order_id": "order_8841", "amount": "50.00", "currency": "USD"})
        # cdb69efee075576200f287e74c491964f528c8adb20ba9aaaad28df9db5d4652

    LumoAuth never receives the arguments, only the digest. An approval or
    a JIT grant that holds the digest is redeemable for that call only.

    Args:
        name: The name of the tool or action, exactly as the code that runs
            the call receives it. It is not trimmed and its case is kept.
        arguments: The arguments as a dict. ``None`` counts as ``{}``.
            Numbers are IEEE 754 doubles: write an amount of money, and a
            whole number above 2**53 - 1, as a string.

    Raises:
        LumoAuthValidationError: The name is not a string, the arguments are
            not a dict, or a value has no JSON form (``nan``, an infinity, a
            key that is not a string, an object of another type, a cycle).
    """
    return hashlib.sha256(call_canonical(name, arguments).encode("utf-8")).hexdigest()
