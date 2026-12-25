"""JSON text that matches JavaScript's ``JSON.stringify`` (SPEC §7.4, §6.4, §11.7).

``canonical_json`` sorts object keys at every level (by UTF-16 code units,
like ``Array.prototype.sort``), writes no whitespace and formats numbers and
strings the way ``JSON.stringify`` does, so that a receipt's
``arguments_sha256`` is the same in every Guard. ``compact_json`` keeps the
key order as given (used for approval text). ``call_sha256`` is the digest of
one exact call, as LumoAuth computes it (``vectors/call-digest.json``).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

_LONE_SURROGATE = re.compile("[\ud800-\udfff]")
_MAX_SAFE_INT = 2**53
_MAX_DEPTH = 200


def _js_string(value: str) -> str:
    text = json.dumps(value, ensure_ascii=False)
    # A Python str holds a lone surrogate as one code point; JSON.stringify escapes it.
    return _LONE_SURROGATE.sub(lambda m: f"\\u{ord(m.group(0)):04x}", text)


def js_number(value: float | int) -> str:
    """``Number.prototype.toString`` for a finite number (NaN and infinities become ``null``)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if -_MAX_SAFE_INT <= value <= _MAX_SAFE_INT:
            return str(value)
        value = float(value)
    if not math.isfinite(value):
        return "null"
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    digits, point = _shortest_digits(abs(value))
    k = len(digits)
    n = point  # value = 0.digits * 10**n
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + digits
    exponent = n - 1
    mark = "+" if exponent >= 0 else "-"
    mantissa = digits if k == 1 else digits[0] + "." + digits[1:]
    return f"{sign}{mantissa}e{mark}{abs(exponent)}"


def _shortest_digits(value: float) -> tuple[str, int]:
    """Shortest round-trip digits of a positive float and the position of the decimal point."""
    text = repr(value)
    exponent = 0
    if "e" in text or "E" in text:
        mantissa, exp = text.lower().split("e")
        exponent = int(exp)
    else:
        mantissa = text
    if "." in mantissa:
        whole, frac = mantissa.split(".")
    else:
        whole, frac = mantissa, ""
    if frac == "0":
        frac = ""
    raw = whole + frac
    point = len(whole) + exponent
    stripped = raw.lstrip("0")
    point -= len(raw) - len(stripped)
    stripped = stripped.rstrip("0") or "0"
    return stripped, point


class Unserializable(ValueError):
    """A value that has no JSON form (a cycle, a number that is not finite, an object)."""


def _encode(value: Any, sort_keys: bool, depth: int, strict: bool = False) -> str:
    if depth > _MAX_DEPTH:
        raise Unserializable("arguments are nested too deeply")
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        if strict and isinstance(value, float) and not math.isfinite(value):
            raise Unserializable("a number that is not finite has no JSON form")
        return js_number(value)
    if isinstance(value, str):
        if strict and _LONE_SURROGATE.search(value):
            raise Unserializable("a string with a lone surrogate has no canonical form")
        return _js_string(value)
    if isinstance(value, dict):
        if strict and any(not isinstance(k, str) for k in value):
            raise Unserializable("an object key that is not a string")
        if strict and any(_LONE_SURROGATE.search(k) for k in value):
            raise Unserializable("an object key with a lone surrogate has no canonical form")
        items = [(str(k), v) for k, v in value.items()]
        if sort_keys:
            items.sort(key=lambda kv: kv[0].encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(f"{_js_string(k)}:{_encode(v, sort_keys, depth + 1, strict)}" for k, v in items) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_encode(v, sort_keys, depth + 1, strict) for v in value) + "]"
    if strict:
        raise Unserializable(f"a value of type {type(value).__name__} has no JSON form")
    return _js_string(str(value))


def canonical_json(value: Any, *, strict: bool = False) -> str:
    """Keys sorted at every level, no whitespace, ``JSON.stringify`` number and string forms.

    With ``strict``, a value without a JSON form raises :class:`Unserializable`.
    """
    try:
        return _encode(value, True, 0, strict)
    except RecursionError as exc:  # a cycle
        raise Unserializable("arguments contain a cycle") from exc


def compact_json(value: Any) -> str:
    """``JSON.stringify(value)``: key order as given, no whitespace."""
    try:
        return _encode(value, False, 0)
    except RecursionError as exc:
        raise Unserializable("arguments contain a cycle") from exc


def arguments_sha256(arguments: Any) -> str:
    """Hex SHA-256 of the canonical JSON of a tool call's arguments (a receipt's digest).

    Absent arguments count as ``{}``. Arguments without a JSON form give the
    digest of the text ``"[unserializable]"`` (sdk-contract
    ``tool-call-receipts.json``).
    """
    try:
        text = canonical_json({} if arguments is None else arguments, strict=True)
    except Unserializable:
        text = '"[unserializable]"'
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def call_canonical(name: str, arguments: Any) -> str:
    """The RFC 8785 text of ``{"arguments": A, "name": N}`` for one call.

    The SDK has one implementation of the call digest, ``lumoauth.call_digest``
    (``lumoauth/_canonical.py``). This function and :func:`call_sha256` use it.
    """
    from lumoauth._canonical import call_canonical as sdk_call_canonical

    try:
        return sdk_call_canonical(name, arguments)
    except ValueError as exc:  # LumoAuthValidationError is a ValueError
        raise Unserializable(str(exc)) from None


def call_sha256(name: str, arguments: Any) -> str:
    """The digest of one exact call: lower-case hex SHA-256 of :func:`call_canonical`.

    This is the value that binds an approval to a call (SPEC §11.7) and that
    LumoAuth's redemption takes. Arguments without a JSON form raise
    :class:`Unserializable`: such a call cannot be bound, so it cannot be approved.
    """
    return hashlib.sha256(call_canonical(name, arguments).encode("utf-8")).hexdigest()
