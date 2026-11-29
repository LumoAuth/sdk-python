"""RFC 9396 ``authorization_details`` (Rich Authorization Requests).

A user authorization can ask for more than scopes: a list of objects, each
with a ``type`` (and, by the type's own rules, ``actions``, ``locations``,
``identifier``, amounts, ...). The SDK checks only the shape, a non-empty list
of objects with a non-empty string ``type``; LumoAuth checks the types and
their members. Unknown members are kept as they are.

The authorization calls of ``client.auth`` (``authorization_url``,
``push_authorization_request``, ``device_authorization``,
``backchannel_authorize``, ``create_request_object``) and the FastAPI router
take ``authorization_details=`` as a list (or as its JSON text). The SDK sends
it as one compact JSON value in query and form parameters, and as a JSON
array claim inside a request object.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Sequence, Tuple, Union

from lumoauth.errors import LumoAuthValidationError

__all__ = ["AuthorizationDetails", "check_authorization_details", "authorization_details_param", "granted_authorization_details"]

#: What ``authorization_details=`` takes: a list of objects, or its JSON text.
AuthorizationDetails = Union[str, Sequence[Dict[str, Any]]]


def check_authorization_details(value: Any, *, allow_empty: bool = False) -> List[Dict[str, Any]]:
    """The details as a list of dicts, after the shape check.

    ``allow_empty`` accepts ``[]``: in a token request it asks for none of the
    granted details (an authorization request with ``[]`` asks for nothing,
    so it is refused there).

    Raises:
        LumoAuthValidationError: Not a non-empty list of objects with a
            non-empty string ``type`` (JSON text is parsed first).
    """
    if isinstance(value, (bytes, bytearray)):
        value = value.decode("utf-8")
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError as exc:
            raise LumoAuthValidationError("authorization_details is not valid JSON") from exc
    if isinstance(value, dict) or not isinstance(value, (list, tuple)) or (not value and not allow_empty):
        raise LumoAuthValidationError("authorization_details must be a non-empty list of objects")
    details: List[Dict[str, Any]] = []
    for index, entry in enumerate(value):
        if not isinstance(entry, dict):
            raise LumoAuthValidationError(f"authorization_details[{index}] is not an object")
        kind = entry.get("type")
        if not isinstance(kind, str) or not kind.strip():
            raise LumoAuthValidationError(f"authorization_details[{index}] has no type")
        details.append(dict(entry))
    return details


def authorization_details_param(value: Any, *, allow_empty: bool = False) -> str:
    """The details as the compact JSON text of a query or form parameter."""
    return json.dumps(check_authorization_details(value, allow_empty=allow_empty), separators=(",", ":"))


def granted_authorization_details(value: Any) -> Tuple[Dict[str, Any], ...]:
    """The objects with a string ``type`` of a token, introspection or claim value.

    Used for what LumoAuth answered: nothing is refused, entries without a
    ``type`` are left out, and the other members are kept.
    """
    if not isinstance(value, list):
        return ()
    return tuple(dict(e) for e in value if isinstance(e, dict) and isinstance(e.get("type"), str) and e.get("type"))
