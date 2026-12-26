"""The check of a credential before it becomes a header or a form member."""

from __future__ import annotations

import re
from typing import Any, Optional, Type

from lumoauth.errors import LumoAuthConfigError, LumoAuthError, LumoAuthValidationError

__all__ = ["checked_client_secret", "checked_secret", "require_token"]

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_PRINTABLE = re.compile(r"[\x20-\x7e]+")


def checked_secret(value: Any, name: str, error: Type[LumoAuthError] = LumoAuthConfigError) -> Optional[str]:
    """*value* when it can be sent as a credential, and ``None`` when it is ``None``.

    An empty value is an error and not "no credential": the caller named one.
    The message holds the name of the option and never the value.
    """
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise error(f"{name} is empty or not a string. Leave it out when there is none.")
    if _PRINTABLE.fullmatch(value) is None:
        raise error(
            f"{name} holds a line break, another control character or a character outside ASCII. "
            "Check how the value was read, for example a line break at the end of a file."
        )
    return value


def checked_client_secret(value: Optional[str]) -> Optional[str]:
    """A client secret, or ``None`` for ``None`` and an empty string (a client without a secret).

    It is encoded before it is sent, so it can hold characters outside
    ASCII. A control character comes from the way the value was read.
    """
    if not value:
        return None
    if not isinstance(value, str) or _CONTROL.search(value):
        raise LumoAuthConfigError(
            "client_secret is not a string, or holds a line break or another control character. "
            "Check how the value was read, for example a line break at the end of a file."
        )
    return value


def require_token(value: Any, name: str) -> str:
    """A token that the caller passed to one call; raises for ``None`` as well."""
    token = checked_secret(value, name, LumoAuthValidationError)
    if token is None:
        raise LumoAuthValidationError(f"{name} is required")
    return token
