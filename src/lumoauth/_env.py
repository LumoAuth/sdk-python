"""The environment names that the SDK reads (``sdk-contract/env.json``).

Every value has one standard name that starts with ``LUMOAUTH_``. A name that
an earlier release read stays readable: the SDK reads it only when the
standard name is unset or empty. Documentation and error messages show the
standard names only.
"""

from __future__ import annotations

import logging
import os
from typing import Dict, Mapping, Optional, Set, Tuple

__all__ = ["env", "env_flag", "LEGACY_NAMES"]

logger = logging.getLogger("lumoauth.env")

#: The pairs of names that this process has warned about.
_conflicts_logged: Set[Tuple[str, str]] = set()

#: Standard name -> the earlier names, in the order in which they are read.
LEGACY_NAMES: Dict[str, Tuple[str, ...]] = {
    "LUMOAUTH_ORG_ID": ("LUMO_ORG_ID",),
    "LUMOAUTH_CLIENT_ID": ("LUMO_CLIENT_ID",),
    "LUMOAUTH_CLIENT_SECRET": ("LUMO_CLIENT_SECRET",),
    "LUMOAUTH_AGENT_CLIENT_ID": ("AGENT_CLIENT_ID",),
    "LUMOAUTH_AGENT_CLIENT_SECRET": ("AGENT_CLIENT_SECRET",),
    "LUMOAUTH_AGENT_PRIVATE_KEY": ("AGENT_PRIVATE_KEY",),
    "LUMOAUTH_AGENT_KEY_ID": ("AGENT_KEY_ID",),
}


def env(name: str, environ: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """The value of the standard *name*, else of its first non-empty earlier name.

    An unset name and an empty string are the same: both give the next name,
    and ``None`` when no name has a value. The standard name wins when both
    are set. When their values differ, one warning names the two variables. A
    value is never logged.
    """
    source = os.environ if environ is None else environ
    value = source.get(name) or None
    for earlier in LEGACY_NAMES.get(name, ()):
        old = source.get(earlier) or None
        if old is None:
            continue
        if value is None:
            return old
        if old != value and (name, earlier) not in _conflicts_logged:
            _conflicts_logged.add((name, earlier))
            logger.warning(
                "%s and %s are both set, with different values. %s is used: remove %s.",
                name,
                earlier,
                name,
                earlier,
            )
    return value


def env_flag(name: str, environ: Optional[Mapping[str, str]] = None) -> bool:
    """``True`` only for the values ``1`` and ``true`` (any case)."""
    value = env(name, environ)
    return value is not None and value.strip().lower() in ("1", "true")
