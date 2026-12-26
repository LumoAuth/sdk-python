"""The machine that the rules look at: home, LumoAuth home, working directory.

The rules never read ``os.environ`` directly; they get an :class:`Env`. The
runtime builds one from the real process (:func:`current_env`), the tests
build one from ``vectors/environment.json``.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional, Tuple


# The variables that Windows programs expand, below the home directory.
_WINDOWS_VARIABLES = (("USERPROFILE", ""), ("HOMEPATH", ""), ("APPDATA", "/AppData/Roaming"),
                      ("LOCALAPPDATA", "/AppData/Local"))


def _slashed(path: str) -> str:
    """A Windows path written with ``/``, without one at the end."""
    path = path.replace("\\", "/")
    return path[:1] + path[1:].rstrip("/")


@dataclass(frozen=True)
class Env:
    home: str
    #: Where LumoAuth keeps the agent's key and settings (SPEC §11.2).
    lumoauth_home: str
    cwd: str
    #: The install directories of the SDK itself (SPEC §11.4 ``hostConfig``).
    package_dirs: Tuple[str, ...] = ()
    case_insensitive: bool = False
    resolve_symlinks: bool = True
    #: Extra variables that path expansion replaces (``$XDG_CONFIG_HOME`` ...), as pairs.
    variables: Tuple[Tuple[str, str], ...] = ()
    #: Paths are Windows paths: drive letters, ``\\``, network shares, short names (SPEC §4.4).
    windows: bool = False

    def __post_init__(self) -> None:
        if not self.windows:
            return
        # The rules compare paths that are written with `/`.
        for name in ("home", "lumoauth_home", "cwd"):
            object.__setattr__(self, name, _slashed(getattr(self, name)))
        object.__setattr__(self, "package_dirs", tuple(_slashed(d) for d in self.package_dirs))
        object.__setattr__(self, "variables", tuple((name, _slashed(value)) for name, value in self.variables))

    def expansions(self) -> Dict[str, str]:
        """Variable name -> value for ``$NAME`` / ``${NAME}`` expansion."""
        values = {"HOME": self.home, "LUMOAUTH_HOME": self.lumoauth_home}
        for name, value in self.variables:
            if value:
                values.setdefault(name, value)
        if self.windows:
            for name, below in _WINDOWS_VARIABLES:
                values.setdefault(name, self.home + below)
        return values


def default_lumoauth_home(home: Optional[str] = None, environ: Optional[Dict[str, str]] = None) -> str:
    """``$LUMOAUTH_HOME``, else ``~/.lumoauth`` (sdk-contract ``env.json``)."""
    env = os.environ if environ is None else environ
    override = (env.get("LUMOAUTH_HOME") or "").strip()
    if override:
        return os.path.abspath(os.path.expanduser(override))
    return os.path.join(home or os.path.expanduser("~"), ".lumoauth")


def package_install_dirs() -> Tuple[str, ...]:
    """Where the SDK's code lives: the ``lumoauth`` package directory."""
    return (str(Path(__file__).resolve().parent.parent.parent),)


def current_env() -> Env:
    """The environment of this process right now."""
    home = os.path.expanduser("~")
    variables = []
    for name in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"):
        value = os.environ.get(name, "").strip()
        if value:
            variables.append((name, value))
    try:
        cwd = os.getcwd()
    except OSError:
        cwd = home
    return Env(
        home=home,
        lumoauth_home=default_lumoauth_home(home),
        cwd=cwd,
        package_dirs=package_install_dirs(),
        case_insensitive=sys.platform in ("darwin", "win32"),
        resolve_symlinks=True,
        variables=tuple(variables),
        windows=sys.platform == "win32",
    )
