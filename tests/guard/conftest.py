"""No test of the Guard may reach a host other than this machine.

The guard is installed when pytest loads this file, before a test module
imports a framework. A connection or a name lookup for a host that is not
loopback raises, and it is also recorded: code under test may catch the error
as "LumoAuth is unavailable", so every test fails afterwards if it tried.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Any, List

import pytest

#: Every attempt to reach a host that is not this machine, as text.
ATTEMPTS: List[str] = []

_LOCAL_NAMES = {"localhost", "localhost.", "ip6-localhost", "ip6-loopback"}


class NonLocalConnection(AssertionError):
    """A test tried to reach a host that is not this machine."""


def _is_local(host: Any) -> bool:
    if host is None or host == "" or host == b"":
        return True  # the wildcard of a listening socket, or the local machine
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    if not isinstance(host, str):
        return False
    if host.lower() in _LOCAL_NAMES:
        return True
    try:
        return ipaddress.ip_address(host.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def _refuse(what: str) -> None:
    ATTEMPTS.append(what)
    raise NonLocalConnection(f"a Guard test tried to reach a host that is not this machine: {what}")


_connect = socket.socket.connect
_connect_ex = socket.socket.connect_ex
_getaddrinfo = socket.getaddrinfo


def _address_is_local(sock: socket.socket, address: Any) -> bool:
    if sock.family not in (socket.AF_INET, socket.AF_INET6):
        return True  # a Unix socket and other local families
    return isinstance(address, tuple) and len(address) >= 2 and _is_local(address[0])


def _guarded_connect(self: socket.socket, address: Any) -> Any:
    if not _address_is_local(self, address):
        _refuse(f"connect {address!r}")
    return _connect(self, address)


def _guarded_connect_ex(self: socket.socket, address: Any) -> Any:
    if not _address_is_local(self, address):
        _refuse(f"connect {address!r}")
    return _connect_ex(self, address)


def _guarded_getaddrinfo(host: Any, *args: Any, **kwargs: Any) -> Any:
    if not _is_local(host):
        _refuse(f"name lookup {host!r}")
    return _getaddrinfo(host, *args, **kwargs)


socket.socket.connect = _guarded_connect  # type: ignore[method-assign]
socket.socket.connect_ex = _guarded_connect_ex  # type: ignore[method-assign]
socket.getaddrinfo = _guarded_getaddrinfo  # type: ignore[assignment]


@pytest.fixture(autouse=True)
def _no_host_but_this_machine():
    """Fail the test that tried, also when the code under test caught the error."""
    before = len(ATTEMPTS)
    yield
    tried = ATTEMPTS[before:]
    assert not tried, f"this test tried to reach a host that is not this machine: {tried}"
