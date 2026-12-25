"""Shared test helpers — a fake requests.Session and response factory."""

from __future__ import annotations

import json as jsonlib
from typing import Any, Dict, List, Optional, Tuple

import pytest


class FakeResponse:
    """Minimal stand-in for requests.Response."""

    def __init__(
        self,
        status_code: int = 200,
        payload: Any = None,
        *,
        text: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.status_code = status_code
        self._payload = payload
        self.headers = {"content-type": "application/json", **(headers or {})}
        if text is not None:
            self.text = text
        elif payload is not None:
            self.text = jsonlib.dumps(payload)
        else:
            self.text = ""

    def json(self) -> Any:
        if self._payload is None:
            raise ValueError("No JSON body")
        return self._payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            import requests

            raise requests.HTTPError(f"HTTP {self.status_code}", response=self)


class FakeSession:
    """Records every request and replays queued responses."""

    def __init__(self) -> None:
        self.calls: List[Tuple[str, str, Dict[str, Any]]] = []
        self.responses: List[FakeResponse] = []
        self.default_response = FakeResponse(200, {})

    def queue(self, *responses: Any) -> None:
        self.responses.extend(responses)

    def request(self, method: str, url: str, **kwargs: Any) -> FakeResponse:
        self.calls.append((method, url, kwargs))
        if self.responses:
            answer = self.responses.pop(0)
            if isinstance(answer, BaseException):
                # A queued exception stands for a transport failure.
                raise answer
            return answer
        return self.default_response

    # Convenience accessors -------------------------------------------------

    @property
    def last(self) -> Tuple[str, str, Dict[str, Any]]:
        return self.calls[-1]


#: Every environment name that the SDK reads, standard and earlier.
SDK_ENV_NAMES = (
    "LUMOAUTH_URL", "LUMOAUTH_ORG_ID", "LUMO_ORG_ID", "LUMOAUTH_CUSTOM_DOMAIN", "LUMOAUTH_API_KEY",
    "LUMOAUTH_CLIENT_ID", "LUMO_CLIENT_ID", "LUMOAUTH_CLIENT_SECRET", "LUMO_CLIENT_SECRET",
    "LUMOAUTH_SECRET_KEY", "LUMOAUTH_AGENT_ID", "LUMOAUTH_AGENT_CLIENT_ID", "AGENT_CLIENT_ID",
    "LUMOAUTH_AGENT_CLIENT_SECRET", "AGENT_CLIENT_SECRET", "LUMOAUTH_AGENT_PRIVATE_KEY",
    "AGENT_PRIVATE_KEY", "LUMOAUTH_AGENT_KEY_ID", "AGENT_KEY_ID", "LUMOAUTH_AGENT_PROFILE",
    "LUMOAUTH_AUDIENCE", "LUMOAUTH_REPORT_USAGE", "LUMOAUTH_POPPY_PUBLIC_ORIGIN",
)


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    """No test reads the developer's own configuration or stored enrollments."""
    for name in SDK_ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("LUMOAUTH_HOME", str(tmp_path_factory.mktemp("lumoauth-home")))


@pytest.fixture()
def fake_session(monkeypatch: pytest.MonkeyPatch) -> FakeSession:
    """Patch requests.Session inside the SDK's HTTP layer with a recorder."""
    session = FakeSession()
    monkeypatch.setattr("lumoauth._http.requests.Session", lambda: session)
    return session


def redeemed(**members: Any) -> FakeResponse:
    """The answer of a redemption that LumoAuth counted (``approvals.redeem``, ``jit.redeem``)."""
    return FakeResponse(200, {"redeemed": True, "use": 1, "max_uses": 1, "uses_remaining": 0, **members})


def transport_error() -> Exception:
    """What ``requests`` raises when no HTTP answer arrives."""
    import requests

    return requests.ConnectionError("connection refused")


def contract_path(name: str):
    """A file of the SDK contract, or ``None`` when the contract is not checked out.

    The contract is the sibling directory ``sdk-contract``, or the path in
    ``LUMO_SDK_CONTRACT``.
    """
    import os
    from pathlib import Path

    candidates = [
        *([Path(os.environ["LUMO_SDK_CONTRACT"])] if os.environ.get("LUMO_SDK_CONTRACT") else []),
        Path(__file__).resolve().parents[2] / "sdk-contract",
    ]
    for candidate in candidates:
        if (candidate / name).is_file():
            return candidate / name
    return None


def load_vector(name: str):
    """A vector of the contract as parsed JSON; skips the test module when it is absent."""
    path = contract_path(f"vectors/{name}")
    if path is None:
        pytest.skip(f"sdk-contract/vectors/{name} not found", allow_module_level=True)
    return jsonlib.loads(path.read_text(encoding="utf-8"))
