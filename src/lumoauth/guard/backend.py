"""What the Guard needs from LumoAuth, as one small interface.

:class:`LumoAuthBackend` implements it with the SDK's public agent client
(:class:`lumoauth.LumoAuthAgent`), which owns the token, the DPoP proofs and
the retries. Tests use :class:`lumoauth.guard.testing.FakeBackend`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import re

from lumoauth.errors import LumoAuthApiError, LumoAuthError
from lumoauth.trace import trace_scope

#: The id of a LumoAuth action record: ``act_`` and 24 lower-case hex characters.
_ACTION_ID = re.compile(r"^act_[0-9a-f]{24}$")


class BackendRefused(Exception):
    """LumoAuth answered that this agent may not ask (401, 403, ``invalid_client``).

    The snapshot is cleared at once: an agent that LumoAuth no longer accepts
    runs nothing.
    """


class BackendUnavailable(Exception):
    """LumoAuth could not be reached or failed (network error, 429, 5xx).

    The last snapshot stays usable for ``offlineGraceSeconds``.
    """


@dataclass(frozen=True)
class Snapshot:
    """The agent as LumoAuth sees it right now (SPEC §7.2) and its budget policy."""

    status: str
    capabilities: Tuple[str, ...]
    budget_policy: Any = None
    agent_id: str = ""


@dataclass(frozen=True)
class ApprovalCreated:
    """LumoAuth's answer to an approval request (SPEC §7.5, §11.7)."""

    #: ``pending`` when a person can answer; otherwise the reason that nobody can.
    status: str
    token: Optional[str] = None
    #: Where the request went: ``inbox``, ``push``, ``slack``, ``discord``.
    delivery: Tuple[str, ...] = ()
    #: The page where the owner answers. It carries no credential.
    approval_url: Optional[str] = None
    detail: str = ""
    body: Mapping[str, Any] = field(default_factory=dict)
    #: The id of LumoAuth's record of this request (the ``Lumo-Action-Id`` header), when it sent one.
    action_id: str = ""


class Backend:
    """The interface. Every method may raise :class:`BackendRefused` or :class:`BackendUnavailable`."""

    def snapshot(self) -> Snapshot:
        raise NotImplementedError

    def create_approval(self, body: Mapping[str, Any], *, traceparent: Optional[str] = None) -> ApprovalCreated:
        """Ask a person. ``traceparent`` is the trace of the call: LumoAuth's records of the request carry its id."""
        raise NotImplementedError

    def approval_status(self, token: str, *, traceparent: Optional[str] = None) -> Mapping[str, Any]:
        raise NotImplementedError

    def redeem_approval(self, token: str, call_sha256: str, *, traceparent: Optional[str] = None) -> Mapping[str, Any]:
        """Use an approval for one exact call.

        Returns the answer's JSON members plus ``http_status``, and
        ``action_id`` when LumoAuth named its record. Only status 200 with
        ``"redeemed": true`` means that the call may run.
        """
        raise NotImplementedError

    def send_receipts(self, receipts: Sequence[Mapping[str, Any]]) -> int:
        raise NotImplementedError

    def send_usage(self, tokens: int) -> None:
        raise NotImplementedError

    def audit_url(self) -> Optional[str]:
        """The portal page that lists this agent's audit entries, when it is known."""
        return None


def _error(exc: BaseException) -> Exception:
    """Sort an SDK error into "refused" (clear the snapshot) or "unavailable" (keep it for the grace)."""
    status = getattr(exc, "status_code", None)
    if isinstance(exc, LumoAuthApiError) and status in (400, 401, 403):
        return BackendRefused(str(exc))
    return BackendUnavailable(str(exc))


class LumoAuthBackend(Backend):
    """The backend of a real agent. It makes only calls of the SDK's public client."""

    def __init__(self, agent: Any) -> None:
        self.agent = agent

    def _read_identity(self) -> Tuple[Any, Any]:
        agent = self.agent
        if not agent.ensure_authenticated():
            # No token: LumoAuth refused the agent's credential (suspended, revoked, deleted).
            raise BackendRefused("LumoAuth did not issue a token to this agent")
        return agent.get_identity(), agent.get_agent_info()

    def _new_token(self) -> bool:
        """Ask LumoAuth for a new access token with the scopes of the last one. False when none came."""
        agent = self.agent
        authenticate = getattr(agent, "authenticate", None)
        if not callable(authenticate):
            return False
        try:
            scopes = list(getattr(agent, "token_scopes", None) or [])
            return bool(authenticate(scopes or None))
        except Exception:
            return False

    def snapshot(self) -> Snapshot:
        try:
            try:
                identity, info = self._read_identity()
            except LumoAuthApiError as exc:
                # LumoAuth refuses the access tokens of a suspended agent, and the client still
                # holds the refused token as unexpired after the agent is active again. Ask once
                # for a new token. A suspended, revoked or deleted agent gets none, and the
                # refusal stands.
                if getattr(exc, "status_code", None) != 401 or not self._new_token():
                    raise
                identity, info = self._read_identity()
        except (BackendRefused, BackendUnavailable):
            raise
        except LumoAuthError as exc:
            raise _error(exc) from exc
        except Exception as exc:  # a transport error that the SDK did not wrap
            raise BackendUnavailable(str(exc)) from exc
        if not isinstance(identity, Mapping) or not isinstance(info, Mapping):
            raise BackendUnavailable("LumoAuth's answer is not an object")
        who = identity.get("identity")
        capabilities = identity.get("capabilities")
        if not isinstance(who, Mapping) or not isinstance(capabilities, list):
            raise BackendUnavailable("LumoAuth's answer has no identity or no capability list")
        status = who.get("status")
        return Snapshot(
            status=status if isinstance(status, str) else "unknown",
            capabilities=tuple(c for c in capabilities if isinstance(c, str)),
            budget_policy=info.get("budget_policy"),
            agent_id=str(who.get("agent_id") or who.get("id") or ""),
        )

    def _request(self, method: str, path: str, body: Optional[Mapping[str, Any]] = None, timeout: int = 15,
                 traceparent: Optional[str] = None) -> Any:
        # The SDK joins a path to the deployment. On an organization's own domain
        # it drops the /orgs/<id> segment itself.
        organization = getattr(self.agent, "org_id", "") or ""
        path = (f"/orgs/{organization}" if organization else "") + path
        try:
            # Every request of one tool call carries one trace id (sdk-contract/vectors/trace-context.json).
            with trace_scope(traceparent):
                return self.agent.api_request(method, path, json=dict(body) if body is not None else None,
                                              timeout=timeout)
        except LumoAuthError as exc:
            raise _error(exc) from exc
        except Exception as exc:
            raise BackendUnavailable(str(exc)) from exc

    @staticmethod
    def _json(response: Any) -> Dict[str, Any]:
        try:
            data = response.json()
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}

    @staticmethod
    def _action_id(response: Any) -> str:
        """The id of LumoAuth's record of this request, when the answer names one."""
        try:
            value = response.headers.get("Lumo-Action-Id") or ""
        except Exception:
            return ""
        # Several ids: the header names the last decision of the request.
        value = str(value).split(",")[-1].strip()
        return value if _ACTION_ID.match(value) else ""

    def create_approval(self, body: Mapping[str, Any], *, traceparent: Optional[str] = None) -> ApprovalCreated:
        response = self._request("POST", "/api/v1/agents/me/approvals", body, traceparent=traceparent)
        data = self._json(response)
        code = response.status_code
        error = str(data.get("error") or data.get("status") or "")
        if code == 201 and isinstance(data.get("approval_token"), str):
            delivery = data.get("delivery")
            url = data.get("approval_url")
            return ApprovalCreated(
                status="pending",
                token=data["approval_token"],
                delivery=tuple(d for d in delivery if isinstance(d, str)) if isinstance(delivery, list) else (),
                approval_url=url if isinstance(url, str) else None,
                body=data,
                action_id=self._action_id(response),
            )
        if code == 401:
            raise BackendRefused(error or "LumoAuth refused the agent's token")
        if code >= 500 or (code == 429 and error in ("", "rate_limited")):
            raise BackendUnavailable(error or f"LumoAuth answered {code}")
        details = {
            "email_fallback_sent": "the person has no LumoAuth app enrolled (LumoAuth sent an e-mail instead)",
            "no_enrolled_device": "the person has no LumoAuth app enrolled",
            "delegation_not_permitted": "this agent may not ask a named user",
            "on_behalf_of_required": "this agent has no owner in LumoAuth",
            "owner_unavailable": "the owner's account cannot answer",
            "plan_limit_reached": "the organization used up this month's agent approvals",
            "limit_exceeded": "a limit rule of the organization refuses this action",
            "too_many_pending_approvals": "too many approval requests of this agent are still open",
            "feature_not_available": "the organization's plan has no agent approvals",
        }
        return ApprovalCreated(status=error or f"http_{code}", detail=details.get(error, error or f"LumoAuth answered {code}"),
                               body=data)

    def approval_status(self, token: str, *, traceparent: Optional[str] = None) -> Mapping[str, Any]:
        response = self._request("GET", f"/api/v1/agents/me/approvals/{token}/status", traceparent=traceparent)
        if response.status_code in (401, 403):
            raise BackendRefused("LumoAuth refused the agent's token")
        if response.status_code != 200:
            raise BackendUnavailable(f"LumoAuth answered {response.status_code}")
        return self._json(response)

    def redeem_approval(self, token: str, call_sha256: str, *, traceparent: Optional[str] = None) -> Mapping[str, Any]:
        response = self._request("POST", f"/api/v1/agents/me/approvals/{token}/redeem", {"call_sha256": call_sha256},
                                 traceparent=traceparent)
        data = dict(self._json(response))
        # The caller releases the call only for status 200 with "redeemed": true.
        data["http_status"] = response.status_code
        action_id = self._action_id(response)
        if action_id:
            data["action_id"] = action_id
        return data

    def send_receipts(self, receipts: Sequence[Mapping[str, Any]]) -> int:
        try:
            return int(self.agent.report_tool_calls(list(receipts)))
        except LumoAuthError as exc:
            raise _error(exc) from exc
        except Exception as exc:
            raise BackendUnavailable(str(exc)) from exc

    def send_usage(self, tokens: int) -> None:
        try:
            self.agent.report_usage(tokens=tokens)
        except LumoAuthError as exc:
            raise _error(exc) from exc
        except Exception as exc:
            raise BackendUnavailable(str(exc)) from exc

    def audit_url(self) -> Optional[str]:
        stored = getattr(self.agent, "enrollment", None)
        url = getattr(stored, "agent_url", None)
        return url if isinstance(url, str) and url else None


__all__ = [
    "Backend",
    "BackendRefused",
    "BackendUnavailable",
    "LumoAuthBackend",
    "Snapshot",
    "ApprovalCreated",
]
