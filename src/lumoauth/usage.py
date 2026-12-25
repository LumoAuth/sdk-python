"""Usage tracking of the agent client.

LumoAuth does not see an agent's model calls, so token and cost budgets count
only what the agent reports. With usage tracking switched on, the agent hands
each model answer to :meth:`lumoauth.LumoAuthAgent.track_usage`, and the
client adds the counts up and reports them with later calls.

Tracking is off by default. Switch it on with
``LumoAuthAgent(report_usage_automatically=True)`` or with
``LUMOAUTH_REPORT_USAGE=1``. Only whole numbers of tokens and a cost leave
the process: never the text of a prompt or of an answer.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable, Dict, Optional, Tuple

from lumoauth.errors import LumoAuthApiError, LumoAuthError, LumoAuthValidationError

__all__ = ["tokens_from_usage"]

logger = logging.getLogger("lumoauth.usage")

#: Seconds after which pending usage is reported, and the pause after a failed report.
REPORT_AFTER_SECONDS = 60.0
#: Pending tokens at which a report is sent at once.
REPORT_AT_TOKENS = 100_000


def _member(value: Any, name: str) -> Any:
    """A member of a mapping or an attribute of an object."""
    if value is None:
        return None
    if isinstance(value, dict):
        return value.get(name)
    getter = getattr(value, "get", None)
    if callable(getter):
        try:
            found = getter(name)
        except Exception:
            found = None
        if found is not None:
            return found
    return getattr(value, name, None)


def _count(value: Any) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _sum(container: Any, first: str, second: str) -> Optional[int]:
    a, b = _count(_member(container, first)), _count(_member(container, second))
    return a + b if a is not None and b is not None else None


def tokens_from_usage(answer: Any) -> int:
    """The total token count of a model answer of a common shape, or 0.

    Reads, in this order: ``usage.total_tokens``; ``usage.input_tokens`` +
    ``usage.output_tokens``; ``usage.prompt_tokens`` +
    ``usage.completion_tokens``; ``usageMetadata.totalTokenCount``;
    ``usage_metadata.total_tokens``; ``usage_metadata.input_tokens`` +
    ``usage_metadata.output_tokens``. It takes the first form whose members
    are whole numbers that are not negative, from a mapping or from the
    attributes of an object. It reads nothing else of the answer.
    """
    usage = _member(answer, "usage")
    camel = _member(answer, "usageMetadata")
    snake = _member(answer, "usage_metadata")
    for found in (
        _count(_member(usage, "total_tokens")),
        _sum(usage, "input_tokens", "output_tokens"),
        _sum(usage, "prompt_tokens", "completion_tokens"),
        _count(_member(camel, "totalTokenCount")),
        _count(_member(snake, "total_tokens")),
        _sum(snake, "input_tokens", "output_tokens"),
    ):
        if found is not None:
            return found
    return 0


def usage_amounts(usage: Any, cost_usd: Any) -> Tuple[int, float]:
    """The token count and the cost of one ``track_usage`` call. Raises for a bad value."""
    if isinstance(cost_usd, bool) or not isinstance(cost_usd, (int, float)) or cost_usd != cost_usd or cost_usd < 0:
        raise LumoAuthValidationError("cost_usd must be a number that is not negative")
    if isinstance(usage, bool):
        raise LumoAuthValidationError("track_usage() takes a token count or a model answer")
    if isinstance(usage, int):
        if usage < 0:
            raise LumoAuthValidationError("a token count cannot be negative")
        return usage, float(cost_usd)
    if isinstance(usage, float):
        raise LumoAuthValidationError("a token count is a whole number")
    return tokens_from_usage(usage), float(cost_usd)


class UsageTracker:
    """The pending total of one agent client and the rules for reporting it."""

    def __init__(
        self,
        report: Callable[[int, float], Dict[str, Any]],
        *,
        enabled: bool,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.enabled = enabled
        self.clock = clock
        self._report = report
        self._lock = threading.Lock()
        self._tokens = 0
        self._cost = 0.0
        self._first_at: Optional[float] = None
        self._no_try_before: Optional[float] = None

    @property
    def pending_tokens(self) -> int:
        return self._tokens

    @property
    def pending_cost_usd(self) -> float:
        return self._cost

    def track(self, tokens: int, cost_usd: float) -> None:
        """Add to the pending total, and report it when a rule says so. Never raises for a failed report."""
        if not self.enabled or (tokens == 0 and cost_usd == 0):
            return
        with self._lock:
            now = self.clock()
            if self._first_at is None:
                self._first_at = now
            self._tokens += tokens
            self._cost += cost_usd
            due = now - self._first_at >= REPORT_AFTER_SECONDS or self._tokens >= REPORT_AT_TOKENS
            paused = self._no_try_before is not None and now < self._no_try_before
            if not due or paused:
                return
            try:
                self._send()
            except LumoAuthError as exc:
                # Usage reporting never stops the agent's work.
                logger.warning("A usage report failed (%s). The total is kept for the next report.", exc.code)

    def flush(self) -> Optional[Dict[str, Any]]:
        """Report the pending total now. Returns the answer, or ``None`` when nothing is pending."""
        if not self.enabled:
            return None
        with self._lock:
            if self._tokens == 0 and self._cost == 0:
                return None
            return self._send()

    def _send(self) -> Dict[str, Any]:
        tokens, cost = self._tokens, self._cost
        try:
            answer = self._report(tokens, cost if cost else 0)
        except LumoAuthApiError as exc:
            if exc.status_code == 400:
                # The same body would be refused again.
                self._clear()
            else:
                self._no_try_before = self.clock() + REPORT_AFTER_SECONDS
            raise
        except LumoAuthError:
            self._no_try_before = self.clock() + REPORT_AFTER_SECONDS
            raise
        self._clear()
        return answer

    def _clear(self) -> None:
        self._tokens, self._cost = 0, 0.0
        self._first_at = None
        self._no_try_before = None
