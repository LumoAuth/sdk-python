"""W3C Trace Context for the requests of the SDK.

Every request that the SDK sends carries a ``traceparent`` header, so that
LumoAuth's audit entries for the request carry the trace id of the work that
caused it. You write no code for this. The value comes from the first of
these sources that gives a valid value:

1. the ``traceparent`` argument of the call, where the call has one;
2. the function that you set on the client (``traceparent_provider=``),
   called for each request;
3. the current span of the OpenTelemetry API, when ``opentelemetry.trace``
   can be imported and a span is active;
4. a new trace that the SDK starts.

All requests of one public call (for example the create call and the status
calls of ``approvals.require``) carry one trace id.

To put several SDK calls in one trace without OpenTelemetry, make a value
once and return it from the provider::

    from lumoauth import LumoAuthAgent, new_traceparent, trace_id_of

    traceparent = new_traceparent()
    agent = LumoAuthAgent(traceparent_provider=lambda: traceparent)
    print("trace id:", trace_id_of(traceparent))

The SDK reads the OpenTelemetry API only. It does not depend on an
OpenTelemetry package, and it works the same without one.
"""

from __future__ import annotations

import contextvars
import logging
import re
import secrets
import sys
from contextlib import contextmanager
from typing import Any, Callable, Iterator, Optional

__all__ = [
    "TRACEPARENT_HEADER",
    "is_valid_traceparent",
    "new_traceparent",
    "trace_id_of",
]

logger = logging.getLogger("lumoauth.trace")

#: The name of the header.
TRACEPARENT_HEADER = "traceparent"

_FORMAT = re.compile(r"[0-9a-f]{2}-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}")
_ZERO_TRACE = "0" * 32
_ZERO_PARENT = "0" * 16

TraceparentProvider = Callable[[], Optional[str]]


def normalize_traceparent(value: Any) -> Optional[str]:
    """The value as the SDK sends it (trimmed, lower case), or ``None`` when it is not valid."""
    if not isinstance(value, str):
        return None
    text = value.strip().lower()
    if _FORMAT.fullmatch(text) is None:
        return None
    version, trace_id, parent_id, _flags = text.split("-")
    if version == "ff" or trace_id == _ZERO_TRACE or parent_id == _ZERO_PARENT:
        return None
    return text


def trace_id_of(traceparent: Any) -> Optional[str]:
    """The trace id (32 lower-case hex characters) of a valid ``traceparent``, else ``None``."""
    value = normalize_traceparent(traceparent)
    return value.split("-")[1] if value else None


def is_valid_traceparent(traceparent: Any) -> bool:
    """``True`` when the SDK would send this value as the ``traceparent`` header."""
    return normalize_traceparent(traceparent) is not None


def _random_hex(byte_count: int, zero: str) -> str:
    while True:
        value = secrets.token_hex(byte_count)
        if value != zero:
            return value


def new_traceparent() -> str:
    """Start a trace: a ``traceparent`` with a random trace id and the flags ``00``.

    The flags are ``00`` because nothing records the span: the SDK does not
    claim that the trace is sampled.
    """
    return f"00-{_random_hex(16, _ZERO_TRACE)}-{_random_hex(8, _ZERO_PARENT)}-00"


def traceparent_from_span(trace_id: Any, span_id: Any, sampled: Any) -> Optional[str]:
    """Build the header from the values of a span context, or ``None`` for an invalid one.

    *trace_id* and *span_id* are integers (as in the OpenTelemetry API) or
    hex text. The SDK builds the value itself and does not use the configured
    propagator, which may write another header format.
    """
    try:
        trace = f"{trace_id:032x}" if isinstance(trace_id, int) else str(trace_id)
        span = f"{span_id:016x}" if isinstance(span_id, int) else str(span_id)
    except (TypeError, ValueError):
        return None
    return normalize_traceparent(f"00-{trace}-{span}-{'01' if sampled else '00'}")


# opentelemetry.trace is imported at most once by the SDK. After that the SDK
# only looks at sys.modules, so an application that loads it later is found.
_otel_import_tried = False


def _otel_module() -> Any:
    global _otel_import_tried
    module = sys.modules.get("opentelemetry.trace")
    if module is not None or _otel_import_tried:
        return module
    _otel_import_tried = True
    try:
        import importlib

        return importlib.import_module("opentelemetry.trace")
    except Exception:  # not installed, or it failed to load: the SDK works without it
        return None


def _otel_traceparent() -> Optional[str]:
    """The header for the current OpenTelemetry span, or ``None``."""
    module = _otel_module()
    if module is None:
        return None
    try:
        context = module.get_current_span().get_span_context()
        flags = getattr(context, "trace_flags", 0)
        sampled = bool(int(flags) & 0x01)
        return traceparent_from_span(context.trace_id, context.span_id, sampled)
    except Exception:  # a tracing fault never stops an authorization call
        return None


class TraceScope:
    """The trace of one public call: every request inside it carries one trace id."""

    __slots__ = ("explicit", "trace_id")

    def __init__(self, traceparent: Any = None) -> None:
        #: A valid value that the caller passed for the call, or ``None``.
        self.explicit: Optional[str] = normalize_traceparent(traceparent)
        #: The id of the trace that the SDK started for this call, once it did.
        self.trace_id: Optional[str] = None


_SCOPE: "contextvars.ContextVar[Optional[TraceScope]]" = contextvars.ContextVar(
    "lumoauth_trace_scope", default=None
)


@contextmanager
def trace_scope(traceparent: Any = None, *, scope: Optional[TraceScope] = None) -> Iterator[TraceScope]:
    """Run the requests of one public call under one trace id.

    A scope inside another scope does nothing: the outer call owns the trace.
    *scope* continues an earlier scope (a wrapper whose life spans several
    calls keeps one).
    """
    current = _SCOPE.get()
    if current is not None:
        yield current
        return
    own = scope if scope is not None else TraceScope(traceparent)
    token = _SCOPE.set(own)
    try:
        yield own
    finally:
        _SCOPE.reset(token)


def resolve_traceparent(
    call_argument: Any = None, provider: Optional[TraceparentProvider] = None
) -> str:
    """The ``traceparent`` of one request, by the order of sources in the module text."""
    value = normalize_traceparent(call_argument)
    if value:
        return value
    scope = _SCOPE.get()
    if scope is not None and scope.explicit:
        return scope.explicit
    if provider is not None:
        try:
            value = normalize_traceparent(provider())
        except Exception as exc:  # the caller's function failed: ask the next source
            logger.debug("traceparent_provider raised %s; the next source is used", type(exc).__name__)
            value = None
        if value:
            return value
    value = _otel_traceparent()
    if value:
        return value
    if scope is None:
        return new_traceparent()
    if scope.trace_id is None:
        scope.trace_id = _random_hex(16, _ZERO_TRACE)
    return f"00-{scope.trace_id}-{_random_hex(8, _ZERO_PARENT)}-00"
