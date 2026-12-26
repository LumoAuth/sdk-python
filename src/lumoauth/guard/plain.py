"""The Guard for plain Python functions: no framework needed.

``wrap(guard, function)`` returns a function with the same signature. Each
call is checked first. A call that must not run raises a
:class:`~lumoauth.guard.GuardError`, or returns ``error.for_model()`` when
``on_block="return"``, so that a tool loop can hand the text to the model.
"""

from __future__ import annotations

import functools
import inspect
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

from ._core.classify import ToolInfo, ToolLabel
from .errors import GuardError

#: Set on a wrapped function, so that it is never wrapped twice.
MARK = "__lumoauth_guard__"


def bind_arguments(signature: inspect.Signature, args: Tuple[Any, ...], kwargs: Mapping[str, Any]) -> Dict[str, Any]:
    """The arguments of a call by parameter name, defaults included.

    The Guard decides on what the function will really get, so a default
    value is part of the call. Extra keyword arguments (``**kwargs``) are
    merged in by their own names.
    """
    bound = signature.bind(*args, **kwargs)
    bound.apply_defaults()
    arguments: Dict[str, Any] = {}
    for name, value in bound.arguments.items():
        parameter = signature.parameters[name]
        if parameter.kind is inspect.Parameter.VAR_KEYWORD:
            arguments.update(value)
        elif parameter.kind is inspect.Parameter.VAR_POSITIONAL:
            arguments[name] = list(value)
        else:
            arguments[name] = value
    return arguments


def call_with(function: Callable[..., Any], signature: inspect.Signature, arguments: Mapping[str, Any]) -> Any:
    """Call ``function`` with the arguments of a ticket, each in the place its parameter needs."""
    positional = []
    keywords: Dict[str, Any] = {}
    remaining = dict(arguments)
    for name, parameter in signature.parameters.items():
        if parameter.kind is inspect.Parameter.VAR_KEYWORD:
            continue
        if name not in remaining:
            continue
        value = remaining.pop(name)
        if parameter.kind is inspect.Parameter.POSITIONAL_ONLY:
            positional.append(value)
        elif parameter.kind is inspect.Parameter.VAR_POSITIONAL:
            positional.extend(value)
        else:
            keywords[name] = value
    keywords.update(remaining)  # what **kwargs took
    return function(*positional, **keywords)


def tool_info(guard: Any, function: Callable[..., Any], name: Optional[str], description: Optional[str],
              label: Any, server: Optional[str] = None) -> ToolInfo:
    doc = description if description is not None else (inspect.getdoc(function) or "")
    try:
        named = [p.name for p in inspect.signature(function).parameters.values()
                 if p.kind is not inspect.Parameter.VAR_KEYWORD]
    except (TypeError, ValueError):
        named = []
    return guard.describe_tool(name or getattr(function, "__name__", "tool"), doc, label=label, server=server,
                               parameters={"properties": dict.fromkeys(named)})


def wrap(
    guard: Any,
    function: Callable[..., Any],
    *,
    name: Optional[str] = None,
    description: Optional[str] = None,
    label: Any = None,
    on_block: str = "raise",
    session: Optional[Callable[[], Optional[str]]] = None,
) -> Callable[..., Any]:
    """A function that the Guard checks before every call.

    Args:
        guard: The :class:`~lumoauth.guard.Guard`.
        function: A sync or async function.
        name: The tool's name. Default: the function's name.
        description: Default: the function's docstring.
        label: A :class:`ToolLabel` or a mapping such as ``{"risk": "external"}``.
        on_block: ``"raise"`` (default) raises the :class:`GuardError`;
            ``"return"`` returns ``error.for_model()``.
        session: A function that returns the session of the current call.
    """
    if getattr(function, MARK, False):
        return function
    if on_block not in ("raise", "return"):
        raise ValueError('on_block must be "raise" or "return"')
    if label is not None and not isinstance(label, ToolLabel):
        label = ToolLabel.from_mapping(label)
    signature = inspect.signature(function)
    info = tool_info(guard, function, name, description, label)

    def options() -> Dict[str, Any]:
        return {"session": session()} if session is not None else {}

    if inspect.iscoroutinefunction(function):
        @functools.wraps(function)
        async def guarded_async(*args: Any, **kwargs: Any) -> Any:
            try:
                ticket = await guard.acheck(info, bind_arguments(signature, args, kwargs), **options())
            except GuardError as error:
                if on_block == "return":
                    return error.for_model()
                raise
            try:
                with guard.inside(ticket):
                    result = await call_with(function, signature, ticket.arguments)
            except BaseException as exc:
                guard.finish(ticket, outcome="failed", error_code=exc.__class__.__name__[:64])
                raise
            guard.finish(ticket)
            return result

        setattr(guarded_async, MARK, True)
        return guarded_async

    @functools.wraps(function)
    def guarded(*args: Any, **kwargs: Any) -> Any:
        try:
            ticket = guard.check(info, bind_arguments(signature, args, kwargs), **options())
        except GuardError as error:
            if on_block == "return":
                return error.for_model()
            raise
        try:
            with guard.inside(ticket):
                result = call_with(function, signature, ticket.arguments)
        except BaseException as exc:
            guard.finish(ticket, outcome="failed", error_code=exc.__class__.__name__[:64])
            raise
        guard.finish(ticket)
        return result

    setattr(guarded, MARK, True)
    return guarded
