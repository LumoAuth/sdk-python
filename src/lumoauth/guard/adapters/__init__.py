"""One module per agent framework. A framework is imported only when its tools are wrapped.

Every adapter module has the same two functions:

``matches(obj) -> bool``
    Whether ``obj`` is a tool of this framework. It looks at the class of the
    object only and imports nothing.

``wrap(guard, obj, *, label=None, **options) -> object``
    A tool of the same framework type that the Guard checks before every
    call. Everything else about the tool stays as it was: name, description,
    argument schema, result.

``lumoauth.guard.guard_tools`` and ``Guard.tools`` find the adapter of each
tool with :func:`find`.

Two support levels. ``langchain`` (LangChain and LangGraph) is the supported
adapter: its tests run in the CI of the SDK, and the reference application
``examples/starters/langgraph-agent`` uses it. The other six adapters are
experimental: their tests run only where the framework is installed, and
their interface can change in a minor version.
"""

from __future__ import annotations

from importlib import import_module
from typing import Any, Optional

#: Adapter modules, in the order in which they are asked. Each needs its framework only when used.
ADAPTERS = (
    "langchain",
    "openai_agents",
    "crewai",
    "pydantic_ai",
    "claude_agent_sdk",
    "google_adk",
    "llamaindex",
)


def module_of(obj: Any) -> str:
    """The module names of the class of ``obj`` and of its bases, joined with spaces."""
    return " ".join(getattr(cls, "__module__", "") or "" for cls in type(obj).__mro__)


def find(obj: Any) -> Optional[Any]:
    """The adapter module for a tool object, or None for a plain function."""
    for name in ADAPTERS:
        try:
            module = import_module(f"{__name__}.{name}")
        except ModuleNotFoundError as exc:
            if exc.name == f"{__name__}.{name}":
                continue  # this adapter is not part of the installed version
            raise
        if module.matches(obj):
            return module
    return None
