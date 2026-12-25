"""Decorators for capability-gated agent methods."""

from __future__ import annotations

from functools import wraps
from typing import Any, Callable, TypeVar

__all__ = ["require_capability"]

F = TypeVar("F", bound=Callable[..., Any])


def require_capability(capability: str) -> Callable[[F], F]:
    """Decorator that gates a method on an agent capability.

    The decorated method's first positional argument (``self``) must be a
    :class:`~lumoauth.LumoAuthAgent` (or subclass) instance. The check uses
    :meth:`~lumoauth.LumoAuthAgent.has_capability`, so names match as on the
    server: any spelling of the name, and wildcards such as ``web:*``.

    Raises:
        PermissionError: If the agent does not possess *capability*.

    Example::

        class MyAgent(LumoAuthAgent):
            @require_capability("web:search")
            def search(self, query: str) -> dict:
                return self.api_request("POST", "/search", data={"q": query}).json()
    """

    def decorator(func: F) -> F:
        @wraps(func)
        def wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
            # Only the boolean True runs the method. A failed check raises.
            if self.has_capability(capability) is not True:
                raise PermissionError(
                    f"Agent lacks required capability: {capability}. "
                    "Update the agent registration to include this capability."
                )
            return func(self, *args, **kwargs)

        return wrapper  # type: ignore[return-value]

    return decorator
