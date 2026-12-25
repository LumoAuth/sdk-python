"""How the SDK reads the answer of a yes/no authorization question.

One rule for every boolean helper (``is_allowed``, ``permissions.check``,
``zanzibar.check``, ``abac.is_allowed``, the MCP tool checks): the answer is
yes only when it is a JSON object whose ``allowed`` member is the JSON
boolean ``true``. A missing member, a value of another type (``"true"``,
``1``) and a body that is not an object are no. A failed call raises before
this function is reached, so an error is never read as permission.
"""

from __future__ import annotations

from typing import Any

__all__ = ["is_allowed_answer"]


def is_allowed_answer(answer: Any) -> bool:
    """``True`` only for an object whose ``allowed`` member is the boolean ``True``."""
    return isinstance(answer, dict) and answer.get("allowed") is True
