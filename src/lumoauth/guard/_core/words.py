"""Risk of a tool from the words of its name (SPEC §4.3, ``catalog/mcp-verbs.json``).

The same word rules serve MCP tools (``mcp_risk``) and the developer's own
tools (``classify``): the name is split into words, and the first word that
appears in a verb list decides.
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Dict, FrozenSet, List, Optional, Sequence, Tuple

from . import contract

_SEPARATORS = re.compile(r"[_\-.\s]+")
# camelCase and acronym boundaries: "listIssues" -> list, Issues; "HTTPGet" -> HTTP, Get.
_CAMEL = re.compile(r"[A-Z]+(?=[A-Z][a-z0-9])|[A-Z]?[a-z0-9]+|[A-Z]+|[^A-Za-z0-9]+")
_TEXT_WORD = re.compile(r"[A-Za-z]+")


def split_words(name: str) -> List[str]:
    """Lower-case words of a name, split at ``_ - .``, spaces and camelCase boundaries."""
    words: List[str] = []
    for part in _SEPARATORS.split(name or ""):
        if not part:
            continue
        for word in _CAMEL.findall(part):
            if word:
                words.append(word.lower())
    return words


@lru_cache(maxsize=1)
def _tables() -> Tuple[Tuple[str, ...], Dict[str, FrozenSet[str]], FrozenSet[str], FrozenSet[str]]:
    data = contract.mcp_verbs()
    order = tuple(data["order"])
    verbs = {risk: frozenset(words) for risk, words in data["verbs"].items()}
    return order, verbs, frozenset(data["untrustedServerWords"]), frozenset(data["untrustedToolWords"])


def listed_risk(word: str) -> Optional[str]:
    """The risk of the verb list that holds ``word`` (lists are checked in ``order``), or None."""
    order, verbs, _server_words, _tool_words = _tables()
    return next((risk for risk in order if word in verbs.get(risk, ())), None)


def base_risk(words: Sequence[str]) -> Optional[str]:
    """The risk that the first listed word gives, or None when no word is listed."""
    for word in words:
        found = listed_risk(word)
        if found is not None:
            return found
    return None


def raise_to_admin(risk: str, words: Sequence[str]) -> str:
    """``read`` and ``write`` become ``admin`` when any word is in the admin list (``get_secret``)."""
    _order, verbs, _server_words, _tool_words = _tables()
    if risk in ("read", "write") and any(word in verbs.get("admin", ()) for word in words):
        return "admin"
    return risk


def description_risk(description: str) -> Optional[str]:
    """SPEC §11.3 step 2: the risk that the first listed word of a description gives.

    Only the first ``maxWords`` words are read. A word matches a list entry
    when it is equal to it, or equal to it followed by ``s`` or ``es``
    ("Sends an email", "Fetches a page").
    """
    rules = contract.sdk_catalog()["description"]
    suffixes = tuple(rules["suffixes"])
    words = [w.lower() for w in _TEXT_WORD.findall(description or "")][: int(rules["maxWords"])]
    for word in words:
        found = listed_risk(word)
        if found is not None:
            return found
        for suffix in suffixes:
            if word.endswith(suffix) and len(word) > len(suffix):
                found = listed_risk(word[: -len(suffix)])
                if found is not None:
                    return found
    return None


def names_untrusted_tool(words: Sequence[str]) -> bool:
    _order, _verbs, _server_words, tool_words = _tables()
    return any(word in tool_words for word in words)


def names_untrusted_server(server: str) -> bool:
    _order, _verbs, server_words, _tool_words = _tables()
    return any(word in server_words for word in split_words(server))


def mcp_risk(server: str, tool: str) -> Tuple[str, bool]:
    """``(risk, ingestsUntrusted)`` for MCP tool ``tool`` of server ``server`` (SPEC §4.3)."""
    words = split_words(tool)
    risk = raise_to_admin(base_risk(words) or "execute", words)
    ingests = risk == "read" and (names_untrusted_server(server) or names_untrusted_tool(words))
    return risk, ingests
