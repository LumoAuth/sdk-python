"""Turn a tool and the arguments of one call into a classification (SPEC §4, §11.3).

There is no catalog of built-in tools for an agent that a developer builds.
A tool is classified from, in this order: the developer's label, the words of
its name, the first words of its description, and its annotations. The label
is the only part that the developer states on purpose, so it wins.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Mapping, Optional, Tuple

from lumoauth.capabilities import normalize_capability

from . import contract
from .environment import Env
from .paths import resolve_path
from .words import (
    base_risk,
    description_risk,
    names_untrusted_server,
    names_untrusted_tool,
    raise_to_admin,
    split_words,
)

_UNSAFE = re.compile(r"[^a-z0-9_-]")
#: A capability that a label may name: ``<resource>:<action>``, no wildcard (SPEC §4.1).
_LABEL_CAPABILITY = re.compile(r"^[a-z0-9_-]+(:[a-z0-9_-]+)+$")
_URL = re.compile(r"^https?://", re.IGNORECASE)
#: An address with a scheme other than file: is not a path on this machine.
_OTHER_SCHEME = re.compile(r"^(?!file:)[a-z][a-z0-9+.-]*://", re.IGNORECASE)
#: At most this many string values are looked at for paths and addresses (SPEC §4.4).
MAX_ARGUMENT_STRINGS = 200


#: The longest capability of a label, and the longest part before and after its last ``:`` (SPEC §11.3).
MAX_CAPABILITY = 200
MAX_CAPABILITY_PART = 128


def sanitize(name: str) -> str:
    """Lower-case; every character outside ``[a-z0-9_-]`` becomes ``_`` (SPEC §4.1)."""
    return _UNSAFE.sub("_", (name or "").lower())


@dataclass(frozen=True)
class ToolLabel:
    """What the developer states about a tool. Each member that is set wins over what is derived."""

    risk: Optional[str] = None
    capability: Optional[str] = None
    ingests_untrusted: Optional[bool] = None
    egress: Optional[bool] = None
    public_result: Optional[bool] = None
    persists_instructions: Optional[bool] = None
    path_args: Optional[Tuple[str, ...]] = None
    command_args: Optional[Tuple[str, ...]] = None

    def __post_init__(self) -> None:
        if self.risk is not None and self.risk not in contract.RISKS:
            raise ValueError(f"risk must be one of {', '.join(contract.RISKS)}; got {self.risk!r}")
        if self.capability is not None:
            canonical = normalize_capability(self.capability) if isinstance(self.capability, str) else ""
            if not _LABEL_CAPABILITY.match(canonical) or "." in self.capability:
                raise ValueError(
                    "capability must be written <resource>:<action>, for example refunds:create; "
                    f"got {self.capability!r}"
                )
            head, _sep, tail = canonical.rpartition(":")
            if len(canonical) > MAX_CAPABILITY or len(head) > MAX_CAPABILITY_PART or len(tail) > MAX_CAPABILITY_PART:
                raise ValueError(
                    f"capability holds at most {MAX_CAPABILITY} characters, with at most {MAX_CAPABILITY_PART} "
                    f"before and after its last ':'; got {len(canonical)} characters"
                )
            object.__setattr__(self, "capability", canonical)
        for name in ("path_args", "command_args"):
            value = getattr(self, name)
            if value is None:
                continue
            if isinstance(value, str):
                value = (value,)
            value = tuple(value)
            if not all(isinstance(item, str) and item for item in value):
                raise ValueError(f"{name} must be a list of argument names")
            object.__setattr__(self, name, value)

    @classmethod
    def from_mapping(cls, raw: Optional[Mapping[str, Any]]) -> Optional["ToolLabel"]:
        """A label from the camelCase form of the contract (``ingestsUntrusted`` ...)."""
        if not raw:
            return None
        names = {
            "risk": "risk", "capability": "capability", "ingestsUntrusted": "ingests_untrusted",
            "egress": "egress", "publicResult": "public_result", "persistsInstructions": "persists_instructions",
            "pathArgs": "path_args", "commandArgs": "command_args",
        }
        unknown = [k for k in raw if k not in names and k not in names.values()]
        if unknown:
            raise ValueError(f"unknown label member: {', '.join(sorted(unknown))}")
        values = {names.get(k, k): v for k, v in raw.items()}
        for key in ("path_args", "command_args"):
            if isinstance(values.get(key), list):
                values[key] = tuple(values[key])
        return cls(**values)


@dataclass(frozen=True)
class ToolInfo:
    """What the Guard knows about a tool before any call."""

    name: str
    description: str = ""
    annotations: Mapping[str, Any] = field(default_factory=dict)
    label: Optional[ToolLabel] = None
    #: The MCP server that the tool comes from, when the adapter knows it.
    server: Optional[str] = None


@dataclass
class Classification:
    tool: str
    capability: str
    risk: str
    #: ``tier:<risk>`` for the developer's own tools; None for MCP tools (SPEC §11.3).
    tierCapability: Optional[str] = None
    ingestsUntrusted: bool = False
    persistsInstructions: bool = False
    egress: bool = False
    publicResult: bool = False
    paths: List[str] = field(default_factory=list)
    command: Optional[str] = None
    server: Optional[str] = None
    mcpTool: Optional[str] = None
    hardRule: Optional[str] = None
    # Not part of the vectors: what the rules and the approval text need.
    #: Names of the arguments of this call that hold a command or code.
    command_names: Tuple[str, ...] = ()
    #: Every absolute form of every path (lexical and, when it differs, the real path).
    path_forms: List[str] = field(default_factory=list)
    #: Where the risk came from: label, name, description, annotations or unknown.
    risk_source: str = "unknown"

    def as_dict(self) -> Dict[str, Any]:
        return {
            "tool": self.tool, "capability": self.capability, "risk": self.risk,
            "tierCapability": self.tierCapability,
            "ingestsUntrusted": self.ingestsUntrusted, "persistsInstructions": self.persistsInstructions,
            "egress": self.egress, "publicResult": self.publicResult, "paths": list(self.paths),
            "command": self.command, "server": self.server, "mcpTool": self.mcpTool, "hardRule": self.hardRule,
        }


def split_mcp_name(name: str) -> Optional[Tuple[str, str]]:
    """``mcp__<server>__<tool>`` -> ``(server, tool)``; the first separator after the prefix splits."""
    rules = contract.sdk_catalog()["mcp"]
    prefix, separator = rules["prefix"], rules["separator"]
    if not prefix or not name.startswith(prefix):
        return None
    rest = name[len(prefix):]
    index = rest.find(separator)
    if index <= 0 or index + len(separator) >= len(rest):
        return None
    return rest[:index], rest[index + len(separator):]


def _part_problem(what: str, value: str) -> Optional[str]:
    limits = contract.sdk_catalog()["names"]
    size = len(value.encode("utf-8", "surrogatepass"))
    if size < 1:
        return f"{what} is empty"
    if size > limits["maxBytes"]:
        return f"{what} is {size} bytes long, and LumoAuth takes at most {limits['maxBytes']} bytes (UTF-8)"
    for character in limits["forbidden"]:
        if character in value:
            return f"{what} holds the character {character}, and LumoAuth takes none of {' '.join(limits['forbidden'])}"
    if not limits.get("controlCharacters", False):
        for character in value:
            code = ord(character)
            # Unicode category Cc, as LumoAuth refuses it.
            if code <= 0x1F or 0x7F <= code <= 0x9F:
                return f"{what} holds the control character U+{code:04X}, and LumoAuth takes no control character"
    return None


def name_problem(name: Any, server: Optional[str] = None) -> Optional[str]:
    """Why LumoAuth cannot authorize a tool with this name, or None (SPEC §11.3, ``names``).

    ``name`` is the name as the model sees it and ``server`` the MCP server
    that the adapter named. Nothing is shortened: a call of a tool with a
    name that does not fit is blocked. ``vectors/sdk-guard.json`` (``names``)
    is the reference.
    """
    if not isinstance(name, str) or not name:
        return "the tool has no name"
    limits = contract.sdk_catalog()["names"]
    if len(name) > limits["maxCharacters"]:
        return (f"the tool's name is {len(name)} characters long, and LumoAuth takes at most "
                f"{limits['maxCharacters']} characters")
    server_raw: Optional[str] = None
    own = name
    split = split_mcp_name(name)
    if server:
        server_raw = server
        if split is not None and sanitize(split[0]) == sanitize(server):
            own = split[1]
    elif split is not None:
        server_raw, own = split
    if server_raw is not None:
        problem = _part_problem("the name of the MCP server", server_raw)
        if problem is not None:
            return problem
    return _part_problem("the tool's name", own)


def _walk_strings(value: Any, depth: int = 0) -> Iterator[str]:
    if depth > 64:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _walk_strings(item, depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk_strings(item, depth + 1)


def _argument_strings(args: Mapping[str, Any]) -> List[str]:
    out: List[str] = []
    for count, value in enumerate(_walk_strings(args)):
        if count >= MAX_ARGUMENT_STRINGS:
            break
        out.append(value)
    return out


def _strings(value: Any) -> List[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [v for v in value if isinstance(v, str)]
    return []


def derive_risk(tool: ToolInfo, mcp_tool: Optional[str]) -> Tuple[str, str]:
    """``(risk, source)`` of a tool (SPEC §11.3 steps 1 to 3)."""
    label = tool.label
    if label is not None and label.risk is not None:
        return label.risk, "label"
    words = split_words(mcp_tool if mcp_tool is not None else tool.name)
    risk = base_risk(words)
    source = "name"
    if risk is None and mcp_tool is None:
        # The developer wrote the description of their own tool. An MCP server wrote
        # its own, so for MCP tools only the name is read (§4.3).
        risk = description_risk(tool.description)
        source = "description"
    named = risk is not None
    risk = raise_to_admin(risk or "execute", words)
    if not named:
        source = "unknown"
    if mcp_tool is not None:
        # §4.3: the capability of an MCP tool holds its risk, and it must be the same
        # string in every Guard. So only the name decides, never the annotations.
        return risk, source
    annotations = tool.annotations if isinstance(tool.annotations, Mapping) else {}
    if not named and annotations.get("readOnlyHint") is True:
        risk, source = "read", "annotations"
    if annotations.get("destructiveHint") is True and risk not in ("destructive", "admin"):
        risk, source = "destructive", "annotations"
    return risk, source


def classify(tool: ToolInfo, args: Any, env: Env) -> Classification:
    """The classification of one call of ``tool`` with ``args`` (SPEC §11.3)."""
    args = args if isinstance(args, dict) else {}
    label = tool.label or ToolLabel()
    name = tool.name if isinstance(tool.name, str) else ""
    annotations = tool.annotations if isinstance(tool.annotations, Mapping) else {}

    server_raw: Optional[str] = None
    mcp_tool: Optional[str] = None
    if tool.server:
        server_raw, mcp_tool = tool.server, name
        split = split_mcp_name(name)
        if split is not None and sanitize(split[0]) == sanitize(tool.server):
            mcp_tool = split[1]
    else:
        split = split_mcp_name(name)
        if split is not None:
            server_raw, mcp_tool = split

    risk, source = derive_risk(tool, mcp_tool)
    words = split_words(mcp_tool if mcp_tool is not None else name)
    server = sanitize(server_raw) if server_raw is not None else None

    if label.capability is not None:
        capability = label.capability
    elif server is not None and mcp_tool is not None:
        capability = f"mcp:{server}:{risk}:{sanitize(mcp_tool)}"
    else:
        capability = f"tool:{sanitize(name)}"
    tier = None if server is not None else contract.tier_capability(risk)

    strings = _argument_strings(args)
    if label.ingests_untrusted is not None:
        ingests = label.ingests_untrusted
    else:
        ingests = risk == "read" and (
            names_untrusted_tool(words)
            or annotations.get("openWorldHint") is True
            or (server_raw is not None and names_untrusted_server(server_raw))
        )
    if label.egress is not None:
        egress = label.egress
    else:
        egress = risk == "read" and any(_URL.match(value) for value in strings)
    if label.persists_instructions is not None:
        persists = label.persists_instructions
    else:
        persist_words = contract.sdk_catalog()["persistWords"]
        persists = risk != "read" and any(word in persist_words for word in words)

    paths: List[str] = []
    forms: List[str] = []

    def add(raw_path: str) -> None:
        if _OTHER_SCHEME.match(raw_path.strip()):
            return
        resolved = resolve_path(raw_path, env)
        if resolved and resolved[0] not in paths:
            paths.append(resolved[0])
        for form in resolved:
            if form not in forms:
                forms.append(form)

    catalog = contract.sdk_catalog()
    # §11.3: the arguments that the label names, else the arguments with a usual path name.
    path_names = label.path_args if label.path_args is not None else tuple(catalog["defaultPathArgs"])
    for arg_name in path_names:
        for value in _strings(args.get(arg_name)):
            add(value)
    # SPEC §4.4: every other value that has the shape of a path is a path too.
    prefixes = tuple(catalog["pathPrefixes"])
    for value in strings:
        if value == "~" or value.lower().startswith(prefixes):
            add(value)

    if label.command_args is not None:
        candidates = label.command_args
    else:
        candidates = tuple(catalog["defaultCommandArgs"])
    command_names = tuple(n for n in candidates if isinstance(args.get(n), str) and args[n].strip())
    command = args[command_names[0]] if command_names else None

    return Classification(
        tool=name, capability=capability, risk=risk, tierCapability=tier,
        ingestsUntrusted=bool(ingests), persistsInstructions=bool(persists), egress=bool(egress),
        publicResult=bool(label.public_result), paths=paths, command=command, server=server, mcpTool=mcp_tool,
        hardRule=None, command_names=command_names, path_forms=forms, risk_source=source,
    )
