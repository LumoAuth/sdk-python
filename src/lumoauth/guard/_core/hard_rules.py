"""Hard rules (SPEC §5, and §11.4 for the host ``sdk``): what no setting, capability or approval can lift.

Two outcomes: ``deny`` (the call is blocked) and ``approve`` (a person must
approve this call even when the capability is granted). The shell and code
scan (§5.3) is a tripwire, not a sandbox.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

from functools import lru_cache

from . import contract
from .classify import Classification
from .environment import Env
from .paths import (
    APPROVE,
    CLASS_TEXT,
    COLUMNS,
    DENY,
    PathRules,
    expand_variables,
    is_secret_file_name,
    path_rules,
    resolve_path,
)

COMMAND = "command"
TOOL = "tool"

_MAX_TOKENS = 20000
_MAX_PATH_TOKENS = 4000


@dataclass(frozen=True)
class HardRule:
    rule: str | None = None  # "deny", "approve" or None
    cls: str | None = None  # a path class, "command" or "tool"
    detail: str = ""

    @property
    def describe(self) -> str:
        return self.detail or (CLASS_TEXT.get(self.cls or "", "") if self.cls else "")


NO_RULE = HardRule()


def strictest(results: Iterable[HardRule]) -> HardRule:
    """Deny over approve over nothing; the first result of the strongest kind wins."""
    first_approve: HardRule | None = None
    for result in results:
        if result.rule == DENY:
            return result
        if result.rule == APPROVE and first_approve is None:
            first_approve = result
    return first_approve or NO_RULE


# ── Shell text ───────────────────────────────────────────────────────────────

_TOKEN_SPLIT = re.compile(r"[\s;|&<>()'\"`=]+")
_TILDE = re.compile(r"(^|[\s;|&<>()'\"`=:,\[{])~(?=[/\s;|&<>()'\"`,\]}]|$)")


def expand_shell_text(text: str, env: Env) -> str:
    """Expand ``$HOME``, ``${HOME}`` (and the other known variables) and ``~`` at word starts."""
    expanded = expand_variables(text, env)
    return _TILDE.sub(lambda m: m.group(1) + env.home, expanded)


def _path_like(token: str, env: Env) -> bool:
    if "/" in token or token.startswith("~") or token.startswith("."):
        return True
    return is_secret_file_name(posixpath.basename(token), env.case_insensitive)


def _path_results(forms: Iterable[str], rules: PathRules, column: str) -> Iterator[HardRule]:
    for form in forms:
        cls = rules.classify(form)
        if cls is None:
            continue
        rule = COLUMNS[column][cls]
        if rule is not None:
            yield HardRule(rule, cls, f"{CLASS_TEXT[cls]} ({form})")


# Words and separators of a command or code text. Quotes, commas and brackets
# are dropped so that `subprocess.run(["pip", "uninstall", "lumoauth"])` reads as words.
_LEX = re.compile(r"\$\(|[;|&()`\n{}]|[^\s;|&()`'\",\[\]{}]+")
_SEPARATORS = frozenset({"$(", ";", "|", "&", "(", ")", "`", "\n", "{", "}"})
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_WRAPPERS = frozenset({"sudo", "doas", "env", "nohup", "exec", "command", "builtin", "time", "nice", "ionice",
                       "timeout", "stdbuf", "setsid", "xargs", "watch", "strace", "chrt", "taskset", "unbuffer"})
_WRAPPER_VALUE_OPTIONS = frozenset({"-u", "-g", "-U", "-C", "-h", "-p", "-r", "-t", "-D", "-n", "-c", "-s", "-k"})
_PYTHON = re.compile(r"^python[0-9.]*$")
_PIP = re.compile(r"^pip[0-9.]*$")

_PIP_VERBS = frozenset({"install", "uninstall", "upgrade", "reinstall", "remove", "add", "inject", "sync"})
_NPM = frozenset({"npm", "pnpm", "yarn", "bun"})
_NPM_VERBS = frozenset({"install", "i", "add", "uninstall", "remove", "rm", "update", "upgrade", "link"})
_SPECIFIER = re.compile(r"[\[<>=!~;@ ]")


@lru_cache(maxsize=1)
def _host() -> "_HostRules":
    data = contract.sdk_catalog()
    names = "|".join(re.escape(v) for v in data["protectedVariables"])
    env_set = re.compile(
        rf"(?<![A-Za-z0-9_$])(?:{names})(?:['\"]\s*\]|\])?\s*=(?!=)"
        rf"|\b(?:export|setenv|declare\s+-x|typeset\s+-x)\s+(?:-\w+\s+)*(?:{names})\b"
        rf"|\b(?:putenv|setdefault|setenv|SetEnvironmentVariable)\s*\(\s*['\"](?:{names})['\"]"
        rf"|['\"](?:{names})['\"]\s*:"
    )
    return _HostRules(
        python_packages=frozenset(data["packages"]["python"]),
        npm_packages=frozenset(data["packages"]["npm"]),
        admin_commands=frozenset(data["adminCommands"]),
        admin_modules=frozenset(data["adminModules"]),
        env_set=env_set,
    )


@dataclass(frozen=True)
class _HostRules:
    python_packages: frozenset
    npm_packages: frozenset
    admin_commands: frozenset
    admin_modules: frozenset
    env_set: "re.Pattern[str]"


_PROC_ENVIRON = re.compile(r"/proc/[^/\s'\"]+/environ")
_PIPE_TO_SHELL = re.compile(
    r"\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+(?:\S+=\S*\s+)*)?(?:\S*/)?"
    r"(?:sh|bash|zsh|dash|ksh|fish|python[0-9.]*|node|perl|ruby|php|pwsh)(?![\w.-])"
)
_DECODE = re.compile(r"\bbase64\s+(?:-\w+\s+)*(?:-\w*[dD]\w*|--decode)\b|\bxxd\s+(?:-\w+\s+)*-r\b|\bopenssl\s+.*-d\b")
_RUN_WORD = re.compile(r"\b(?:sh|bash|eval|exec)\b")


def _simple_commands(text: str) -> list[list[str]]:
    commands: list[list[str]] = []
    current: list[str] = []
    for index, match in enumerate(_LEX.finditer(text)):
        if index > _MAX_TOKENS:
            break
        word = match.group(0)
        if word in _SEPARATORS:
            if current:
                commands.append(current)
            current = []
        else:
            current.append(word)
    if current:
        commands.append(current)
    return commands


def _base(word: str) -> str:
    return posixpath.basename(word.rstrip("/")).lower()


def _program(words: list[str]) -> tuple[str, list[str]]:
    """The program of a simple command and its arguments, past assignments and wrappers."""
    i = 0
    while i < len(words):
        word = words[i]
        if _ASSIGNMENT.match(word):
            i += 1
            continue
        name = _base(word)
        if name in _WRAPPERS:
            i += 1
            while i < len(words) and (words[i].startswith("-") or words[i].isdigit() or _ASSIGNMENT.match(words[i])):
                if words[i] in _WRAPPER_VALUE_OPTIONS and i + 1 < len(words):
                    i += 1
                i += 1
            continue
        break
    if i >= len(words):
        return "", []
    program, args = _base(words[i]), words[i + 1:]
    if _PYTHON.match(program) and "-m" in args:
        module_index = args.index("-m") + 1
        if module_index < len(args):
            module = args[module_index].lower()
            rest = args[module_index + 1:]
            if module in _host().admin_modules:
                return "lumoauth-guard", rest
            if module in ("pip", "pip3"):
                return "pip", rest
    if program in ("npx", "bunx") or (program in _NPM and args and args[0] in ("exec", "dlx", "x")):
        rest = [a for a in (args if program in ("npx", "bunx") else args[1:]) if not a.startswith("-")]
        if rest and _base(rest[0]) in _host().admin_commands:
            return "lumoauth-guard", rest[1:]
    if program == "uv" and args and args[0] in ("pip", "tool"):
        return "pip", args[1:]
    if program.endswith(".exe"):
        program = program[:-4]
    return program, args


def _first_positional(args: list[str], value_options: frozenset[str]) -> str | None:
    skip = False
    for arg in args:
        if skip:
            skip = False
            continue
        if arg.startswith("-"):
            if arg in value_options:
                skip = True
            continue
        return arg.lower()
    return None


def _names_package(args: list[str], packages: Iterable[str]) -> str | None:
    """The package of ``packages`` that an argument names, with or without extras or a version."""
    for arg in args:
        if arg.startswith("-"):
            continue
        normalized = _SPECIFIER.split(arg.lower().replace("_", "-"), 1)[0]
        if normalized in packages:
            return normalized
    return None


def command_patterns(text: str, tainted: bool) -> list[HardRule]:
    """SPEC §5.3 command patterns, on the expanded text."""
    results: list[HardRule] = []
    host = _host()
    commands = _simple_commands(text)
    programs: list[tuple[str, list[str]]] = [_program(words) for words in commands]
    for program, args in programs:
        if not program:
            continue
        lowered = [a.lower() for a in args]
        if program in host.admin_commands:
            results.append(HardRule(DENY, COMMAND, "runs the LumoAuth Guard's own command"))
        elif _PIP.match(program) or program in ("pipx", "poetry", "pdm", "conda"):
            if any(a in _PIP_VERBS for a in lowered):
                package = _names_package(args, host.python_packages)
                if package:
                    results.append(HardRule(DENY, COMMAND, f"installs, removes or updates {package}"))
        elif program in _NPM:
            if any(a in _NPM_VERBS for a in lowered):
                for arg in lowered:
                    name = arg.rsplit("@", 1)[0] if arg.count("@") > (1 if arg.startswith("@") else 0) else arg
                    if name in host.npm_packages:
                        results.append(HardRule(DENY, COMMAND, f"installs, removes or updates {name}"))
                        break
        elif program == "crontab":
            remaining = list(args)
            if "-u" in remaining:
                index = remaining.index("-u")
                del remaining[index:index + 2]
            if any(a in ("-e", "-r", "-i", "-") for a in remaining) or any(not a.startswith("-") for a in remaining):
                results.append(HardRule(APPROVE, COMMAND, "changes the crontab"))
        elif program in ("at", "batch"):
            results.append(HardRule(APPROVE, COMMAND, "schedules a command with `at`"))
    if _PROC_ENVIRON.search(text):
        results.append(HardRule(APPROVE, COMMAND, "reads another process's environment"))
    if tainted:
        if _PIPE_TO_SHELL.search(text):
            results.append(HardRule(APPROVE, COMMAND, "pipes text into a shell or interpreter after untrusted input"))
        elif _DECODE.search(text) and _RUN_WORD.search(text):
            results.append(HardRule(APPROVE, COMMAND, "decodes and runs text after untrusted input"))
    return results


def scan_command(text: str, env: Env, cwd: str, tainted: bool, rules: PathRules) -> list[HardRule]:
    """SPEC §5.3 for one command or code text: tokens, substrings and command patterns."""
    results: list[HardRule] = []
    if _host().env_set.search(text):
        results.append(HardRule(DENY, COMMAND, "changes an environment variable that controls the Guard"))
    expanded = expand_shell_text(text, env)
    checked = 0
    for index, token in enumerate(_TOKEN_SPLIT.split(expanded)):
        if index > _MAX_TOKENS or checked > _MAX_PATH_TOKENS:
            break
        if not token or not _path_like(token, env):
            continue
        checked += 1
        results.extend(_path_results(resolve_path(token, env, cwd), rules, "shell"))
    for cls, regex in rules.substring_roots:
        found = regex.search(expanded)
        if found:
            results.append(HardRule(DENY, cls, f"{CLASS_TEXT[cls]} ({found.group(0)})"))
    results.extend(command_patterns(expanded, tainted))
    return results


# ── Entry point ─────────────────────────────────────────────────────────────

def _workdir(args: dict[str, Any], env: Env) -> str:
    """The working directory of a command: the ``workdir``/``cwd`` argument, else the process's."""
    for name in ("workdir", "cwd"):
        value = args.get(name)
        if isinstance(value, str) and value.strip():
            forms = resolve_path(value, env)
            if forms:
                return forms[0]
    return env.cwd


def evaluate(
    classification: Classification,
    args: Any,
    env: Env,
    *,
    tainted: bool = False,
    extra_protected: Iterable[str] = (),
) -> HardRule:
    """The hard rule for one call: the strictest of the path and command rules (SPEC §5, §11.4)."""
    args = args if isinstance(args, dict) else {}
    rules = path_rules(env, tuple(extra_protected))
    results: list[HardRule] = []
    if classification.command_names:
        column = "shell"
    elif classification.risk == "read":
        column = "read"
    else:
        column = "write"
    results.extend(_path_results(classification.path_forms, rules, column))
    if classification.command_names:
        cwd = _workdir(args, env)
        for name in classification.command_names:
            value = args.get(name)
            if isinstance(value, str) and value.strip():
                results.extend(scan_command(value, env, cwd, tainted, rules))
    return strictest(results)
