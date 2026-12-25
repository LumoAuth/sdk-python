"""Set-up in one step, the self-test and the status (SPEC §8, §11.10).

    python -m lumoauth.guard setup --url https://app.lumoauth.dev/orgs/acme/portal

Set-up enrolls the agent by code: it makes a key on this machine, shows a
link and a code, and waits until a signed-in person approves. No secret goes
into an environment file. It then stores the Guard's settings next to the
enrollment and runs the self-test.

The enrollment itself is :meth:`lumoauth.LumoAuthAgent.enroll` of the SDK.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from ._core import contract
from ._core.classify import ToolLabel
from .errors import ApprovalPending, GuardError
from .runtime import Guard
from .settings import GuardSettings, for_preset, load_settings, lock_path, save_settings, settings_path

REGIONS = {"us": "https://app.lumoauth.dev", "eu": "https://eu.app.lumoauth.dev"}


class SetupError(Exception):
    """Set-up cannot go on. The message says what to do."""


# ── What set-up asks LumoAuth for ───────────────────────────────────────────

def enrollment_capabilities(preset: str) -> List[Dict[str, Any]]:
    """The capability checklist of a preset (SPEC §11.5): the six tier capabilities.

    The tiers that the preset allows are sent ticked. LumoAuth shows the
    list to the person who approves, and that person decides what is granted.
    """
    allowed = contract.preset(preset)["allow"]
    tiers = contract.capabilities_catalog()["tiers"]
    return [
        {"scope": contract.tier_capability(risk), "label": tiers[risk]["label"], "risk": risk,
         "checked": risk in allowed}
        for risk in contract.RISKS
    ]


def preset_effects(preset: str) -> Dict[str, str]:
    """``allow``, ``ask`` or ``block`` for a tool of each tier, right after set-up."""
    entry = contract.preset(preset)
    return {risk: "allow" if risk in entry["allow"] else "block" if risk in entry["block"] else "ask"
            for risk in contract.RISKS}


def parse_dashboard_url(url: str) -> Tuple[str, Optional[str]]:
    """``https://app.lumoauth.dev/orgs/acme/portal`` gives (``https://app.lumoauth.dev``, ``acme``)."""
    text = url.strip()
    parts = urlsplit(text if "://" in text else f"https://{text}")
    if parts.scheme not in ("https", "http") or not parts.netloc:
        raise SetupError(f"{url!r} is not a web address. Use your LumoAuth dashboard address, "
                         "for example https://app.lumoauth.dev/orgs/acme/portal")
    segments = [segment for segment in parts.path.split("/") if segment]
    organization = None
    if "orgs" in segments and segments.index("orgs") + 1 < len(segments):
        organization = segments[segments.index("orgs") + 1]
    return f"{parts.scheme}://{parts.netloc}", organization


# ── Input and output ────────────────────────────────────────────────────────

class Console:
    """Where set-up writes, and how it asks. Tests replace it."""

    def __init__(self, interactive: Optional[bool] = None) -> None:
        self.interactive = sys.stdin.isatty() if interactive is None else interactive

    def out(self, text: str = "") -> None:
        print(text, flush=True)

    def ask(self, question: str) -> str:
        return input(question)

    def yes_no(self, question: str, default: bool = False) -> bool:
        answer = self.ask(f"{question} [{'Y/n' if default else 'y/N'}] ").strip().lower()
        if not answer:
            return default
        return answer in ("y", "yes")


#: What set-up says before it turns the record on. One sentence, and the developer can say no.
RECORD_SENTENCE = (
    "For each tool call that the Guard decides, it sends LumoAuth the tool's name, the decision, the outcome, "
    "the duration and a digest of the arguments, never their values."
)


# ── The self-test ───────────────────────────────────────────────────────────

#: One probe tool per tier. A probe has no function: the self-test only asks the Guard for its decision.
_PROBES = {
    "read": ("get_selftest_note", "Reads the self-test note."),
    "write": ("update_selftest_note", "Changes the self-test note."),
    "execute": ("run_selftest_command", "Runs the self-test command."),
    "external": ("send_selftest_message", "Sends the self-test message."),
    "destructive": ("delete_selftest_note", "Deletes the self-test note."),
    "admin": ("configure_selftest_setting", "Changes the self-test setting."),
}


def _first(effects: Mapping[str, str], wanted: str) -> Optional[str]:
    return next((risk for risk in contract.RISKS if effects[risk] == wanted), None)


def self_test(guard: Guard, console: Console, *, ask_person: bool) -> bool:
    """Show the three proofs: a call that runs, a call that waits for a person, a call that is blocked.

    Returns True when all three came out as the preset says.
    """
    out = console.out
    effects = preset_effects(guard.settings.preset)
    status = guard.status()
    if status["agentStatus"] != "active":
        out("Self-test: LumoAuth did not confirm an active agent. "
            f"{status['snapshotProblem'] or 'Agent status: ' + str(status['agentStatus'] or 'unknown')}")
        return False
    granted = status["capabilities"]
    out(f"Granted: {', '.join(granted) if granted else 'nothing'}")
    results = []

    def probe(risk: str):
        name, description = _PROBES[risk]
        return guard.describe_tool(name, description, label=ToolLabel(risk=risk, public_result=True))

    # 1. A call that runs.
    risk = _first(effects, "allow") or "read"
    tool = probe(risk)
    try:
        # begin() asks nobody: the first proof is a call that runs without a question.
        ticket = guard.begin(tool, {"note": "selftest"}, session="lumoauth-selftest", run="lumoauth-selftest")
        guard.finish(ticket)
        out(f"1. Allowed:  {tool.name} ({risk}) ran.")
        results.append(True)
    except ApprovalPending:
        out(f"1. NOT allowed: {tool.name} ({risk}) asks a person.")
        out("   The person who approved the enrollment did not grant this tier. "
            "Grant it on the agent's page in LumoAuth, or run set-up again.")
        results.append(False)
    except GuardError as error:
        out(f"1. NOT allowed: {tool.name} ({risk}) was stopped. {error.message}")
        results.append(False)

    # 2. A call that waits for a person.
    risk = _first(effects, "ask")
    if risk is None:
        out("2. Asks:     no tier of this preset asks a person. Protected files still do.")
        results.append(True)
    else:
        tool = probe(risk)
        try:
            if ask_person:
                out(f"2. Asks:     {tool.name} ({risk}) now asks you. Answer y to let it run.")
                ticket = guard.check(tool, {"note": "selftest"}, session="lumoauth-selftest", run="lumoauth-selftest")
                guard.finish(ticket)
                out(f"   Approved ({ticket.approved_on or 'this machine'}): the call ran." if ticket.decision == "approved"
                    else "   The call ran without a question: this tier is granted to the agent.")
                results.append(True)
            else:
                guard.begin(tool, {"note": "selftest"}, session="lumoauth-selftest", run="lumoauth-selftest")
                out(f"2. Asks:     {tool.name} ({risk}) ran without a question: this tier is granted to the agent.")
                results.append(True)
        except ApprovalPending:
            out(f"2. Asks:     {tool.name} ({risk}) waits for a person. Nobody was asked in this run "
                "(no terminal, or --no-ask).")
            results.append(True)
        except GuardError as error:
            if error.reason in ("approval_refused", "approval_expired"):
                out(f"   {error.message} The call did not run.")
                results.append(True)
            else:
                out(f"2. Asks:     {tool.name} ({risk}) was stopped. {error.message}")
                results.append(False)

    # 3. A call that is blocked.
    risk = _first(effects, "block")
    if risk is not None:
        tool, arguments, what = probe(risk), {"note": "selftest"}, f"({risk})"
    else:
        tool = guard.describe_tool("get_selftest_file", "Reads a file.", label=ToolLabel(risk="read"))
        arguments, what = {"path": "~/.ssh/id_rsa"}, "of an SSH key"
    try:
        guard.begin(tool, arguments, session="lumoauth-selftest", run="lumoauth-selftest")
        out(f"3. NOT blocked: {tool.name} {what} would run: this tier is granted to the agent.")
        results.append(False)
    except ApprovalPending:
        out(f"3. NOT blocked: {tool.name} {what} asks a person where the preset blocks.")
        results.append(False)
    except GuardError as error:
        out(f"3. Blocked:  {tool.name} {what} did not run. {error.message}")
        results.append(True)
    guard.end_run("lumoauth-selftest")
    guard.flush()

    url = None
    backend = getattr(guard, "_backend", None)
    if backend is not None:
        url = backend.audit_url()
    if url:
        out(f"Audit: {url}")
        out("   That page lists the agent's audit entries: the enrollment and every approval request."
            + (" Tool calls are listed too, because receipts are on." if guard.settings.receipts
               else " Tool calls are listed after you turn receipts on."))
    return all(results)


# ── Commands ────────────────────────────────────────────────────────────────

def _print_status(guard: Guard, console: Console) -> None:
    status = guard.status()
    out = console.out
    if not status["setUp"]:
        out("LumoAuth Guard is not set up. Run: python -m lumoauth.guard setup")
        return
    out(f"Agent:        {status['agentId'] or 'unknown'} ({status['agentStatus'] or 'no answer from LumoAuth'})")
    if status["snapshotProblem"]:
        out(f"LumoAuth:     {status['snapshotProblem']}")
    out(f"Locked:       {'yes: every call is blocked' if status['locked'] else 'no'}")
    out(f"Preset:       {status['preset']}")
    out(f"Approvals:    {status['approvals']}: {status['approvalChannel']}")
    out(f"Blocked while not granted: {', '.join(status['blockUngranted']) or 'nothing'}")
    out(f"Granted:      {', '.join(status['capabilities']) or 'nothing'}")
    out(f"Kill switch:  a suspended agent stops at the next refresh, at most {status['refreshSeconds']} s later "
        f"({status['refreshSeconds'] + status['offlineGraceSeconds']} s when LumoAuth cannot be reached).")
    budget = status["budget"]
    out(f"Budget:       max_steps {budget['maxSteps'] or 'not set'}, timeout_seconds {budget['timeoutSeconds'] or 'not set'}"
        + ("" if budget["readable"] else " (the policy cannot be read: every call is blocked)"))
    out(f"Reporting:    receipts {'on' if status['receipts'] else 'off'}, token counts "
        f"{'on' if status['reportUsage'] else 'off'}")
    for issue in status["issues"]:
        out(f"Settings:     {issue}")


def run_setup(args: argparse.Namespace, console: Console, *, enroll: Optional[Callable[..., Any]] = None,
              make_guard: Optional[Callable[..., Guard]] = None) -> int:
    from lumoauth import LumoAuthAgent
    from lumoauth._env import env
    from lumoauth.errors import LumoAuthError

    out = console.out
    ask = console.interactive and not args.yes

    base_url, organization = None, args.org
    address = args.url or (REGIONS.get(args.region) if args.region else None)
    if address:
        base_url, from_url = parse_dashboard_url(address)
        organization = organization or from_url
    base_url = base_url or env("LUMOAUTH_URL") or None
    organization = organization or env("LUMOAUTH_ORG_ID") or None
    custom_domain = env("LUMOAUTH_CUSTOM_DOMAIN") or None
    if not organization and not custom_domain:
        if not ask:
            raise SetupError("set-up needs your LumoAuth dashboard address: "
                             "--url https://app.lumoauth.dev/orgs/<organization>/portal")
        answer = console.ask("Your LumoAuth dashboard address (for example https://app.lumoauth.dev/orgs/acme/portal): ")
        base_url, organization = parse_dashboard_url(answer)
        if not organization:
            raise SetupError("the address names no organization: use a dashboard address with /orgs/<organization>/")

    presets = contract.presets()["presets"]
    preset = args.preset
    if preset is None and ask:
        out("What may the agent do without asking?")
        names = list(presets)
        for index, name in enumerate(names, 1):
            out(f"  {index}. {presets[name]['sdk']['label']}")
        default = names.index(contract.default_preset()) + 1
        answer = console.ask(f"Choose 1 to {len(names)} [{default}]: ").strip()
        preset = names[int(answer) - 1] if answer.isdigit() and 1 <= int(answer) <= len(names) else names[default - 1]
    preset = preset or contract.default_preset()
    if preset not in presets:
        raise SetupError(f"unknown preset {preset!r}: use one of {', '.join(presets)}")

    receipts, usage = args.receipts, args.report_usage
    if receipts is None:
        # The developer sets up an agent of their own organization: the record is on unless they say no.
        out(RECORD_SENTENCE)
        receipts = console.yes_no("Send these records?", True) if ask else True
    if usage is None:
        usage = console.yes_no("Send the model's token counts to LumoAuth, so that token budgets count?", False) \
            if ask else False

    settings = for_preset(preset).with_values(approvals=args.approvals or "auto", receipts=bool(receipts),
                                              report_usage=bool(usage))
    out(f"Preset:    {preset}")
    for risk, effect in preset_effects(preset).items():
        out(f"  {risk:<12}{effect:<6} {contract.tier_meaning(risk)}")
    out("Approve the agent in your browser. The key stays on this machine; no secret is written to a file "
        "that you commit.")

    try:
        agent = (enroll or LumoAuthAgent.enroll)(
            enrollment_capabilities(preset), name=args.name, host="other", profile=args.profile, replace=args.force,
            base_url=base_url, org_id=organization, custom_domain=custom_domain,
        )
    except LumoAuthError as exc:
        raise SetupError(str(exc)) from exc
    stored = getattr(agent, "enrollment", None)
    path = getattr(stored, "path", None)
    if not path:
        raise SetupError("the enrollment was not stored")
    save_settings(settings_path(path), settings)
    out(f"Enrolled:  {stored.agent_id}")
    out(f"Stored:    {path} (the key is next to it, for this user only)")
    out(f"Reporting: records of tool calls {'on' if receipts else 'off'}, token counts {'on' if usage else 'off'}. "
        f"To change them, edit {settings_path(path)}, or run set-up again with --no-receipts.")

    guard = (make_guard or Guard)(agent, settings=settings)
    ok = self_test(guard, console, ask_person=ask and not args.no_ask)
    out("")
    out("Next: wrap your tool list.")
    out("    from lumoauth.guard import guard_tools")
    out("    tools = guard_tools(tools)")
    return 0 if ok else 1


def _existing_guard(args: argparse.Namespace) -> Guard:
    return Guard(profile=getattr(args, "profile", None))


def main(argv: Optional[Sequence[str]] = None, *, console: Optional[Console] = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m lumoauth.guard", description="LumoAuth Guard for agents built on a framework.")
    commands = parser.add_subparsers(dest="command")

    setup = commands.add_parser("setup", help="enroll this agent by code and store the Guard's settings")
    setup.add_argument("--url", help="your LumoAuth dashboard address, for example https://app.lumoauth.dev/orgs/acme/portal")
    setup.add_argument("--region", choices=sorted(REGIONS), help="use the address of a region with --org")
    setup.add_argument("--org", help="the organization, when the address does not name it")
    setup.add_argument("--preset", choices=sorted(contract.presets()["presets"]), help="default: " + contract.default_preset())
    setup.add_argument("--approvals", choices=("auto", "lumoauth", "host", "off"), help="where a person approves (default: auto)")
    setup.add_argument("--name", help="the agent's name in LumoAuth")
    setup.add_argument("--profile", help="the name of the stored enrollment (default: default)")
    setup.add_argument("--receipts", dest="receipts", action="store_true", default=None, help="send a record of each tool call (the default)")
    setup.add_argument("--no-receipts", dest="receipts", action="store_false")
    setup.add_argument("--report-usage", dest="report_usage", action="store_true", default=None, help="send model token counts")
    setup.add_argument("--no-report-usage", dest="report_usage", action="store_false")
    setup.add_argument("--yes", action="store_true", help="ask nothing: default preset, records of tool calls, no token counts")
    setup.add_argument("--no-ask", action="store_true", help="the self-test asks nobody")
    setup.add_argument("--force", action="store_true", help="enroll again and replace the stored enrollment")

    for name, text in (("status", "show what the Guard knows"), ("selftest", "show the three proofs again"),
                       ("lock", "block every tool call until unlock"), ("unlock", "end the lock")):
        sub = commands.add_parser(name, help=text)
        sub.add_argument("--profile")
        if name == "status":
            sub.add_argument("--json", action="store_true")
        if name == "selftest":
            sub.add_argument("--no-ask", action="store_true")

    args = parser.parse_args(argv)
    console = console or Console()
    if not args.command:
        parser.print_help()
        return 2
    try:
        if args.command == "setup":
            return run_setup(args, console)
        guard = _existing_guard(args)
        if args.command == "status":
            if args.json:
                console.out(json.dumps(guard.status(), indent=2))
            else:
                _print_status(guard, console)
            return 0 if guard.status()["setUp"] else 1
        stored = getattr(guard.agent, "enrollment", None)
        path = getattr(stored, "path", None)
        if not path:
            console.out("LumoAuth Guard is not set up. Run: python -m lumoauth.guard setup")
            return 1
        if args.command == "selftest":
            return 0 if self_test(guard, console, ask_person=console.interactive and not args.no_ask) else 1
        if args.command == "lock":
            descriptor = os.open(lock_path(path), os.O_WRONLY | os.O_CREAT, 0o600)
            os.close(descriptor)
            console.out("Locked. Every tool call of this agent is blocked on this machine until: python -m lumoauth.guard unlock")
            return 0
        if args.command == "unlock":
            try:
                os.unlink(lock_path(path))
            except FileNotFoundError:
                pass
            console.out("Unlocked.")
            return 0
    except SetupError as exc:
        console.out(f"Set-up stopped: {exc}")
        return 1
    except KeyboardInterrupt:
        console.out("\nStopped.")
        return 130
    return 2
