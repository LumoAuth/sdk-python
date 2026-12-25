"""Set-up, the self-test with its three proofs, status, lock and unlock."""

from __future__ import annotations

import argparse
import json
import os
from types import SimpleNamespace

import pytest

from lumoauth.guard import Guard, ToolBlocked
from lumoauth.guard import setup as guard_setup
from lumoauth.guard.settings import load_settings, lock_path, settings_path
from lumoauth.guard.testing import FakeBackend, FakeClock, RecordingApprover


class FakeConsole(guard_setup.Console):
    def __init__(self, answers=(), interactive=False):
        super().__init__(interactive=interactive)
        self.lines = []
        self.questions = []
        self._answers = list(answers)

    def out(self, text=""):
        self.lines.append(text)

    def ask(self, question):
        self.questions.append(question)
        return self._answers.pop(0) if self._answers else ""

    @property
    def text(self):
        return "\n".join(self.lines)


def arguments(**values):
    base = dict(url="https://app.lumoauth.dev/orgs/acme/portal", region=None, org=None, preset=None, approvals=None,
                name=None, profile=None, receipts=None, report_usage=None, yes=False, no_ask=False, force=False)
    base.update(values)
    return argparse.Namespace(**base)


class Enrollment:
    """Plays LumoAuthAgent.enroll: keeps what set-up sent and stores an enrollment file."""

    def __init__(self, folder, granted=None):
        self.folder = folder
        self.granted = granted
        self.calls = []

    def __call__(self, capabilities, **options):
        self.calls.append((capabilities, options))
        path = os.path.join(self.folder, "default.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"agent_id": "agt_test"}, handle)
        with open(os.path.join(self.folder, "default.key.pem"), "w", encoding="utf-8") as handle:
            handle.write("-----BEGIN PRIVATE KEY-----\nnot a key\n-----END PRIVATE KEY-----\n")
        granted = self.granted
        if granted is None:
            granted = [entry["scope"] for entry in capabilities if entry["checked"]]
        self.backend = FakeBackend(granted)
        enrollment = SimpleNamespace(path=path, key_path=os.path.join(self.folder, "default.key.pem"),
                                     agent_id="agt_test", agent_url="https://app.lumoauth.dev/orgs/acme/portal/agents/1",
                                     owner_user_id="usr_1")
        return SimpleNamespace(enrollment=enrollment)

    def guard(self, approver=None):
        def make(agent, settings):
            clock = FakeClock()
            return Guard(agent, settings=settings, backend=self.backend, approver=approver, clock=clock,
                         sleep=clock.sleep, notify=lambda _message: None)
        return make


def run(tmp_path, console=None, approver=None, granted=None, **values):
    enroll = Enrollment(str(tmp_path), granted)
    console = console or FakeConsole()
    code = guard_setup.run_setup(arguments(**values), console, enroll=enroll, make_guard=enroll.guard(approver))
    return code, console, enroll


def test_the_checklist_of_each_preset_is_the_six_tier_capabilities():
    observer = guard_setup.enrollment_capabilities("observer")
    assert [entry["scope"] for entry in observer] == [
        "tier:read", "tier:write", "tier:execute", "tier:external", "tier:destructive", "tier:admin"]
    assert [entry["scope"] for entry in observer if entry["checked"]] == ["tier:read"]
    assert observer[0]["label"] == "Tools that only read" and observer[0]["risk"] == "read"
    builder = guard_setup.enrollment_capabilities("builder")
    assert [entry["scope"] for entry in builder if entry["checked"]] == ["tier:read", "tier:write", "tier:execute"]


def test_the_default_set_up_allows_reads_asks_for_writes_and_blocks_destructive_calls():
    assert guard_setup.preset_effects("observer") == {
        "read": "allow", "write": "ask", "execute": "ask", "external": "ask", "destructive": "block", "admin": "block"}


def test_a_dashboard_address_gives_the_deployment_and_the_organization():
    assert guard_setup.parse_dashboard_url("https://app.lumoauth.dev/orgs/acme/portal") == ("https://app.lumoauth.dev", "acme")
    assert guard_setup.parse_dashboard_url("app.lumoauth.dev/orgs/acme") == ("https://app.lumoauth.dev", "acme")
    with pytest.raises(guard_setup.SetupError):
        guard_setup.parse_dashboard_url("ftp://example.com/orgs/acme")


def test_set_up_without_questions_enrolls_by_code_and_says_what_it_reports(tmp_path):
    code, console, enroll = run(tmp_path, yes=True)
    assert code == 0, console.text
    capabilities, options = enroll.calls[0]
    assert options["host"] == "other" and options["org_id"] == "acme"
    assert options["base_url"] == "https://app.lumoauth.dev" and options["replace"] is False
    assert [entry["scope"] for entry in capabilities if entry["checked"]] == ["tier:read"]
    assert console.questions == []

    stored = json.loads(open(settings_path(str(tmp_path / "default.json")), encoding="utf-8").read())
    assert stored["preset"] == "observer" and stored["approvals"] == "auto"
    # The record is on, set-up says in one sentence what is sent, and names the way to say no.
    assert stored["receipts"] is True and stored["reportUsage"] is False
    assert guard_setup.RECORD_SENTENCE in console.text and "--no-receipts" in console.text
    assert stored["blockUngranted"] == ["destructive", "admin"]
    mode = os.stat(settings_path(str(tmp_path / "default.json"))).st_mode & 0o777
    assert mode == 0o600


def test_the_self_test_shows_the_three_proofs_and_the_audit_address(tmp_path):
    code, console, _enroll = run(tmp_path, yes=True)
    assert code == 0
    text = console.text
    assert "1. Allowed:  get_selftest_note (read) ran." in text
    assert "2. Asks:     update_selftest_note (write) waits for a person." in text
    assert "3. Blocked:  delete_selftest_note (destructive) did not run." in text
    assert "Audit: " in text
    assert "guard_tools(tools)" in text


def test_the_self_test_asks_the_person_at_the_terminal_and_runs_the_approved_call(tmp_path):
    approver = RecordingApprover(True)
    console = FakeConsole(answers=["", "n", "n"], interactive=True)
    code, console, _enroll = run(tmp_path, console=console, approver=approver, approvals="host")
    assert code == 0, console.text
    assert len(approver.requests) == 1
    assert approver.requests[0].title == "Allow update_selftest_note?"
    assert "the call ran." in console.text


def test_a_refused_self_test_question_still_counts_as_a_call_that_waited(tmp_path):
    approver = RecordingApprover(False)
    console = FakeConsole(answers=["", "n", "n"], interactive=True)
    code, console, _enroll = run(tmp_path, console=console, approver=approver, approvals="host")
    assert code == 0, console.text
    assert "The call did not run." in console.text


def test_set_up_asks_the_preset_and_the_two_reporting_questions_and_the_developer_can_say_no(tmp_path):
    console = FakeConsole(answers=["2", "n", "y"], interactive=True)
    code, console, enroll = run(tmp_path, console=console, approver=RecordingApprover(True), approvals="host")
    assert code == 0, console.text
    assert len(console.questions) == 3
    assert "[Y/n]" in console.questions[1] and "[y/N]" in console.questions[2]
    assert guard_setup.RECORD_SENTENCE in console.text
    stored = load_settings(settings_path(str(tmp_path / "default.json")))
    assert stored.preset == "assistant" and stored.receipts is False and stored.report_usage is True
    capabilities, _options = enroll.calls[0]
    assert [entry["scope"] for entry in capabilities if entry["checked"]] == ["tier:read", "tier:write"]


def test_flags_answer_the_reporting_questions(tmp_path):
    code, console, _enroll = run(tmp_path, yes=True, receipts=True, report_usage=False)
    assert code == 0
    stored = load_settings(settings_path(str(tmp_path / "default.json")))
    assert stored.receipts is True and stored.report_usage is False
    assert "records of tool calls on, token counts off" in console.text


def test_no_receipts_turns_the_record_off_and_a_guard_without_set_up_sends_nothing(tmp_path):
    code, console, _enroll = run(tmp_path, yes=True, receipts=False)
    assert code == 0
    assert load_settings(settings_path(str(tmp_path / "default.json"))).receipts is False
    assert "records of tool calls off" in console.text
    # No settings file: nobody was told, so nothing is sent.
    assert load_settings(str(tmp_path / "missing.guard.json")).receipts is False


def test_the_self_test_fails_when_the_person_granted_less_than_the_preset_allows(tmp_path):
    code, console, _enroll = run(tmp_path, yes=True, granted=[])
    assert code == 1
    assert "1. NOT allowed: get_selftest_note (read) asks a person." in console.text


def test_the_self_test_fails_when_a_tier_that_the_preset_blocks_is_granted(tmp_path):
    code, console, _enroll = run(tmp_path, yes=True, granted=["tier:read", "tier:destructive"])
    assert code == 1
    assert "3. NOT blocked: delete_selftest_note (destructive) would run" in console.text


def test_the_builder_preset_shows_a_hard_rule_as_its_third_proof(tmp_path):
    code, console, _enroll = run(tmp_path, yes=True, preset="builder")
    assert code == 0, console.text
    assert "3. Blocked:  get_selftest_file of an SSH key did not run." in console.text


def test_set_up_needs_the_address_when_nobody_can_be_asked(tmp_path, monkeypatch):
    for name in ("LUMOAUTH_URL", "LUMOAUTH_ORG_ID", "LUMOAUTH_CUSTOM_DOMAIN"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(guard_setup.SetupError):
        run(tmp_path, yes=True, url=None)


def test_the_lock_file_blocks_every_call_and_unlock_ends_it(tmp_path):
    _code, _console, enroll = run(tmp_path, yes=True)
    path = str(tmp_path / "default.json")
    agent = SimpleNamespace(enrollment=SimpleNamespace(path=path, key_path=str(tmp_path / "default.key.pem"),
                                                       agent_id="agt_test", agent_url=None, owner_user_id=None))
    clock = FakeClock()
    guard = Guard(agent, backend=enroll.backend, clock=clock, sleep=clock.sleep, notify=lambda _message: None)

    def get_weather(city: str) -> str:
        return "sunny"

    (weather,) = guard.tools([get_weather])
    assert weather("Paris") == "sunny"
    open(lock_path(path), "w", encoding="utf-8").close()
    # A locked Guard asks LumoAuth nothing, also when its copy of the permissions is old.
    clock.sleep(3600)
    asked = enroll.backend.snapshot_requests
    with pytest.raises(ToolBlocked) as stopped:
        weather("Paris")
    assert stopped.value.reason == "locked"
    assert enroll.backend.snapshot_requests == asked
    os.unlink(lock_path(path))
    assert weather("Paris") == "sunny"


def test_no_option_of_set_up_turns_certificate_checks_off(tmp_path, capsys):
    """A deployment with its own certificate authority is trusted through REQUESTS_CA_BUNDLE."""
    with pytest.raises(SystemExit) as stopped:
        guard_setup.main(["setup", "--insecure"])
    assert stopped.value.code == 2 and "--insecure" in capsys.readouterr().err
    _code, _console, enroll = run(tmp_path, yes=True, no_ask=True)
    assert "skip_cert_validation" not in enroll.calls[0][1]
