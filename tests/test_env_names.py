"""One set of environment names (``sdk-contract/env.json``).

The standard name is read first. A name of an earlier release is read only
when the standard name is unset or empty.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from conftest import FakeResponse, contract_path
from lumoauth import LumoAuth, LumoAuthAgent, LumoAuthConfigError
from lumoauth._env import LEGACY_NAMES, env, env_flag

_path = contract_path("env.json")
if _path is None:
    pytest.skip("sdk-contract/env.json not found", allow_module_level=True)
CONTRACT = json.loads(_path.read_text(encoding="utf-8"))
NAMES = CONTRACT["names"]


def _entries():
    if isinstance(NAMES, dict):
        return [dict(entry, name=name) for name, entry in NAMES.items()]
    return NAMES


PYTHON = [entry for entry in _entries() if "python" in entry.get("read_by", [])]
WITH_LEGACY = [entry for entry in PYTHON if entry.get("legacy")]
SOURCE = Path(__file__).resolve().parents[1] / "src" / "lumoauth"

# Names that the contract lists for Python although this SDK does not read them. There is
# none: `read_by` of env.json names exactly the SDKs that read a name.
NOT_READ: set = set()


# ── The helper ───────────────────────────────────────────────────────


def test_the_legacy_table_is_the_contract():
    expected = {entry["name"]: tuple(entry["legacy"]) for entry in WITH_LEGACY}
    assert LEGACY_NAMES == expected


@pytest.mark.parametrize("entry", WITH_LEGACY, ids=lambda e: e["name"])
def test_the_standard_name_wins(entry):
    values = {entry["name"]: "standard", **{legacy: "legacy" for legacy in entry["legacy"]}}
    assert env(entry["name"], values) == "standard"


@pytest.mark.parametrize("entry", WITH_LEGACY, ids=lambda e: e["name"])
def test_a_legacy_name_alone_works(entry):
    for legacy in entry["legacy"]:
        assert env(entry["name"], {legacy: "legacy-value"}) == "legacy-value"


@pytest.mark.parametrize("entry", WITH_LEGACY, ids=lambda e: e["name"])
def test_an_empty_standard_name_falls_back(entry):
    first = entry["legacy"][0]
    assert env(entry["name"], {entry["name"]: "", first: "legacy-value"}) == "legacy-value"


def test_two_different_values_give_one_warning_without_the_values(monkeypatch, caplog):
    monkeypatch.setattr("lumoauth._env._conflicts_logged", set())
    name, old = "LUMOAUTH_AGENT_CLIENT_SECRET", "AGENT_CLIENT_SECRET"
    with caplog.at_level("DEBUG", logger="lumoauth.env"):
        assert env(name, {name: "same-value", old: "same-value"}) == "same-value"
        assert env(name, {name: "", old: "old-value"}) == "old-value"
        assert caplog.records == []
        for _ in range(2):
            assert env(name, {name: "new-value", old: "old-value"}) == "new-value"
    assert [(r.levelname, r.getMessage()) for r in caplog.records] == [
        ("WARNING", f"{name} and {old} are both set, with different values. {name} is used: remove {old}.")
    ]


def test_legacy_names_are_read_in_the_listed_order(monkeypatch):
    monkeypatch.setitem(LEGACY_NAMES, "LUMOAUTH_EXAMPLE", ("FIRST_NAME", "SECOND_NAME"))
    assert env("LUMOAUTH_EXAMPLE", {"FIRST_NAME": "one", "SECOND_NAME": "two"}) == "one"
    assert env("LUMOAUTH_EXAMPLE", {"FIRST_NAME": "", "SECOND_NAME": "two"}) == "two"


RETIRED = [entry["name"] for entry in CONTRACT.get("retired", [])]


def test_a_retired_name_is_never_read(monkeypatch):
    assert "LUMOAUTH_SECRET_KEY" in RETIRED
    for name in RETIRED:
        monkeypatch.setenv(name, "retired-value")
        assert all(name not in legacy for legacy in LEGACY_NAMES.values())
    monkeypatch.setenv("LUMOAUTH_ORG_ID", "acme")
    client = LumoAuth(client_id="c")
    assert client.auth._client_secret is None
    assert client._http.api_key is None if hasattr(client._http, "api_key") else True
    agent = LumoAuthAgent()
    assert agent.client_secret == "" and agent.access_token is None
    text = _source_text()
    for name in RETIRED:
        assert name not in text, name


def test_no_value_is_none():
    assert env("LUMOAUTH_ORG_ID", {}) is None
    assert env("LUMOAUTH_ORG_ID", {"LUMOAUTH_ORG_ID": "", "LUMO_ORG_ID": ""}) is None


def test_a_flag_is_on_only_for_1_and_true():
    for value in ("1", "true", "TRUE", "True"):
        assert env_flag("LUMOAUTH_REPORT_USAGE", {"LUMOAUTH_REPORT_USAGE": value}) is True
    for value in ("", "0", "false", "no", "yes", "on", "2"):
        assert env_flag("LUMOAUTH_REPORT_USAGE", {"LUMOAUTH_REPORT_USAGE": value}) is False
    assert env_flag("LUMOAUTH_REPORT_USAGE", {}) is False


# ── The clients ──────────────────────────────────────────────────────


def test_the_client_reads_the_standard_names(monkeypatch):
    monkeypatch.setenv("LUMOAUTH_URL", "https://eu.app.lumoauth.dev")
    monkeypatch.setenv("LUMOAUTH_ORG_ID", "acme")
    monkeypatch.setenv("LUMOAUTH_API_KEY", "lmk_env")
    monkeypatch.setenv("LUMOAUTH_CLIENT_ID", "client_env")
    monkeypatch.setenv("LUMOAUTH_CLIENT_SECRET", "secret_env")
    client = LumoAuth()
    assert client.base_url == "https://eu.app.lumoauth.dev" and client.org_id == "acme"
    assert client.auth._client_id == "client_env" and client.auth._client_secret == "secret_env"


def test_the_client_reads_the_legacy_names_when_the_standard_names_are_unset(monkeypatch):
    monkeypatch.setenv("LUMO_ORG_ID", "legacy-org")
    monkeypatch.setenv("LUMO_CLIENT_ID", "legacy-client")
    monkeypatch.setenv("LUMO_CLIENT_SECRET", "legacy-secret")
    client = LumoAuth(api_key="lmk_x")
    assert client.org_id == "legacy-org"
    assert client.auth._client_id == "legacy-client" and client.auth._client_secret == "legacy-secret"


def test_the_standard_name_wins_in_the_client(monkeypatch):
    monkeypatch.setenv("LUMO_ORG_ID", "legacy-org")
    monkeypatch.setenv("LUMOAUTH_ORG_ID", "standard-org")
    monkeypatch.setenv("LUMO_CLIENT_SECRET", "legacy-secret")
    monkeypatch.setenv("LUMOAUTH_CLIENT_SECRET", "standard-secret")
    client = LumoAuth(api_key="lmk_x", client_id="c")
    assert client.org_id == "standard-org" and client.auth._client_secret == "standard-secret"


def test_an_empty_standard_name_falls_back_in_the_client(monkeypatch):
    monkeypatch.setenv("LUMOAUTH_ORG_ID", "")
    monkeypatch.setenv("LUMO_ORG_ID", "legacy-org")
    assert LumoAuth(api_key="lmk_x").org_id == "legacy-org"


def test_an_argument_wins_over_the_environment(monkeypatch):
    monkeypatch.setenv("LUMOAUTH_ORG_ID", "env-org")
    monkeypatch.setenv("LUMOAUTH_AGENT_CLIENT_ID", "agt_env")
    monkeypatch.setenv("LUMOAUTH_AGENT_CLIENT_SECRET", "sec_env")
    assert LumoAuth(api_key="lmk_x", org_id="arg-org").org_id == "arg-org"
    agent = LumoAuthAgent(org_id="arg-org", client_id="agt_arg", client_secret="sec_arg")
    assert (agent.org_id, agent.client_id, agent.client_secret) == ("arg-org", "agt_arg", "sec_arg")


def test_the_agent_reads_the_standard_names(monkeypatch, fake_session):
    monkeypatch.setenv("LUMOAUTH_ORG_ID", "acme")
    monkeypatch.setenv("LUMOAUTH_AGENT_CLIENT_ID", "agt_standard")
    monkeypatch.setenv("LUMOAUTH_AGENT_CLIENT_SECRET", "sec_standard")
    monkeypatch.setenv("AGENT_CLIENT_ID", "agt_legacy")
    monkeypatch.setenv("AGENT_CLIENT_SECRET", "sec_legacy")
    agent = LumoAuthAgent()
    assert (agent.client_id, agent.client_secret) == ("agt_standard", "sec_standard")
    fake_session.queue(FakeResponse(200, {"access_token": "at", "expires_in": 3600}))
    agent.authenticate()
    form = fake_session.last[2]["data"]
    assert form["client_id"] == "agt_standard" and form["client_secret"] == "sec_standard"


def test_the_agent_reads_the_legacy_names_alone(monkeypatch):
    monkeypatch.setenv("LUMO_ORG_ID", "acme")
    monkeypatch.setenv("AGENT_CLIENT_ID", "agt_legacy")
    monkeypatch.setenv("AGENT_CLIENT_SECRET", "sec_legacy")
    agent = LumoAuthAgent()
    assert (agent.org_id, agent.client_id, agent.client_secret) == ("acme", "agt_legacy", "sec_legacy")


def test_an_empty_standard_name_falls_back_in_the_agent(monkeypatch):
    monkeypatch.setenv("LUMOAUTH_ORG_ID", "acme")
    monkeypatch.setenv("LUMOAUTH_AGENT_CLIENT_ID", "")
    monkeypatch.setenv("AGENT_CLIENT_ID", "agt_legacy")
    monkeypatch.setenv("LUMOAUTH_AGENT_CLIENT_SECRET", "")
    monkeypatch.setenv("AGENT_CLIENT_SECRET", "sec_legacy")
    agent = LumoAuthAgent()
    assert (agent.client_id, agent.client_secret) == ("agt_legacy", "sec_legacy")


def test_the_agent_reads_its_key_from_both_names(monkeypatch):
    pytest.importorskip("cryptography", reason="needs cryptography")
    from lumoauth import ClientAssertionSigner

    standard, legacy = ClientAssertionSigner.generate(), ClientAssertionSigner.generate()
    monkeypatch.setenv("LUMOAUTH_ORG_ID", "acme")
    monkeypatch.setenv("LUMOAUTH_AGENT_CLIENT_ID", "agt_1")
    monkeypatch.setenv("AGENT_PRIVATE_KEY", legacy.to_pem())
    monkeypatch.setenv("AGENT_KEY_ID", "legacy-key")
    agent = LumoAuthAgent()
    assert agent.client_assertion_signer is not None and agent.client_assertion_signer.key_id == "legacy-key"
    monkeypatch.setenv("LUMOAUTH_AGENT_PRIVATE_KEY", standard.to_pem())
    monkeypatch.setenv("LUMOAUTH_AGENT_KEY_ID", "standard-key")
    agent = LumoAuthAgent()
    assert agent.client_assertion_signer is not None and agent.client_assertion_signer.key_id == "standard-key"


def test_messages_show_the_standard_names_only(monkeypatch):
    monkeypatch.setenv("LUMOAUTH_ORG_ID", "acme")
    agent = LumoAuthAgent()
    with pytest.raises(LumoAuthConfigError) as raised:
        agent.authenticate()
    text = str(raised.value)
    assert "LUMOAUTH_AGENT_CLIENT_SECRET" in text and "LUMOAUTH_AGENT_PRIVATE_KEY" in text
    for legacy in ("LUMO_ORG_ID", "LUMO_CLIENT", "LUMOAUTH_SECRET_KEY"):
        assert legacy not in text
    assert not re.search(r"(?<!LUMOAUTH_)AGENT_(CLIENT_ID|CLIENT_SECRET|PRIVATE_KEY|KEY_ID)", text)


# ── The source ───────────────────────────────────────────────────────


def _source_text() -> str:
    return "\n".join(
        path.read_text(encoding="utf-8")
        for path in SOURCE.rglob("*.py")
        if "guard" not in path.parts and path.name != "_env.py"
    )


def test_the_source_names_a_legacy_name_only_in_the_helper():
    text = _source_text()
    for entry in WITH_LEGACY:
        for legacy in entry["legacy"]:
            assert not re.search(rf"(?<![A-Z_]){re.escape(legacy)}(?![A-Z_])", text), legacy


def test_every_name_that_the_source_reads_is_in_the_contract():
    read = set(re.findall(r"env(?:_flag)?\(\s*\"([A-Z0-9_]+)\"", _source_text()))
    read |= set(re.findall(r"own\(\"([A-Z0-9_]+)\"\)", _source_text()))
    contract = {entry["name"] for entry in PYTHON}
    assert read <= contract, read - contract
    # Every name that the contract lists for Python is read.
    assert contract - read == NOT_READ
    assert "os.environ" not in _source_text().replace('os.environ["LUMOAUTH_', "")
