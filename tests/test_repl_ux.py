"""Tests for the JSON output flag, history, and persistent aliases."""

from __future__ import annotations

import json
import threading

import pytest

from emeraldeye.aliases import AliasStore
from emeraldeye.repl import (
    OperatorREPL, _cmd_alias, _cmd_history,
    _cmd_list, _cmd_status, _cmd_unalias,
)
from emeraldeye.pinning import KnownAgentsStore
from emeraldeye.tags import TagStore


class _Sock:
    def close(self):
        pass


class StubState:
    def __init__(self, agent_id, hostname, platform="Linux 6.1", agent_version="1.1.0"):
        import time
        self.agent_id = agent_id
        self.hostname = hostname
        self.metadata = {
            "id": agent_id, "hostname": hostname, "platform": platform,
            "user": "deploy", "agent_version": agent_version,
        }
        self.connected_at = time.time() - 10
        self.last_knock = time.time()
        self.addy = ("10.0.0.1", 5001)

    @property
    def is_stale(self):
        return False

    def close(self):
        pass


class StubServer:
    def __init__(self, tmp_path):
        self.ping_lock = threading.Lock()
        self.ping_threads = {}
        self.tags = TagStore(str(tmp_path / "tags.json"))
        self.known_agents = KnownAgentsStore(str(tmp_path / "known.json"))
        self.cert_dir = str(tmp_path)


@pytest.fixture
def repl(tmp_path):
    s = StubServer(tmp_path)
    state = StubState("a3f1c0de" + "0" * 24, "web-01")
    s.ping_threads[state.addy] = state
    s.tags.add(state.agent_id, ["prod", "web"])
    return OperatorREPL(s)


# ---------------------------------------------------------------------------
# --json output
# ---------------------------------------------------------------------------

def test_ls_json_prints_array(repl, capsys):
    _cmd_list(repl, ["--json"])
    out = capsys.readouterr().out.strip()
    rows = json.loads(out)
    assert isinstance(rows, list) and len(rows) == 1
    row = rows[0]
    assert row["hostname"] == "web-01"
    assert row["agent_id"].startswith("a3f1c0de")
    assert row["tags"] == ["prod", "web"]
    assert row["stale"] is False


def test_ls_short_json_flag(repl, capsys):
    _cmd_list(repl, ["-j"])
    rows = json.loads(capsys.readouterr().out.strip())
    assert len(rows) == 1


def test_status_json_object(repl, capsys):
    _cmd_status(repl, ["--json"])
    obj = json.loads(capsys.readouterr().out.strip())
    assert obj["total"] == 1
    assert obj["online"] == 1
    assert obj["offline"] == 0
    assert obj["tags"] == {"prod": 1, "web": 1}
    assert "Linux 6.1" in obj["platforms"]


# ---------------------------------------------------------------------------
# History
# ---------------------------------------------------------------------------

def test_execute_records_history(repl):
    repl.execute("ls")
    repl.execute("status")
    repl.execute("# comment")  # comments should not record
    assert repl.history == ["ls", "status"]


def test_history_verb_prints_recent(repl, capsys):
    repl.execute("ls")
    repl.execute("status")
    _cmd_history(repl, [])
    out = capsys.readouterr().out
    assert "ls" in out
    assert "status" in out


def test_history_verb_respects_n(repl, capsys):
    for cmd in ("ls", "status", "tags"):
        repl.execute(cmd)
    capsys.readouterr()
    _cmd_history(repl, ["1"])
    out = capsys.readouterr().out
    # Only one line of history printed.
    assert out.count("\n") == 1
    assert "tags" in out


def test_history_empty_message(repl, capsys):
    _cmd_history(repl, [])
    out = capsys.readouterr().out
    assert "empty" in out


# ---------------------------------------------------------------------------
# Aliases
# ---------------------------------------------------------------------------

def test_alias_set_and_list(repl, capsys):
    _cmd_alias(repl, ["w", "ls"])
    capsys.readouterr()
    _cmd_alias(repl, [])
    out = capsys.readouterr().out
    assert "w" in out and "ls" in out


def test_alias_expands_on_execute(repl, capsys):
    repl.aliases.set("w", "ls --json")
    repl.execute("w")
    out = capsys.readouterr().out
    rows = json.loads(out.strip())
    assert isinstance(rows, list)


def test_alias_persists_across_instances(tmp_path):
    server = StubServer(tmp_path)
    state = StubState("aaaa" + "0" * 28, "h")
    server.ping_threads[state.addy] = state
    r1 = OperatorREPL(server)
    r1.aliases.set("w", "ls")
    # Re-construct: should load the persisted alias.
    r2 = OperatorREPL(server)
    assert r2.aliases.expand("w") == "ls"


def test_alias_cannot_shadow_builtin(repl, capsys):
    _cmd_alias(repl, ["ls", "status"])
    out = capsys.readouterr().out
    assert "refusing" in out
    assert repl.aliases.expand("ls") is None


def test_unalias_removes(repl, capsys):
    repl.aliases.set("w", "ls")
    _cmd_unalias(repl, ["w"])
    assert repl.aliases.expand("w") is None
    out = capsys.readouterr().out
    assert "removed" in out


def test_unalias_unknown(repl, capsys):
    _cmd_unalias(repl, ["nope"])
    out = capsys.readouterr().out
    assert "no such alias" in out


def test_alias_chain_passes_extra_args(repl, capsys):
    """An alias is a prefix; user-supplied args append to the expansion."""
    repl.aliases.set("st", "status")
    repl.execute("st --json")
    out = capsys.readouterr().out.strip()
    obj = json.loads(out)
    assert "total" in obj


def test_alias_store_ignores_corrupt_file(tmp_path):
    path = tmp_path / "aliases.json"
    path.write_text("not json")
    store = AliasStore(str(path))
    assert store.all() == {}


def test_execute_returns_false_on_quit(repl):
    assert repl.execute("quit") is False
    assert repl.execute("exit") is False
    assert repl.execute("q") is False
    assert repl.execute("ls") is True
