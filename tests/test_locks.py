"""Tests for the quarantine / lock subsystem."""

from __future__ import annotations

import json
import threading
import time

import pytest

from emeraldeye.audit import AuditLog
from emeraldeye.locks import LockStore
from emeraldeye.pinning import KnownAgentsStore
from emeraldeye.repl import (
    OperatorREPL, _cmd_info, _cmd_list, _cmd_lock, _cmd_locks,
    _cmd_run, _cmd_shell, _cmd_unlock,
)
from emeraldeye.tags import TagStore


class StubState:
    def __init__(self, agent_id, hostname):
        self.agent_id = agent_id
        self.hostname = hostname
        self.metadata = {
            "id": agent_id, "hostname": hostname, "platform": "Linux 6.1",
            "user": "deploy", "agent_version": "1.1.0",
        }
        self.connected_at = time.time() - 5
        self.last_knock = time.time()
        self.addy = ("10.0.0.1", 5001)

    @property
    def is_stale(self):
        return False


class StubServer:
    def __init__(self, tmp_path):
        self.ping_lock = threading.Lock()
        self.ping_threads = {}
        self.tags = TagStore(str(tmp_path / "tags.json"))
        self.known_agents = KnownAgentsStore(str(tmp_path / "known.json"))
        self.locks = LockStore(str(tmp_path / "agent_locks.json"))
        self.audit = AuditLog(str(tmp_path / "audit.log"))
        self.cert_dir = str(tmp_path)
        self.sessions_called: list = []

    def session(self, addy, mode=None, agent_id=None, **kwargs):
        self.sessions_called.append((addy, mode, agent_id, kwargs))
        return {"exit": 0, "stdout": b"ok\n", "stderr": b"",
                "duration_ms": 1, "timed_out": False}


@pytest.fixture
def repl(tmp_path):
    s = StubServer(tmp_path)
    state = StubState("a3f1c0de" + "0" * 24, "web-01")
    s.ping_threads[state.addy] = state
    return OperatorREPL(s)


def test_lock_store_persists_reason(tmp_path):
    store = LockStore(str(tmp_path / "locks.json"))
    store.lock("abc", reason="draining for hardware swap")
    again = LockStore(str(tmp_path / "locks.json"))
    entry = again.get("abc")
    assert entry["reason"] == "draining for hardware swap"
    assert entry["locked_at"] > 0


def test_lock_store_unlock_returns_false_when_absent(tmp_path):
    store = LockStore(str(tmp_path / "locks.json"))
    assert store.unlock("nope") is False


def test_lock_store_empty_agent_id_is_ignored(tmp_path):
    store = LockStore(str(tmp_path / "locks.json"))
    assert store.lock("", reason="x") == {}
    assert store.is_locked("") is False


def test_lock_store_recovers_from_corrupt_file(tmp_path):
    path = tmp_path / "locks.json"
    path.write_text("not json")
    store = LockStore(str(path))
    assert store.all() == {}


def test_lock_verb_records_reason(repl, capsys):
    _cmd_lock(repl, ["web-01", "incident", "in", "progress"])
    out = capsys.readouterr().out
    assert "locked web-01" in out
    entry = repl.server.locks.get("a3f1c0de" + "0" * 24)
    assert entry["reason"] == "incident in progress"


def test_unlock_verb_clears_entry(repl, capsys):
    _cmd_lock(repl, ["web-01"])
    capsys.readouterr()
    _cmd_unlock(repl, ["web-01"])
    out = capsys.readouterr().out
    assert "unlocked web-01" in out
    assert not repl.server.locks.is_locked("a3f1c0de" + "0" * 24)


def test_locks_verb_lists_quarantined(repl, capsys):
    _cmd_lock(repl, ["web-01", "draining"])
    capsys.readouterr()
    _cmd_locks(repl, [])
    out = capsys.readouterr().out
    assert "draining" in out


def test_locks_verb_json(repl, capsys):
    _cmd_lock(repl, ["web-01", "draining"])
    capsys.readouterr()
    _cmd_locks(repl, ["-j"])
    rows = json.loads(capsys.readouterr().out.strip())
    assert rows[0]["reason"] == "draining"


def test_run_skips_locked_hosts_without_force(repl, capsys):
    _cmd_lock(repl, ["web-01", "draining"])
    capsys.readouterr()
    _cmd_run(repl, ["web-01", "uptime"])
    out = capsys.readouterr().out
    assert "skipping locked" in out
    assert repl.server.sessions_called == [], "no session must be opened"


def test_run_force_overrides_lock(repl, capsys):
    _cmd_lock(repl, ["web-01", "draining"])
    capsys.readouterr()
    _cmd_run(repl, ["--force", "web-01", "uptime"])
    out = capsys.readouterr().out
    assert "--force" in out
    assert len(repl.server.sessions_called) == 1


def test_shell_refuses_when_locked(repl, capsys):
    _cmd_lock(repl, ["web-01", "draining"])
    capsys.readouterr()
    _cmd_shell(repl, ["web-01"])
    assert repl.server.sessions_called == []


def test_ls_json_marks_locked_host(repl, capsys):
    _cmd_lock(repl, ["web-01", "draining"])
    capsys.readouterr()
    _cmd_list(repl, ["-j"])
    rows = json.loads(capsys.readouterr().out.strip())
    assert rows[0]["locked"] is True


def test_info_shows_lock_reason(repl, capsys):
    _cmd_lock(repl, ["web-01", "draining"])
    capsys.readouterr()
    _cmd_info(repl, ["web-01"])
    out = capsys.readouterr().out
    assert "draining" in out


def test_info_json_includes_lock(repl, capsys):
    _cmd_lock(repl, ["web-01", "draining"])
    capsys.readouterr()
    _cmd_info(repl, ["-j", "web-01"])
    rows = json.loads(capsys.readouterr().out.strip())
    assert rows[0]["lock"]["reason"] == "draining"


def test_lock_event_written_to_audit(repl, capsys):
    _cmd_lock(repl, ["web-01", "draining"])
    capsys.readouterr()
    with open(repl.server.audit.path) as f:
        lines = [json.loads(line) for line in f if line.strip()]
    assert any(rec["event"] == "lock" and rec.get("reason") == "draining"
               for rec in lines)
