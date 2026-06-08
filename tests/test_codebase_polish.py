"""Codebase-derived polish: ls --all, prune --dry-run, run -j, --script -c."""

from __future__ import annotations

import io
import json
import threading
import time

import pytest

from emeraldeye.pinning import KnownAgentsStore
from emeraldeye.repl import (
    OperatorREPL, _cmd_list, _cmd_prune, _cmd_run,
)
from emeraldeye.server import STALE_SECS as _STALE_SECS, parse_args
from emeraldeye.tags import TagStore


class _Sock:
    def close(self):
        pass


class StubState:
    def __init__(self, agent_id, hostname, last_knock=None):
        self.agent_id = agent_id
        self.hostname = hostname
        self.metadata = {
            "id": agent_id, "hostname": hostname, "platform": "Linux 6.1",
            "user": "deploy", "agent_version": "1.1.0",
        }
        self.connected_at = time.time() - 10
        self.last_knock = last_knock if last_knock is not None else time.time()
        self.addy = ("10.0.0.1", 5001)
        self.con = _Sock()
        self.stop = threading.Event()

    @property
    def is_stale(self):
        return time.time() - self.last_knock > _STALE_SECS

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
def server(tmp_path):
    return StubServer(tmp_path)


# ---------------------------------------------------------------------------
# ls --all
# ---------------------------------------------------------------------------

def test_ls_all_includes_offline_pinned_hosts(tmp_path, server, capsys):
    # An offline-but-pinned host.
    server.known_agents.remember("dead0000" + "0" * 28, "abc123", hostname="ghost")
    repl = OperatorREPL(server)
    _cmd_list(repl, ["--all"])
    out = capsys.readouterr().out
    assert "ghost" in out
    # Title flips when --all is used so the operator can tell at a glance.
    assert "All known" in out


def test_ls_without_all_omits_offline_pinned(server, capsys):
    server.known_agents.remember("dead0000" + "0" * 28, "abc123", hostname="ghost")
    repl = OperatorREPL(server)
    _cmd_list(repl, [])
    out = capsys.readouterr().out
    assert "ghost" not in out


def test_ls_all_json_marks_connected_false(server, capsys):
    server.known_agents.remember("dead0000" + "0" * 28, "abc123", hostname="ghost")
    repl = OperatorREPL(server)
    _cmd_list(repl, ["-a", "-j"])
    rows = json.loads(capsys.readouterr().out.strip())
    assert len(rows) == 1
    assert rows[0]["hostname"] == "ghost"
    assert rows[0]["connected"] is False


def test_ls_all_does_not_duplicate_live_agent(server, capsys):
    state = StubState("a3f1c0de" + "0" * 24, "web-01")
    server.ping_threads[state.addy] = state
    # Same agent_id is in the pin store from a previous handshake.
    server.known_agents.remember(state.agent_id, "fp", hostname="web-01")
    repl = OperatorREPL(server)
    _cmd_list(repl, ["--all", "-j"])
    rows = json.loads(capsys.readouterr().out.strip())
    assert len(rows) == 1
    assert rows[0]["connected"] is True


# ---------------------------------------------------------------------------
# prune --dry-run
# ---------------------------------------------------------------------------

def test_prune_dry_run_does_not_remove(server, capsys):
    stale = StubState("dead0000" + "0" * 24, "dead-host",
                      last_knock=time.time() - (_STALE_SECS + 1))
    server.ping_threads[stale.addy] = stale
    repl = OperatorREPL(server)
    _cmd_prune(repl, ["--dry-run"])
    out = capsys.readouterr().out
    assert "would prune dead-host" in out
    assert stale.addy in server.ping_threads


def test_prune_dry_run_short_flag(server, capsys):
    stale = StubState("dead0000" + "0" * 24, "dead-host",
                      last_knock=time.time() - (_STALE_SECS + 1))
    server.ping_threads[stale.addy] = stale
    repl = OperatorREPL(server)
    _cmd_prune(repl, ["-n"])
    assert stale.addy in server.ping_threads


def test_prune_actually_removes_without_flag(server, capsys):
    stale = StubState("dead0000" + "0" * 24, "dead-host",
                      last_knock=time.time() - (_STALE_SECS + 1))
    server.ping_threads[stale.addy] = stale
    repl = OperatorREPL(server)
    _cmd_prune(repl, [])
    assert stale.addy not in server.ping_threads


# ---------------------------------------------------------------------------
# run -j
# ---------------------------------------------------------------------------

def test_run_json_emits_array(server, monkeypatch, capsys):
    state = StubState("a3f1c0de" + "0" * 24, "web-01")
    server.ping_threads[state.addy] = state

    def fake_session(addy, mode=None, agent_id=None, cmd=None, **_):
        return {
            "exit": 0, "stdout": b"ok\n", "stderr": b"",
            "duration_ms": 12, "timed_out": False,
        }

    server.session = fake_session  # type: ignore[attr-defined]
    repl = OperatorREPL(server)
    repl.last_listing = [state.addy]
    _cmd_run(repl, ["-j", "0", "uptime"])
    rows = json.loads(capsys.readouterr().out.strip())
    assert rows == [{
        "host": "web-01", "exit": 0, "duration_ms": 12,
        "timed_out": False, "stdout": "ok\n", "stderr": "",
    }]


def test_run_json_captures_session_error(server, capsys):
    state = StubState("a3f1c0de" + "0" * 24, "web-01")
    server.ping_threads[state.addy] = state

    def boom(*a, **kw):
        raise RuntimeError("handshake failed")

    server.session = boom  # type: ignore[attr-defined]
    repl = OperatorREPL(server)
    repl.last_listing = [state.addy]
    _cmd_run(repl, ["--json", "0", "true"])
    rows = json.loads(capsys.readouterr().out.strip())
    assert rows[0]["host"] == "web-01"
    assert "handshake failed" in rows[0]["error"]


# ---------------------------------------------------------------------------
# --script / -c CLI plumbing
# ---------------------------------------------------------------------------

def test_command_cli_flag_parses():
    args = parse_args(["--psk", "x", "--cert-dir", "/tmp", "-c", "ls"])
    assert args.command == "ls"


def test_command_long_form_parses():
    args = parse_args([
        "--psk", "x", "--cert-dir", "/tmp", "--command", "status -j",
    ])
    assert args.command == "status -j"
