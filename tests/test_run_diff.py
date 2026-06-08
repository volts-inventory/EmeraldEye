"""Tests for `run --diff` consensus grouping."""

from __future__ import annotations

import json
import threading
import time

import pytest

from emeraldeye.pinning import KnownAgentsStore
from emeraldeye.repl import OperatorREPL, _cmd_run
from emeraldeye.tags import TagStore


class _Sock:
    def close(self):
        pass


class StubState:
    def __init__(self, agent_id, hostname):
        self.agent_id = agent_id
        self.hostname = hostname
        self.metadata = {
            "id": agent_id, "hostname": hostname, "platform": "Linux 6.1",
            "user": "deploy", "agent_version": "1.1.0",
        }
        self.connected_at = time.time()
        self.last_knock = time.time()
        self.addy = ("10.0.0." + agent_id[0], 5000 + int(agent_id[1:3], 16))
        self.con = _Sock()

    @property
    def is_stale(self):
        return False

    def close(self):
        pass


class StubServer:
    def __init__(self, tmp_path, scripted):
        self.ping_lock = threading.Lock()
        self.ping_threads = {}
        self.tags = TagStore(str(tmp_path / "tags.json"))
        self.known_agents = KnownAgentsStore(str(tmp_path / "known.json"))
        self.cert_dir = str(tmp_path)
        self._scripted = scripted

    def session(self, addy, mode=None, agent_id=None, cmd=None, **_):
        return self._scripted[agent_id]


def _make_server(tmp_path, layout):
    """layout: list of (hostname, agent_id, scripted_result)."""
    scripted = {aid: result for _, aid, result in layout}
    s = StubServer(tmp_path, scripted)
    for hostname, aid, _ in layout:
        state = StubState(aid, hostname)
        s.ping_threads[state.addy] = state
    return s


def _ok(stdout, exit_code=0):
    return {
        "exit": exit_code, "stdout": stdout.encode(), "stderr": b"",
        "duration_ms": 10, "timed_out": False,
    }


def test_run_diff_groups_identical_outputs(tmp_path, capsys):
    s = _make_server(tmp_path, [
        ("web-01", "100" + "0" * 29, _ok("6.1.0\n")),
        ("web-02", "200" + "0" * 29, _ok("6.1.0\n")),
        ("web-03", "300" + "0" * 29, _ok("6.1.0\n")),
        ("web-04", "400" + "0" * 29, _ok("6.0.9\n")),
    ])
    repl = OperatorREPL(s)
    repl.last_listing = list(s.ping_threads.keys())
    _cmd_run(repl, ["--diff", "all", "uname", "-r"])
    out = capsys.readouterr().out
    # Three hosts on 6.1.0 → majority block; one on 6.0.9 → divergent.
    assert "MAJORITY" in out
    assert "divergent" in out
    assert "web-04" in out
    assert "6.0.9" in out


def test_run_diff_consensus_when_all_match(tmp_path, capsys):
    s = _make_server(tmp_path, [
        ("a", "100" + "0" * 29, _ok("ok\n")),
        ("b", "200" + "0" * 29, _ok("ok\n")),
    ])
    repl = OperatorREPL(s)
    repl.last_listing = list(s.ping_threads.keys())
    _cmd_run(repl, ["--diff", "all", "echo", "ok"])
    out = capsys.readouterr().out
    assert "consensus" in out
    assert "divergent" not in out


def test_run_diff_separates_by_exit_code(tmp_path, capsys):
    """Same stdout but different exit codes must not collapse together."""
    s = _make_server(tmp_path, [
        ("a", "100" + "0" * 29, _ok("hi\n", exit_code=0)),
        ("b", "200" + "0" * 29, _ok("hi\n", exit_code=1)),
    ])
    repl = OperatorREPL(s)
    repl.last_listing = list(s.ping_threads.keys())
    _cmd_run(repl, ["--diff", "-j", "all", "x"])
    rows = json.loads(capsys.readouterr().out.strip())
    # Two distinct groups.
    assert len([r for r in rows if "hosts" in r]) == 2


def test_run_diff_json_lists_each_group(tmp_path, capsys):
    s = _make_server(tmp_path, [
        ("a", "100" + "0" * 29, _ok("X\n")),
        ("b", "200" + "0" * 29, _ok("X\n")),
        ("c", "300" + "0" * 29, _ok("Y\n")),
    ])
    repl = OperatorREPL(s)
    repl.last_listing = list(s.ping_threads.keys())
    _cmd_run(repl, ["--diff", "-j", "all", "whatever"])
    rows = json.loads(capsys.readouterr().out.strip())
    groups = [r for r in rows if "hosts" in r]
    assert sorted(g["count"] for g in groups) == [1, 2]
    # Hosts are sorted within each group.
    for g in groups:
        assert g["hosts"] == sorted(g["hosts"])


def test_run_diff_collects_session_errors(tmp_path, capsys):
    s = _make_server(tmp_path, [
        ("a", "100" + "0" * 29, _ok("ok\n")),
        ("b", "200" + "0" * 29, _ok("ok\n")),
    ])
    # Override session to raise for one host.
    orig = s.session
    def session(addy, mode=None, agent_id=None, cmd=None, **kw):
        if agent_id.startswith("200"):
            raise RuntimeError("handshake failed")
        return orig(addy, mode=mode, agent_id=agent_id, cmd=cmd, **kw)
    s.session = session  # type: ignore[assignment]
    repl = OperatorREPL(s)
    repl.last_listing = list(s.ping_threads.keys())
    _cmd_run(repl, ["--diff", "all", "x"])
    out = capsys.readouterr().out
    assert "errors" in out.lower()
    assert "handshake failed" in out
