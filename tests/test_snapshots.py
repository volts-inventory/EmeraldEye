"""Tests for the snapshot store, probe parser, and REPL verbs."""

from __future__ import annotations

import json
import threading
import time

import pytest

from emeraldeye.audit import AuditLog
from emeraldeye.pinning import KnownAgentsStore
from emeraldeye.repl import (
    OperatorREPL, _cmd_snapshot, _cmd_snapshot_diff, _cmd_snapshots,
)
from emeraldeye.snapshots import (
    SnapshotStore, diff_snapshots, parse_probe_output,
)
from emeraldeye.tags import TagStore


# ---------------------------------------------------------------------------
# Pure-data helpers
# ---------------------------------------------------------------------------

def test_parse_probe_output_basic():
    text = "kernel=6.1.0\nhostname=web-01\nos=Debian 12\npackages=482\n"
    assert parse_probe_output(text) == {
        "kernel": "6.1.0",
        "hostname": "web-01",
        "os": "Debian 12",
        "packages": "482",
    }


def test_parse_probe_output_skips_garbage():
    text = "kernel=6.1.0\nnoequals\n=novalue\n  blank\n"
    out = parse_probe_output(text)
    assert out == {"kernel": "6.1.0"}


def test_snapshot_store_round_trip(tmp_path):
    store = SnapshotStore(str(tmp_path / "snaps"))
    payload = store.save("baseline", {"a": {"hostname": "h", "values": {"k": "v"}}})
    loaded = store.load("baseline")
    assert loaded["items"] == payload["items"]
    assert loaded["name"] == "baseline"


def test_snapshot_store_rejects_bad_names(tmp_path):
    store = SnapshotStore(str(tmp_path / "snaps"))
    for bad in ["", "..", "a/b", ".hidden"]:
        with pytest.raises(ValueError):
            store.path(bad)


def test_snapshot_store_list_and_delete(tmp_path):
    store = SnapshotStore(str(tmp_path / "snaps"))
    store.save("a", {})
    store.save("b", {})
    assert store.list() == ["a", "b"]
    assert store.delete("a") is True
    assert store.list() == ["b"]
    assert store.delete("missing") is False


def test_diff_snapshots_finds_changed_keys():
    before = {"items": {"agent": {"hostname": "h", "values": {"kernel": "6.0"}}}}
    after = {"items": {"agent": {"hostname": "h", "values": {"kernel": "6.1"}}}}
    diff = diff_snapshots(before, after)
    assert diff["changed"] == [{
        "agent_id": "agent",
        "hostname": "h",
        "changes": {"kernel": {"before": "6.0", "after": "6.1"}},
    }]
    assert diff["added"] == [] and diff["removed"] == []


def test_diff_snapshots_omits_unchanged_hosts():
    before = {"items": {"a": {"hostname": "h", "values": {"k": "1"}}, "b": {"hostname": "h2", "values": {"k": "1"}}}}
    after = {"items": {"a": {"hostname": "h", "values": {"k": "1"}}, "b": {"hostname": "h2", "values": {"k": "2"}}}}
    diff = diff_snapshots(before, after)
    assert len(diff["changed"]) == 1
    assert diff["changed"][0]["agent_id"] == "b"


def test_diff_snapshots_reports_added_and_removed():
    before = {"items": {"old": {"hostname": "x", "values": {"k": "1"}}}}
    after = {"items": {"new": {"hostname": "y", "values": {"k": "2"}}}}
    diff = diff_snapshots(before, after)
    assert [e["agent_id"] for e in diff["added"]] == ["new"]
    assert [e["agent_id"] for e in diff["removed"]] == ["old"]


# ---------------------------------------------------------------------------
# REPL verbs against a stub server
# ---------------------------------------------------------------------------

class _Sock:
    def close(self):
        pass


class StubState:
    def __init__(self, agent_id, hostname, probe_stdout):
        self.agent_id = agent_id
        self.hostname = hostname
        self.metadata = {"id": agent_id, "hostname": hostname}
        self.connected_at = time.time()
        self.last_knock = time.time()
        self.addy = ("10.0.0." + agent_id[0], 5000 + ord(agent_id[0]))
        self.con = _Sock()
        self.probe_stdout = probe_stdout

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

    def add(self, agent_id, hostname, probe_stdout):
        state = StubState(agent_id, hostname, probe_stdout)
        self.ping_threads[state.addy] = state
        return state

    def session(self, addy, mode=None, agent_id=None, cmd=None, **_):
        state = self.ping_threads[addy]
        return {
            "exit": 0, "stdout": state.probe_stdout.encode(),
            "stderr": b"", "duration_ms": 5, "timed_out": False,
        }


def test_snapshot_verb_captures_and_lists(tmp_path, capsys):
    s = StubServer(tmp_path)
    s.add("a" + "0" * 31, "web-01", "kernel=6.1.0\nos=Debian 12\n")
    s.add("b" + "0" * 31, "web-02", "kernel=6.1.0\nos=Debian 12\n")
    repl = OperatorREPL(s)
    repl.last_listing = list(s.ping_threads.keys())
    _cmd_snapshot(repl, ["baseline"])
    out = capsys.readouterr().out
    assert "saved snapshot 'baseline'" in out
    _cmd_snapshots(repl, [])
    out = capsys.readouterr().out
    assert "baseline" in out


def test_snapshot_diff_reports_kernel_upgrade(tmp_path, capsys):
    s = StubServer(tmp_path)
    s.add("a" + "0" * 31, "web-01", "kernel=6.1.0\nos=Debian 12\n")
    repl = OperatorREPL(s)
    repl.last_listing = list(s.ping_threads.keys())
    _cmd_snapshot(repl, ["before"])
    capsys.readouterr()
    # Simulate an upgrade on the agent.
    list(s.ping_threads.values())[0].probe_stdout = "kernel=6.2.0\nos=Debian 12\n"
    _cmd_snapshot_diff(repl, ["before"])
    out = capsys.readouterr().out
    assert "kernel" in out
    assert "6.1.0" in out and "6.2.0" in out


def test_snapshot_diff_json(tmp_path, capsys):
    s = StubServer(tmp_path)
    s.add("a" + "0" * 31, "web-01", "kernel=6.1.0\n")
    repl = OperatorREPL(s)
    repl.last_listing = list(s.ping_threads.keys())
    _cmd_snapshot(repl, ["b"])
    capsys.readouterr()
    list(s.ping_threads.values())[0].probe_stdout = "kernel=6.2.0\n"
    _cmd_snapshot_diff(repl, ["-j", "b"])
    payload = json.loads(capsys.readouterr().out.strip())
    assert payload["changed"][0]["changes"]["kernel"]["after"] == "6.2.0"


def test_snapshot_diff_handles_missing_snapshot(tmp_path, capsys):
    s = StubServer(tmp_path)
    repl = OperatorREPL(s)
    _cmd_snapshot_diff(repl, ["nope"])
    out = capsys.readouterr().out
    assert "no snapshot" in out


def test_snapshot_diff_no_changes_message(tmp_path, capsys):
    s = StubServer(tmp_path)
    s.add("a" + "0" * 31, "web-01", "kernel=6.1.0\n")
    repl = OperatorREPL(s)
    repl.last_listing = list(s.ping_threads.keys())
    _cmd_snapshot(repl, ["clean"])
    capsys.readouterr()
    _cmd_snapshot_diff(repl, ["clean"])
    out = capsys.readouterr().out
    assert "no changes" in out
