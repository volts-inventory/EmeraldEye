"""Tests for the round-out polish: info/tags -j, audit multi-value filters, playbook --dry-run."""

from __future__ import annotations

import json
import threading
import time

import pytest

from emeraldeye.audit import AuditLog
from emeraldeye.pinning import KnownAgentsStore
from emeraldeye.repl import (
    OperatorREPL, _cmd_audit, _cmd_info, _cmd_playbook, _cmd_tags,
)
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
            "user": "deploy", "agent_version": "1.1.0", "machine": "x86_64",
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
        self.audit = AuditLog(str(tmp_path / "audit.log"))
        self.cert_dir = str(tmp_path)


@pytest.fixture
def repl(tmp_path):
    s = StubServer(tmp_path)
    state = StubState("a3f1c0de" + "0" * 24, "web-01")
    s.ping_threads[state.addy] = state
    s.tags.add(state.agent_id, ["prod", "web"])
    return OperatorREPL(s)


def test_info_json_returns_array(repl, capsys):
    _cmd_info(repl, ["-j", "web-01"])
    rows = json.loads(capsys.readouterr().out.strip())
    assert len(rows) == 1
    row = rows[0]
    assert row["hostname"] == "web-01"
    assert row["tags"] == ["prod", "web"]
    assert row["metadata"]["platform"] == "Linux 6.1"


def test_info_json_no_match_emits_empty_array(repl, capsys):
    _cmd_info(repl, ["-j", "no-such-host"])
    rows = json.loads(capsys.readouterr().out.strip())
    assert rows == []


def test_tags_json_emits_tag_table(repl, capsys):
    _cmd_tags(repl, ["-j"])
    table = json.loads(capsys.readouterr().out.strip())
    assert table["prod"] == ["a3f1c0de" + "0" * 24]
    assert table["web"] == ["a3f1c0de" + "0" * 24]


def test_audit_event_accepts_comma_separated_list(repl, capsys):
    repl.server.audit.record("exec", cmd="uptime")
    repl.server.audit.record("upload", local_path="/tmp/x")
    repl.server.audit.record("download", remote_path="/etc/hosts")
    _cmd_audit(repl, ["50", "--event", "exec,upload"])
    out = capsys.readouterr().out
    # Both events should appear; download should not.
    assert "exec" in out
    assert "upload" in out
    assert "download" not in out


def test_audit_agent_accepts_comma_separated_list(repl, capsys):
    repl.server.audit.record("exec", agent_id="aaa", cmd="x")
    repl.server.audit.record("exec", agent_id="bbb", cmd="y")
    repl.server.audit.record("exec", agent_id="ccc", cmd="z")
    _cmd_audit(repl, ["50", "--agent", "aaa,ccc"])
    out = capsys.readouterr().out
    assert "aaa" in out
    assert "ccc" in out
    assert "bbb" not in out


def test_playbook_dry_run_does_not_execute(repl, capsys, tmp_path):
    pb_dir = tmp_path / "playbooks"
    pb_dir.mkdir()
    (pb_dir / "sanity.eye").write_text("ls\nstatus\n")
    # Snoop on repl.execute to confirm dry-run skips dispatch.
    calls: list = []
    repl.execute = lambda line: calls.append(line) or True
    _cmd_playbook(repl, ["--dry-run", "sanity"])
    out = capsys.readouterr().out
    assert "(dry-run)" in out
    assert "ls" in out and "status" in out
    assert calls == [], "dry-run must not dispatch verbs"


def test_playbook_dry_run_short_flag(repl, capsys, tmp_path):
    pb_dir = tmp_path / "playbooks"
    pb_dir.mkdir()
    (pb_dir / "sanity.eye").write_text("ls\n")
    _cmd_playbook(repl, ["-n", "sanity"])
    out = capsys.readouterr().out
    assert "(dry-run)" in out
