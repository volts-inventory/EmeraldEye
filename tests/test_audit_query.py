"""Tests for the audit query helpers and the `audit` REPL verb."""

from __future__ import annotations

import json
import threading
import time

import pytest

from emeraldeye.audit import (
    AuditLog, filter_records, iter_audit_records, parse_since,
)
from emeraldeye.pinning import KnownAgentsStore
from emeraldeye.repl import OperatorREPL, _cmd_audit
from emeraldeye.tags import TagStore


# ---------------------------------------------------------------------------
# Query helpers
# ---------------------------------------------------------------------------

def test_iter_audit_records_yields_jsonl(tmp_path):
    log = AuditLog(str(tmp_path / "audit.log"))
    log.record("a")
    log.record("b")
    records = list(iter_audit_records(str(tmp_path / "audit.log")))
    assert [r["event"] for r in records] == ["a", "b"]


def test_iter_audit_records_includes_rotated_file(tmp_path):
    path = str(tmp_path / "audit.log")
    log = AuditLog(path, max_bytes=200)
    for i in range(8):
        log.record("e", i=i, blob="x" * 30)
    # Rotation must have happened given the small cap.
    assert (tmp_path / "audit.log.1").exists()
    active_only = list(iter_audit_records(path, include_rotated=False))
    with_rotated = list(iter_audit_records(path, include_rotated=True))
    # Rotated file must contribute records the active file no longer has.
    assert len(with_rotated) > len(active_only)


def test_iter_audit_records_skips_malformed_lines(tmp_path):
    path = tmp_path / "audit.log"
    path.write_text('{"event":"ok"}\nnot-json\n{"event":"ok2"}\n')
    rows = list(iter_audit_records(str(path)))
    assert [r["event"] for r in rows] == ["ok", "ok2"]


def test_filter_records_event(tmp_path):
    log = AuditLog(str(tmp_path / "a.log"))
    log.record("exec", agent_id="a")
    log.record("upload", agent_id="b")
    log.record("exec", agent_id="c")
    rows = list(filter_records(iter_audit_records(str(tmp_path / "a.log")), event="exec"))
    assert [r["agent_id"] for r in rows] == ["a", "c"]


def test_filter_records_agent_id_set(tmp_path):
    log = AuditLog(str(tmp_path / "a.log"))
    log.record("exec", agent_id="a")
    log.record("exec", agent_id="b")
    log.record("exec", agent_id="c")
    rows = list(filter_records(
        iter_audit_records(str(tmp_path / "a.log")),
        agent_id=["a", "c"],
    ))
    assert sorted(r["agent_id"] for r in rows) == ["a", "c"]


def test_filter_records_grep(tmp_path):
    log = AuditLog(str(tmp_path / "a.log"))
    log.record("exec", cmd="systemctl restart nginx")
    log.record("exec", cmd="uptime")
    rows = list(filter_records(
        iter_audit_records(str(tmp_path / "a.log")),
        substring="nginx",
    ))
    assert len(rows) == 1
    assert "nginx" in rows[0]["cmd"]


def test_filter_records_since_until(tmp_path):
    log = AuditLog(str(tmp_path / "a.log"))
    log.record("a")
    cut = time.time()
    log.record("b")
    rows = list(filter_records(
        iter_audit_records(str(tmp_path / "a.log")),
        since=cut,
    ))
    assert [r["event"] for r in rows] == ["b"]


def test_parse_since_units():
    assert parse_since("15m") == 900
    assert parse_since("2h") == 7200
    assert parse_since("1d") == 86400
    assert parse_since("30s") == 30
    assert parse_since(60) == 60.0
    assert parse_since("") is None
    assert parse_since(None) is None


def test_parse_since_invalid():
    with pytest.raises(ValueError):
        parse_since("nope")


# ---------------------------------------------------------------------------
# `audit` REPL verb
# ---------------------------------------------------------------------------

class StubServer:
    def __init__(self, tmp_path):
        self.ping_lock = threading.Lock()
        self.ping_threads = {}
        self.tags = TagStore(str(tmp_path / "tags.json"))
        self.known_agents = KnownAgentsStore(str(tmp_path / "known.json"))
        self.cert_dir = str(tmp_path)
        self.audit = AuditLog(str(tmp_path / "audit.log"))


@pytest.fixture
def server(tmp_path):
    s = StubServer(tmp_path)
    s.audit.record("agent_check_in", addy=["10.0.0.1", 5001])
    s.audit.record("handshake_ok", agent_id="a3f1c0de", fingerprint="fp1", psk_index=0)
    s.audit.record("exec", agent_id="a3f1c0de", cmd="systemctl restart nginx", exit=0)
    s.audit.record("exec", agent_id="b4f2d1ef", cmd="uptime", exit=0)
    return s


def test_audit_default_tail(server, capsys):
    _cmd_audit(OperatorREPL(server), [])
    out = capsys.readouterr().out
    assert "agent_check_in" in out
    assert "handshake_ok" in out
    assert "exec" in out


def test_audit_filters_by_event(server, capsys):
    _cmd_audit(OperatorREPL(server), ["--event", "exec"])
    out = capsys.readouterr().out
    assert "handshake_ok" not in out
    assert "exec" in out


def test_audit_grep_matches_substring(server, capsys):
    _cmd_audit(OperatorREPL(server), ["--grep", "nginx"])
    out = capsys.readouterr().out
    assert "nginx" in out
    assert "uptime" not in out


def test_audit_filter_by_agent(server, capsys):
    _cmd_audit(OperatorREPL(server), ["--agent", "b4f2d1ef"])
    out = capsys.readouterr().out
    assert "uptime" in out
    assert "nginx" not in out


def test_audit_json_output(server, capsys):
    _cmd_audit(OperatorREPL(server), ["--event", "exec", "-j"])
    lines = [
        line for line in capsys.readouterr().out.strip().split("\n")
        if line.strip()
    ]
    rows = [json.loads(line) for line in lines]
    assert all(r["event"] == "exec" for r in rows)


def test_audit_handles_no_log_file(tmp_path, capsys):
    s = StubServer(tmp_path)
    # File was created by AuditLog __init__ but no records appended.
    _cmd_audit(OperatorREPL(s), [])
    # No crash; capsys may be empty.
    capsys.readouterr()


def test_audit_bounded_n(server, capsys):
    _cmd_audit(OperatorREPL(server), ["1"])
    out = capsys.readouterr().out.strip().split("\n")
    assert len([line for line in out if line.strip()]) == 1
