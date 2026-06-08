"""Tests for the audit-log hash chain and the audit --verify verb."""

from __future__ import annotations

import json
import threading
import time

import pytest

from emeraldeye.audit import AuditLog, verify_audit_chain
from emeraldeye.locks import LockStore
from emeraldeye.notes import NoteStore
from emeraldeye.pinning import KnownAgentsStore
from emeraldeye.repl import OperatorREPL, _cmd_audit
from emeraldeye.tags import TagStore


class StubServer:
    def __init__(self, tmp_path):
        self.ping_lock = threading.Lock()
        self.ping_threads = {}
        self.tags = TagStore(str(tmp_path / "tags.json"))
        self.known_agents = KnownAgentsStore(str(tmp_path / "known.json"))
        self.locks = LockStore(str(tmp_path / "agent_locks.json"))
        self.notes = NoteStore(str(tmp_path / "agent_notes.json"))
        self.audit = AuditLog(str(tmp_path / "audit.log"))
        self.cert_dir = str(tmp_path)


@pytest.fixture
def repl(tmp_path):
    return OperatorREPL(StubServer(tmp_path))


def test_first_record_starts_from_genesis_prev(tmp_path):
    log = AuditLog(str(tmp_path / "audit.log"))
    record = log.record("exec", cmd="uptime")
    assert record["prev"] == "0" * 64
    assert isinstance(record["hash"], str) and len(record["hash"]) == 64


def test_chain_continues_across_records(tmp_path):
    log = AuditLog(str(tmp_path / "audit.log"))
    a = log.record("exec", cmd="uptime")
    b = log.record("exec", cmd="ls")
    assert b["prev"] == a["hash"]


def test_verify_clean_log(tmp_path):
    log = AuditLog(str(tmp_path / "audit.log"))
    for i in range(5):
        log.record("exec", cmd=f"cmd-{i}")
    n, breaks = verify_audit_chain(log.path)
    assert n == 5
    assert breaks == []


def test_verify_detects_tampered_field(tmp_path):
    log = AuditLog(str(tmp_path / "audit.log"))
    log.record("exec", cmd="uptime")
    log.record("exec", cmd="ls")
    # In-place edit a field but leave the hash alone -> hash mismatch.
    lines = open(log.path).read().splitlines()
    lines[0] = lines[0].replace('"uptime"', '"DELETED"')
    with open(log.path, "w") as f:
        f.write("\n".join(lines) + "\n")
    n, breaks = verify_audit_chain(log.path)
    assert n == 2
    assert any("hash mismatch" in why for _, why in breaks)


def test_verify_detects_removed_record(tmp_path):
    log = AuditLog(str(tmp_path / "audit.log"))
    log.record("exec", cmd="a")
    log.record("exec", cmd="b")
    log.record("exec", cmd="c")
    lines = open(log.path).read().splitlines()
    # Drop the middle record.
    with open(log.path, "w") as f:
        f.write(lines[0] + "\n" + lines[2] + "\n")
    n, breaks = verify_audit_chain(log.path)
    assert n == 2
    assert any("prev mismatch" in why for _, why in breaks)


def test_verify_handles_legacy_unchained_records(tmp_path):
    """Records written before the chain was added carry no hash field. The
    verifier must accept them and resume on the next chained record."""
    path = tmp_path / "audit.log"
    path.write_text(json.dumps({"event": "legacy", "ts": 1}) + "\n")
    log = AuditLog(str(path))
    log.record("exec", cmd="now")
    n, breaks = verify_audit_chain(str(path))
    assert n == 2
    assert breaks == []


def test_verify_chain_survives_one_rotation(tmp_path):
    """Single-file rotation keeps audit.log.1 and the new audit.log; both
    should still chain together end-to-end. Records older than .1 are
    intentionally discarded by the rotation policy, so we size max_bytes
    to ensure only one rotation occurs in the run."""
    path = tmp_path / "audit.log"
    # Each record is on the order of 300 bytes; with max_bytes ~ 800 we
    # rotate once part-way through and never again.
    log = AuditLog(str(path), max_bytes=800)
    for i in range(5):
        log.record("exec", cmd=f"cmd-{i}")
    assert (tmp_path / "audit.log.1").exists()
    n, breaks = verify_audit_chain(str(path))
    # Both files should be walked and chain to each other without breaks.
    assert n >= 2
    assert breaks == []


def test_audit_verify_verb_clean(repl, capsys):
    repl.server.audit.record("exec", cmd="x")
    _cmd_audit(repl, ["--verify"])
    out = capsys.readouterr().out
    assert "ok" in out.lower()


def test_audit_verify_verb_json(repl, capsys):
    repl.server.audit.record("exec", cmd="x")
    _cmd_audit(repl, ["--verify", "-j"])
    obj = json.loads(capsys.readouterr().out.strip())
    assert obj["records"] == 1
    assert obj["breaks"] == []


def test_audit_verify_verb_reports_break(repl, capsys, tmp_path):
    repl.server.audit.record("exec", cmd="x")
    repl.server.audit.record("exec", cmd="y")
    # Corrupt the first record's body.
    path = repl.server.audit.path
    lines = open(path).read().splitlines()
    lines[0] = lines[0].replace('"x"', '"z"')
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    _cmd_audit(repl, ["--verify"])
    out = capsys.readouterr().out
    assert "BROKEN" in out
