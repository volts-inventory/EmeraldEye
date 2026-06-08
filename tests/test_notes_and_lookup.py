"""Tests for the per-agent notes store and the lookup reverse-selector verb."""

from __future__ import annotations

import json
import threading
import time

import pytest

from emeraldeye.audit import AuditLog
from emeraldeye.locks import LockStore
from emeraldeye.notes import NoteStore, MAX_NOTE_BYTES
from emeraldeye.pinning import KnownAgentsStore
from emeraldeye.repl import (
    OperatorREPL, _cmd_info, _cmd_lookup, _cmd_note, _cmd_notes,
    _cmd_unnote,
)
from emeraldeye.tags import TagStore


class StubState:
    def __init__(self, agent_id, hostname, addy=("10.0.0.1", 5001)):
        self.agent_id = agent_id
        self.hostname = hostname
        self.metadata = {
            "id": agent_id, "hostname": hostname, "platform": "Linux 6.1",
            "user": "deploy", "agent_version": "1.1.0",
        }
        self.connected_at = time.time() - 5
        self.last_knock = time.time()
        self.addy = addy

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
        self.notes = NoteStore(str(tmp_path / "agent_notes.json"))
        self.audit = AuditLog(str(tmp_path / "audit.log"))
        self.cert_dir = str(tmp_path)


@pytest.fixture
def repl(tmp_path):
    s = StubServer(tmp_path)
    state = StubState("a3f1c0de" + "0" * 24, "web-01")
    s.ping_threads[state.addy] = state
    s.tags.add(state.agent_id, ["prod", "web"])
    return OperatorREPL(s)


# ---------------------------------------------------------------------------
# NoteStore
# ---------------------------------------------------------------------------

def test_note_store_persists_text(tmp_path):
    store = NoteStore(str(tmp_path / "notes.json"))
    store.set("a", "flaky NIC")
    again = NoteStore(str(tmp_path / "notes.json"))
    entry = again.get("a")
    assert entry["text"] == "flaky NIC"
    assert entry["updated_at"] > 0


def test_note_store_set_empty_text_clears(tmp_path):
    store = NoteStore(str(tmp_path / "notes.json"))
    store.set("a", "hello")
    store.set("a", "")
    assert store.get("a") is None


def test_note_store_rejects_oversize(tmp_path):
    store = NoteStore(str(tmp_path / "notes.json"))
    with pytest.raises(ValueError):
        store.set("a", "x" * (MAX_NOTE_BYTES + 1))


def test_note_store_recovers_from_corrupt_file(tmp_path):
    p = tmp_path / "notes.json"
    p.write_text("not json")
    assert NoteStore(str(p)).all() == {}


# ---------------------------------------------------------------------------
# note / unnote / notes REPL verbs
# ---------------------------------------------------------------------------

def test_note_verb_sets_text(repl, capsys):
    _cmd_note(repl, ["web-01", "running", "old", "kernel"])
    out = capsys.readouterr().out
    assert "noted web-01" in out
    entry = repl.server.notes.get("a3f1c0de" + "0" * 24)
    assert entry["text"] == "running old kernel"


def test_note_verb_audit_record(repl, capsys):
    _cmd_note(repl, ["web-01", "test"])
    capsys.readouterr()
    with open(repl.server.audit.path) as f:
        lines = [json.loads(line) for line in f if line.strip()]
    assert any(rec["event"] == "note_set" for rec in lines)


def test_unnote_verb_clears(repl, capsys):
    _cmd_note(repl, ["web-01", "hello"])
    capsys.readouterr()
    _cmd_unnote(repl, ["web-01"])
    assert repl.server.notes.get("a3f1c0de" + "0" * 24) is None


def test_notes_verb_lists(repl, capsys):
    _cmd_note(repl, ["web-01", "flaky NIC"])
    capsys.readouterr()
    _cmd_notes(repl, [])
    out = capsys.readouterr().out
    assert "flaky NIC" in out


def test_notes_verb_json(repl, capsys):
    _cmd_note(repl, ["web-01", "flaky NIC"])
    capsys.readouterr()
    _cmd_notes(repl, ["-j"])
    rows = json.loads(capsys.readouterr().out.strip())
    assert rows[0]["text"] == "flaky NIC"


def test_info_json_includes_note(repl, capsys):
    _cmd_note(repl, ["web-01", "flaky NIC"])
    capsys.readouterr()
    _cmd_info(repl, ["-j", "web-01"])
    rows = json.loads(capsys.readouterr().out.strip())
    assert rows[0]["note"]["text"] == "flaky NIC"


def test_info_text_includes_note(repl, capsys):
    _cmd_note(repl, ["web-01", "flaky NIC"])
    capsys.readouterr()
    _cmd_info(repl, ["web-01"])
    out = capsys.readouterr().out
    assert "flaky NIC" in out


# ---------------------------------------------------------------------------
# lookup
# ---------------------------------------------------------------------------

def test_lookup_finds_by_hostname(repl, capsys):
    _cmd_lookup(repl, ["web-01"])
    out = capsys.readouterr().out
    assert "hostname" in out
    assert "web-01" in out


def test_lookup_finds_by_tag(repl, capsys):
    _cmd_lookup(repl, ["prod"])
    out = capsys.readouterr().out
    assert "tags:prod" in out


def test_lookup_finds_by_id_prefix(repl, capsys):
    _cmd_lookup(repl, ["a3f1"])
    out = capsys.readouterr().out
    assert "id-prefix" in out


def test_lookup_no_match_message(repl, capsys):
    _cmd_lookup(repl, ["zzzz"])
    out = capsys.readouterr().out
    assert "no agents match" in out
