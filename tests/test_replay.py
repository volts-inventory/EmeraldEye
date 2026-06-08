"""Tests for the session-replay helper and the `replay` / `sessions` verbs."""

from __future__ import annotations

import io
import os
import threading
import time

import pytest

from emeraldeye.audit import (
    AuditLog, SessionRecorder, new_session_id, replay_session,
)
from emeraldeye.pinning import KnownAgentsStore
from emeraldeye.repl import OperatorREPL, _cmd_replay, _cmd_sessions
from emeraldeye.tags import TagStore


class StubServer:
    def __init__(self, tmp_path):
        self.ping_lock = threading.Lock()
        self.ping_threads = {}
        self.tags = TagStore(str(tmp_path / "tags.json"))
        self.known_agents = KnownAgentsStore(str(tmp_path / "known.json"))
        self.cert_dir = str(tmp_path)
        self.session_dir = str(tmp_path / "sessions")
        os.makedirs(self.session_dir, exist_ok=True)
        self.audit = AuditLog(str(tmp_path / "audit.log"))


def _write_session(session_dir, *, sid="abc123", events=None):
    """Helper: build a recording programmatically so timing is deterministic."""
    path = os.path.join(session_dir, f"{sid}.log")
    rec = SessionRecorder(path, sid)
    for direction, payload in events or []:
        if direction == "in":
            rec.from_operator(payload)
        else:
            rec.from_agent(payload)
    rec.close(0)
    return path


def test_replay_session_writes_agent_output(tmp_path):
    path = _write_session(str(tmp_path), events=[
        ("out", b"hello\n"),
        ("out", b"world\n"),
    ])
    sink = io.BytesIO()
    sleeps = []
    bytes_written = replay_session(
        path, speed=1000.0, max_gap=0.0,
        sleep=sleeps.append, writer=sink,
    )
    assert sink.getvalue() == b"hello\nworld\n"
    assert bytes_written == 12


def test_replay_skips_operator_typing_by_default(tmp_path):
    path = _write_session(str(tmp_path), events=[
        ("in", b"echo hi\n"),
        ("out", b"hi\n"),
    ])
    sink = io.BytesIO()
    replay_session(path, speed=1000.0, max_gap=0.0,
                   sleep=lambda _: None, writer=sink)
    assert sink.getvalue() == b"hi\n"


def test_replay_includes_operator_when_requested(tmp_path):
    path = _write_session(str(tmp_path), events=[
        ("in", b"echo hi\n"),
        ("out", b"hi\n"),
    ])
    sink = io.BytesIO()
    replay_session(path, speed=1000.0, max_gap=0.0, include_operator=True,
                   sleep=lambda _: None, writer=sink)
    assert b"echo hi\n" in sink.getvalue()
    assert b"hi\n" in sink.getvalue()


def test_replay_caps_idle_gap_at_max_gap(tmp_path):
    sid = new_session_id()
    rec = SessionRecorder(os.path.join(str(tmp_path), f"{sid}.log"), sid)
    rec.from_agent(b"a\n")
    time.sleep(0)
    # Forge a record with an artificially old ts to simulate a long pause.
    import json
    with open(os.path.join(str(tmp_path), f"{sid}.log"), "a") as f:
        f.write(json.dumps({
            "ts": time.time() + 3600,  # one hour in the future
            "dir": "out",
            "data": "b\n",
        }, sort_keys=True) + "\n")
    rec.close(0)
    sleeps = []
    sink = io.BytesIO()
    replay_session(
        os.path.join(str(tmp_path), f"{sid}.log"),
        speed=1.0, max_gap=0.5,
        sleep=sleeps.append, writer=sink,
    )
    # No sleep call exceeds the cap, even though the gap is an hour.
    assert all(s <= 0.5 + 1e-9 for s in sleeps)


def test_replay_handles_base64_binary(tmp_path):
    path = _write_session(str(tmp_path), events=[("out", b"\xff\xfe")])
    sink = io.BytesIO()
    replay_session(path, speed=1000.0, max_gap=0.0,
                   sleep=lambda _: None, writer=sink)
    assert sink.getvalue() == b"\xff\xfe"


# ---------------------------------------------------------------------------
# REPL verbs
# ---------------------------------------------------------------------------

def test_replay_verb_writes_recording_to_stdout(tmp_path, capsys, monkeypatch):
    s = StubServer(tmp_path)
    _write_session(s.session_dir, sid="sess-1", events=[("out", b"banner\n")])
    # The replay verb writes to sys.stdout.buffer; capsys captures that.
    monkeypatch.setattr("time.sleep", lambda _: None)
    _cmd_replay(OperatorREPL(s), ["sess-1", "--speed", "100"])
    out = capsys.readouterr().out
    assert "banner" in out


def test_replay_verb_complains_when_recording_missing(tmp_path, capsys):
    s = StubServer(tmp_path)
    _cmd_replay(OperatorREPL(s), ["does-not-exist"])
    out = capsys.readouterr().out
    assert "no recording" in out


def test_replay_verb_usage_when_no_args(tmp_path, capsys):
    s = StubServer(tmp_path)
    _cmd_replay(OperatorREPL(s), [])
    out = capsys.readouterr().out
    assert "usage" in out.lower()


def test_sessions_verb_lists_recordings(tmp_path, capsys):
    s = StubServer(tmp_path)
    _write_session(s.session_dir, sid="sess-A", events=[("out", b"a")])
    _write_session(s.session_dir, sid="sess-B", events=[("out", b"b")])
    _cmd_sessions(OperatorREPL(s), [])
    out = capsys.readouterr().out
    assert "sess-A" in out and "sess-B" in out


def test_sessions_verb_handles_empty_dir(tmp_path, capsys):
    s = StubServer(tmp_path)
    _cmd_sessions(OperatorREPL(s), [])
    out = capsys.readouterr().out
    assert "no recorded sessions" in out
