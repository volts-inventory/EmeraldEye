"""Tests for emeraldeye.audit."""

import json
import threading

from emeraldeye.audit import AuditLog, SessionRecorder, new_session_id


def _read_jsonl(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def test_audit_log_appends_jsonl(tmp_path):
    log = AuditLog(str(tmp_path / "audit.log"))
    log.record("agent_check_in", addy=["1.2.3.4", 5555])
    log.record("handshake_ok", agent_id="abc", fingerprint="ff", psk_index=0)

    rows = _read_jsonl(tmp_path / "audit.log")
    assert len(rows) == 2
    assert rows[0]["event"] == "agent_check_in"
    assert rows[0]["addy"] == ["1.2.3.4", 5555]
    assert rows[1]["event"] == "handshake_ok"
    assert rows[1]["agent_id"] == "abc"
    assert "ts" in rows[0]


def test_audit_log_concurrent_writes_no_corruption(tmp_path):
    log = AuditLog(str(tmp_path / "audit.log"))

    def burst(tag):
        for i in range(50):
            log.record("burst", tag=tag, i=i)

    threads = [threading.Thread(target=burst, args=(t,)) for t in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    rows = _read_jsonl(tmp_path / "audit.log")
    assert len(rows) == 500
    # Every line parses; no torn writes.
    assert all(row["event"] == "burst" for row in rows)


def test_audit_scrubs_bytes_to_utf8_or_hex(tmp_path):
    log = AuditLog(str(tmp_path / "audit.log"))
    log.record("blob", a=b"hello", b=b"\xff\xfe")
    rows = _read_jsonl(tmp_path / "audit.log")
    assert rows[0]["a"] == "hello"
    assert rows[0]["b"] == "fffe"


def test_audit_keys_are_sorted(tmp_path):
    """Records sort their keys for stable diffs."""
    log = AuditLog(str(tmp_path / "audit.log"))
    log.record("event_x", zeta=1, alpha=2, mu=3)
    line = (tmp_path / "audit.log").read_text().strip()
    keys_in_order = [k for k in json.loads(line).keys()]
    assert keys_in_order == sorted(keys_in_order)


def test_session_recorder_writes_header_footer_and_streams(tmp_path):
    path = tmp_path / "session.log"
    sid = new_session_id()
    rec = SessionRecorder(str(path), sid)
    rec.from_operator(b"ls\n")
    rec.from_agent(b"file1\nfile2\n")
    rec.close(exit_code=0)

    rows = _read_jsonl(path)
    assert rows[0]["event"] == "session_start"
    assert rows[0]["session_id"] == sid
    assert rows[1] == {**rows[1], "dir": "in", "data": "ls\n"}
    assert rows[2]["dir"] == "out"
    # Multi-line chunk is preserved verbatim in the record, not split or
    # mis-prefixed.
    assert rows[2]["data"] == "file1\nfile2\n"
    assert rows[-1]["event"] == "session_end"
    assert rows[-1]["exit"] == 0


def test_session_recorder_close_is_idempotent(tmp_path):
    rec = SessionRecorder(str(tmp_path / "session.log"), "id")
    rec.close(exit_code=1)
    rec.close(exit_code=2)  # second call must not raise
    text = (tmp_path / "session.log").read_bytes()
    # Only one footer.
    assert text.count(b'"event":"session_end"') == 1


def test_session_recorder_skips_empty_writes(tmp_path):
    rec = SessionRecorder(str(tmp_path / "session.log"), "id")
    rec.from_agent(b"")
    rec.from_operator(b"")
    rec.close()
    rows = _read_jsonl(tmp_path / "session.log")
    # Only the start + end records, no zero-length chunks.
    assert [r["event"] for r in rows if "event" in r] == ["session_start", "session_end"]


def test_session_recorder_base64s_non_utf8_bytes(tmp_path):
    rec = SessionRecorder(str(tmp_path / "session.log"), "id")
    rec.from_agent(b"\xff\xfe binary")
    rec.close(0)
    rows = _read_jsonl(tmp_path / "session.log")
    chunk = [r for r in rows if r.get("dir") == "out"][0]
    assert "data_b64" in chunk
    import base64 as _b64
    assert _b64.b64decode(chunk["data_b64"]) == b"\xff\xfe binary"


def test_session_recorder_each_chunk_carries_its_own_direction(tmp_path):
    """Bytes from one direction never get folded into the previous line."""
    rec = SessionRecorder(str(tmp_path / "session.log"), "id")
    rec.from_agent(b"line1\nline2\n")
    rec.from_operator(b"reply\n")
    rec.close(0)
    rows = _read_jsonl(tmp_path / "session.log")
    chunks = [r for r in rows if "dir" in r]
    assert [c["dir"] for c in chunks] == ["out", "in"]
    assert chunks[0]["data"] == "line1\nline2\n"
    assert chunks[1]["data"] == "reply\n"


def test_audit_record_carries_iso_timestamp(tmp_path):
    log = AuditLog(str(tmp_path / "audit.log"))
    log.record("foo")
    row = _read_jsonl(tmp_path / "audit.log")[0]
    assert row["ts_iso"].endswith("+00:00") or row["ts_iso"].endswith("Z")
    # ts and ts_iso describe the same instant within a small slack.
    import datetime as _dt
    parsed = _dt.datetime.fromisoformat(row["ts_iso"])
    assert abs(parsed.timestamp() - row["ts"]) < 1.0


def test_audit_log_file_is_user_only(tmp_path):
    import stat
    path = tmp_path / "audit.log"
    AuditLog(str(path)).record("x")
    mode = stat.S_IMODE(path.stat().st_mode)
    assert mode == 0o600


def test_session_recording_file_is_user_only(tmp_path):
    import stat
    path = tmp_path / "session.log"
    rec = SessionRecorder(str(path), "id")
    rec.from_agent(b"data\n")
    rec.close(0)
    mode = stat.S_IMODE(path.stat().st_mode)
    assert mode == 0o600


def test_audit_record_survives_write_failure(monkeypatch, tmp_path):
    """A broken disk must not take down the listener thread."""
    log = AuditLog(str(tmp_path / "audit.log"))

    real_open = open

    def boom(path, mode="r", *a, **kw):
        if "a" in mode and str(path).endswith("audit.log"):
            raise PermissionError("read-only")
        return real_open(path, mode, *a, **kw)

    import builtins
    monkeypatch.setattr(builtins, "open", boom)
    # Should not raise; should just warn.
    log.record("after_failure", note="should not crash")


def test_new_session_id_unique():
    seen = {new_session_id() for _ in range(1000)}
    assert len(seen) == 1000


def test_audit_rotation_creates_backup(tmp_path):
    path = tmp_path / "audit.log"
    # Cap sized so the first batch fills the active file, then rotation
    # leaves room for additional records before any second rotation.
    log = AuditLog(str(path), max_bytes=400)
    for i in range(6):
        log.record("padding", i=i, blob="x" * 30)
    backup = tmp_path / "audit.log.1"
    assert backup.exists(), "expected one rotation to have happened"
    rows_in_active = _read_jsonl(path)
    rows_in_backup = _read_jsonl(backup)
    assert rows_in_active, "active log must keep accepting writes after rotation"
    assert rows_in_backup, "rotated content must survive in .1"


def test_audit_no_rotation_when_disabled(tmp_path):
    path = tmp_path / "audit.log"
    log = AuditLog(str(path))  # default max_bytes=0
    for i in range(50):
        log.record("x", i=i, blob="y" * 200)
    assert not (tmp_path / "audit.log.1").exists()
    assert len(_read_jsonl(path)) == 50


def test_audit_rotation_active_stays_under_or_near_cap(tmp_path):
    """After rotation, the active file should hold only recent records."""
    path = tmp_path / "audit.log"
    cap = 300
    log = AuditLog(str(path), max_bytes=cap)
    for i in range(40):
        log.record("e", i=i, blob="z" * 40)
    # The active file must not have grown unbounded.
    assert path.stat().st_size <= cap + 200  # one trailing record's slack
