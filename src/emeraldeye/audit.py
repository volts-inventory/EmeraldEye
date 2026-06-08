"""Operator-side audit log and per-session recording.

Why
---

A shell hand-out tool that does not record what happened is hard to
defend in any environment with even mild compliance pressure. Two
complementary streams cover that here:

* **Audit log** -- one JSON object per line in
  ``<cert_dir>/audit.log``. Records every meaningful operator action
  and every protocol-level event (check-in, HELLO, handshake outcome,
  TOFU decision, session open/close, exec request and exit code,
  upload/download with sha256). Keys are sorted so the file is stable
  to diff. Writes are append-only with a per-instance lock and a
  single ``write()`` per record so concurrent appends from multiple
  threads do not interleave at sub-line granularity.

* **Session recordings** -- one file per shell session under
  ``<cert_dir>/sessions/<id>.log``. JSON-lines: each PTY chunk is one
  record with millisecond timestamp, direction (``in`` from operator,
  ``out`` from agent), and either ``data`` (UTF-8 decodable bytes) or
  ``data_b64`` (otherwise). Header and footer are JSON too, so the
  whole file parses with a one-liner ``jq``. ``emeraldeye-server
  --replay <id>`` (or the REPL ``replay`` verb) walks the file with
  realistic timing.

These are operator-side files. The agent never sees them. The
operator can disable recording with ``--no-session-recording`` or
redirect both files with ``--audit-log`` / ``--session-dir``.
"""

from __future__ import annotations

import base64 as _base64
import datetime as _dt
import hashlib
import json
import logging
import os
import threading
import time
import uuid
from typing import Any, Optional


# Sentinel "previous hash" for the very first chained record in a chain.
_GENESIS_HASH = "0" * 64

_log = logging.getLogger("emeraldeye.audit")


class AuditLog:
    """Thread-safe append-only JSON-lines audit log.

    A failed write -- read-only filesystem, full disk, permission
    error -- is logged at WARNING and swallowed: dropping the listener
    thread because we can't take notes is worse than missing a record.

    ``max_bytes`` enables single-file rotation: when an append would
    push the file past the cap, the current file is renamed to
    ``<path>.1`` (overwriting any previous .1) and a fresh file is
    opened. ``0`` disables rotation entirely.
    """

    def __init__(self, path: str, max_bytes: int = 0, sinks=None) -> None:
        self.path = path
        self.max_bytes = int(max_bytes)
        self.sinks = list(sinks) if sinks else []
        parent = os.path.dirname(os.path.abspath(path)) or "."
        os.makedirs(parent, exist_ok=True)
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            os.close(fd)
        except OSError as exc:
            _log.warning("audit log %s could not be opened: %s", path, exc)
        self._lock = threading.Lock()
        # Hash chain state: each newly-written record carries a ``prev`` field
        # equal to the previous record's ``hash``, so any insertion, deletion,
        # edit, or reorder of records breaks ``audit --verify``. We bootstrap
        # by scanning for the most recent chained record on disk.
        self._last_hash = self._scan_last_hash()

    def record(self, event: str, **fields: Any) -> dict:
        """Append a record. Extra keyword args become top-level fields.

        Each record carries both ``ts`` (float epoch seconds, easy to
        sort) and ``ts_iso`` (UTC ISO-8601, friendly for SIEMs), plus the
        hash-chain fields ``prev`` and ``hash``.
        """
        now = time.time()
        record = {
            "ts": now,
            "ts_iso": _dt.datetime.fromtimestamp(now, tz=_dt.timezone.utc).isoformat(),
            "event": event,
        }
        for key, value in fields.items():
            record[key] = _scrub(value)
        with self._lock:
            record["prev"] = self._last_hash
            record["hash"] = _chain_hash(record)
            line = json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
            try:
                if self.max_bytes > 0:
                    self._maybe_rotate(len(line))
                with open(self.path, "a") as f:
                    f.write(line)
                    # An audit record that isn't durable is worse than slow:
                    # fsync so a crash right after an exec/upload doesn't lose
                    # the record (and the hash-chain link) of what happened.
                    f.flush()
                    os.fsync(f.fileno())
                self._last_hash = record["hash"]
            except OSError as exc:
                _log.warning(
                    "failed to append %s record to audit log %s: %s",
                    event, self.path, exc,
                )
        # Sink dispatch is best-effort; a misbehaving sink must never
        # take down whichever thread called record().
        for sink in self.sinks:
            try:
                sink.submit(record)
            except Exception:  # pragma: no cover - safety net
                _log.warning("audit sink raised on %s", event, exc_info=True)
        return record

    def _scan_last_hash(self) -> str:
        """Return the most recent record's ``hash`` field, or genesis.

        Walks the active file (most recent records last) and the rotated
        file if present. Legacy records without a ``hash`` field are
        skipped — the chain restarts from the next chained record.
        """
        latest = _GENESIS_HASH
        for path in (self.path + ".1", self.path):
            try:
                fp = open(path, "r")
            except FileNotFoundError:
                continue
            try:
                for line in fp:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    h = rec.get("hash")
                    if isinstance(h, str) and len(h) == 64:
                        latest = h
            finally:
                fp.close()
        return latest

    def _maybe_rotate(self, incoming_bytes: int) -> None:
        """Rotate ``path`` -> ``path.1`` if the next write would overflow.

        Caller must hold ``self._lock``.
        """
        try:
            current = os.path.getsize(self.path)
        except OSError:
            return
        if current + incoming_bytes <= self.max_bytes:
            return
        backup = self.path + ".1"
        try:
            os.replace(self.path, backup)
        except OSError as exc:
            _log.warning(
                "audit log %s could not be rotated to %s: %s",
                self.path, backup, exc,
            )
            return
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            os.close(fd)
        except OSError as exc:
            _log.warning("audit log %s could not be re-opened after rotation: %s", self.path, exc)


def _chain_hash(record: dict) -> str:
    """SHA-256 of the canonical JSON of ``record`` with the ``hash`` field removed.

    The same canonical form (``sort_keys=True``, ``separators=(",", ":")``) is
    used for the wire format, so the verifier can re-derive this without
    needing the original line bytes.
    """
    redacted = {k: v for k, v in record.items() if k != "hash"}
    blob = json.dumps(redacted, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def verify_audit_chain(path: str, include_rotated: bool = True):
    """Walk an audit log file (and optionally its .1) and report chain breaks.

    Returns ``(records_checked, breaks)`` where ``breaks`` is a list of
    ``(line_number, reason)`` tuples. A clean log returns an empty list.
    Records that lack a ``hash`` field (legacy, written before the chain
    was added) are counted but neither validated nor used to advance the
    chain pointer — they are reported separately when iterating manually.

    Limits (by design — the chain is an *integrity* aid, not an
    authenticated log): the hash is plain SHA-256 with no secret key, so it
    detects accidental edits, in-place tampering, reordering, and deletion
    of interior records, but it CANNOT detect truncation of records from the
    *end* of the log (the remaining prefix is still a valid chain), and an
    adversary who can write the file and knows this format can recompute the
    whole chain after an edit. Defend the file with OS permissions and ship
    records off-host (e.g. ``--webhook``) for stronger guarantees.
    """
    expected_prev = _GENESIS_HASH
    breaks: list = []
    n = 0
    files: list = []
    if include_rotated:
        files.append(path + ".1")
    files.append(path)
    for fpath in files:
        try:
            fp = open(fpath, "r")
        except FileNotFoundError:
            continue
        try:
            for line in fp:
                line = line.rstrip("\n")
                if not line.strip():
                    continue
                n += 1
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as exc:
                    breaks.append((n, f"malformed json: {exc}"))
                    continue
                stored = record.get("hash")
                if not isinstance(stored, str) or len(stored) != 64:
                    # Pre-chain record: skip without disturbing the chain.
                    continue
                claimed_prev = record.get("prev")
                if claimed_prev != expected_prev:
                    breaks.append((
                        n,
                        f"prev mismatch: stored {claimed_prev!r}, expected {expected_prev!r}",
                    ))
                computed = _chain_hash(record)
                if computed != stored:
                    breaks.append((n, f"hash mismatch (computed {computed!r})"))
                expected_prev = stored
        finally:
            fp.close()
    return n, breaks


def _scrub(value: Any) -> Any:
    """Make a value safe to round-trip through json.dumps without surprise."""
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            return value.hex()
    if isinstance(value, dict):
        return {str(k): _scrub(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_scrub(v) for v in value]
    return repr(value)


class SessionRecorder:
    """Captures shell I/O for one session as a JSON-lines event stream.

    Open one per shell session; call :meth:`from_operator` for bytes
    typed by the operator and :meth:`from_agent` for bytes coming back.
    Each call emits one ``{"ts","dir","data"|"data_b64"}`` record. The
    file starts with a ``session_start`` line and ends with a
    ``session_end`` line, both also JSON, so the whole recording is
    safely parseable with ``jq`` / ``json.loads`` line by line. The
    ``replay`` tooling reconstructs timing from the per-record ``ts``.
    """

    DIR_IN = "in"   # operator -> agent (bytes the operator typed)
    DIR_OUT = "out"  # agent -> operator (bytes the agent emitted)

    def __init__(self, path: str, session_id: str) -> None:
        self.path = path
        self.session_id = session_id
        parent = os.path.dirname(os.path.abspath(path)) or "."
        os.makedirs(parent, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
        self._lock = threading.Lock()
        # Recordings carry raw shell I/O (typed passwords, secrets the
        # operator catted, etc.). Restrict to the operator's user.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        self._fp = os.fdopen(fd, "ab")
        self._emit({
            "ts": time.time(),
            "event": "session_start",
            "session_id": session_id,
        })

    def from_operator(self, data: bytes) -> None:
        self._chunk(self.DIR_IN, data)

    def from_agent(self, data: bytes) -> None:
        self._chunk(self.DIR_OUT, data)

    def _chunk(self, direction: str, data: bytes) -> None:
        if not data:
            return
        record: dict = {"ts": time.time(), "dir": direction}
        try:
            record["data"] = data.decode("utf-8")
        except UnicodeDecodeError:
            record["data_b64"] = _base64.b64encode(data).decode("ascii")
        self._emit(record)

    def _emit(self, record: dict) -> None:
        line = json.dumps(record, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        with self._lock:
            if self._fp.closed:
                return
            self._fp.write(line)
            self._fp.flush()

    def close(self, exit_code: Optional[int] = None) -> None:
        with self._lock:
            if self._fp.closed:
                return
            footer = json.dumps({
                "ts": time.time(),
                "event": "session_end",
                "session_id": self.session_id,
                "exit": exit_code,
            }, sort_keys=True, separators=(",", ":")).encode() + b"\n"
            try:
                self._fp.write(footer)
                self._fp.flush()
            finally:
                self._fp.close()


def new_session_id() -> str:
    return uuid.uuid4().hex[:16]


def iter_audit_records(path: str, include_rotated: bool = True):
    """Yield audit records (dicts) from ``path``, then ``path.1`` if asked.

    The rotated file is walked *after* the active file because that is
    what most "tail latest first" UI loops expect; callers that need
    chronological order should sort by ``ts`` afterwards. Malformed
    lines are skipped rather than aborting -- the audit log is a
    diagnostic and should remain readable through partial corruption.
    """
    yield from _iter_file_records(path)
    if include_rotated:
        yield from _iter_file_records(path + ".1")


def _iter_file_records(path: str):
    try:
        fp = open(path, "r")
    except FileNotFoundError:
        return
    try:
        for line in fp:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue
    finally:
        fp.close()


def filter_records(records, *, event=None, agent_id=None, since=None, until=None,
                   substring=None):
    """In-memory filter over audit records.

    ``event`` / ``agent_id`` accept either a string (exact match) or an
    iterable of strings (any match). ``since``/``until`` are epoch
    seconds and inclusive. ``substring`` is a case-insensitive substring
    test over the JSON-serialized record -- a deliberately blunt grep
    that lets the operator search for an IP, a path, a UUID, etc.
    without learning every event field name.
    """
    event_set = _coerce_set(event)
    agent_set = _coerce_set(agent_id)
    needle = substring.lower() if substring else None
    for record in records:
        if event_set is not None and record.get("event") not in event_set:
            continue
        if agent_set is not None and record.get("agent_id", "") not in agent_set:
            continue
        ts = record.get("ts", 0)
        if since is not None and ts < since:
            continue
        if until is not None and ts > until:
            continue
        if needle is not None:
            blob = json.dumps(record, sort_keys=True).lower()
            if needle not in blob:
                continue
        yield record


def _coerce_set(value):
    if value is None:
        return None
    if isinstance(value, str):
        return {value}
    return set(value)


def iter_session_records(path: str):
    """Yield session log records (dicts) one at a time. Skip bad lines."""
    yield from _iter_file_records(path)


def replay_session(path: str, *, speed: float = 1.0, max_gap: float = 2.0,
                   include_operator: bool = False, sleep=time.sleep,
                   writer=None):
    """Play back a recorded shell session to ``writer`` (default stdout).

    Timing between events is the wall-clock delta from the recording,
    divided by ``speed`` (so ``speed=10`` is roughly 10x). Pauses are
    capped at ``max_gap`` seconds so a midnight-to-morning idle does not
    stall the replay. Operator keystrokes are skipped by default because
    the agent's PTY echoes them right back, so including both produces
    doubled output; pass ``include_operator=True`` to see exactly what
    was typed.

    Returns the number of bytes written. Raises ``FileNotFoundError``
    if the recording is missing.
    """
    import sys
    if writer is None:
        writer = sys.stdout.buffer
    last_ts = None
    written = 0
    for record in iter_session_records(path):
        event = record.get("event")
        if event == "session_start":
            last_ts = record.get("ts")
            continue
        if event == "session_end":
            break
        direction = record.get("dir")
        if direction is None:
            continue
        if direction == "in" and not include_operator:
            continue
        ts = record.get("ts")
        if last_ts is not None and ts is not None:
            gap = max(0.0, ts - last_ts) / max(speed, 0.001)
            if gap > max_gap:
                gap = max_gap
            if gap > 0:
                sleep(gap)
        last_ts = ts
        payload = _decode_chunk(record)
        if payload:
            try:
                writer.write(payload)
                writer.flush()
            except (AttributeError, TypeError):
                # text-mode writer: best-effort decode
                writer.write(payload.decode("utf-8", errors="replace"))
            written += len(payload)
    return written


def _decode_chunk(record: dict) -> bytes:
    if "data" in record and isinstance(record["data"], str):
        return record["data"].encode("utf-8", errors="replace")
    blob = record.get("data_b64")
    if isinstance(blob, str):
        try:
            return _base64.b64decode(blob)
        except (ValueError, TypeError):
            return b""
    return b""


def parse_since(value):
    """Parse an operator-typed window like '15m' / '2h' / '1d' into seconds.

    Bare integers are taken as seconds. Returns ``None`` if ``value`` is
    falsy. Raises :class:`ValueError` on garbage.
    """
    if value is None or value == "":
        return None
    s = str(value).strip().lower()
    if not s:
        return None
    suffixes = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    if s[-1] in suffixes:
        try:
            n = float(s[:-1])
        except ValueError as exc:
            raise ValueError(f"bad duration: {value!r}") from exc
        return n * suffixes[s[-1]]
    try:
        return float(s)
    except ValueError as exc:
        raise ValueError(f"bad duration: {value!r}") from exc
