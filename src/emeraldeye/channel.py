"""Typed framing for the TLS-protected operator <-> agent channel.

The knock channel speaks a four-tag protocol. Once TLS is up, every
operator/agent interaction we want to support -- interactive shell,
fire-and-forget command, file push, file pull -- has to ride the same
socket. Rather than dedicate one TLS connection per use case, we run
all of them over a small typed framing layer:

    inner frame = uint8 tag || body

The outer transport is still :func:`emeraldeye.protocol.pack_frame`,
which length-prefixes the (tag + body) blob. TLS gives us
confidentiality, integrity, and ordering for free; this layer just
labels what the body means.

Mode negotiation
----------------

Immediately after TLS is established the operator sends a single MODE
frame whose body is one of ``shell``, ``exec``, ``upload``,
``download``. The agent dispatches accordingly. After that, the
mode-specific sub-protocol takes over until the agent closes the
connection.

Sub-protocols
-------------

* ``shell``     — operator and agent exchange raw bytes via DATA frames.
                  Agent emits an EXIT frame (uint32 BE exit code) when
                  the underlying shell terminates.
* ``exec``      — operator sends one EXEC frame
                  (``{"cmd": "...", "timeout_s": 60}``); agent runs it
                  with no PTY and replies with one EXEC_RESULT
                  (``{"exit", "stdout_b64", "stderr_b64",
                  "duration_ms", "timed_out"}``).
* ``upload``    — operator sends FILE_META (``{path, size, mode}``),
                  N FILE_CHUNK frames, FILE_DONE; agent replies with
                  one FILE_RESULT (``{ok, sha256?, error?}``).
* ``download``  — operator sends FILE_META (``{path}``); agent replies
                  with FILE_META (``{ok, size, mode, sha256, error?}``)
                  followed by FILE_CHUNK frames and a FILE_DONE.

All JSON bodies are UTF-8 encoded and bounded by
:data:`MAX_CONTROL_PAYLOAD` so a misbehaving peer can't blow up
operator memory through the control plane.
"""

from __future__ import annotations

import json
import struct
from typing import Any

CH_MODE = 0x01
CH_DATA = 0x02
CH_EXIT = 0x03
CH_EXEC = 0x04
CH_EXEC_RESULT = 0x05
CH_FILE_META = 0x06
CH_FILE_CHUNK = 0x07
CH_FILE_DONE = 0x08
CH_FILE_RESULT = 0x09

MODE_SHELL = "shell"
MODE_EXEC = "exec"
MODE_UPLOAD = "upload"
MODE_DOWNLOAD = "download"
VALID_MODES = {MODE_SHELL, MODE_EXEC, MODE_UPLOAD, MODE_DOWNLOAD}

MAX_CONTROL_PAYLOAD = 64 * 1024
MAX_CHUNK = 256 * 1024


def make(tag: int, body: bytes = b"") -> bytes:
    """Build a typed inner frame: uint8 tag || body."""
    if not 0 <= tag <= 0xFF:
        raise ValueError(f"tag out of range: {tag}")
    return bytes([tag]) + body


def split(frame: bytes) -> tuple[int, bytes]:
    """Split an inner frame into (tag, body); raise on empty input."""
    if not frame:
        raise ValueError("Empty channel frame")
    return frame[0], frame[1:]


def make_mode(mode: str) -> bytes:
    if mode not in VALID_MODES:
        raise ValueError(f"unknown mode: {mode!r}")
    return make(CH_MODE, mode.encode("ascii"))


def parse_mode(frame: bytes) -> str:
    tag, body = split(frame)
    if tag != CH_MODE:
        raise ValueError(f"expected MODE frame (0x01), got 0x{tag:02x}")
    if len(body) > 32:
        raise ValueError("mode payload too long")
    mode = body.decode("ascii", errors="strict")
    if mode not in VALID_MODES:
        raise ValueError(f"unknown mode: {mode!r}")
    return mode


def make_data(payload: bytes) -> bytes:
    return make(CH_DATA, payload)


def make_exit(code: int) -> bytes:
    return make(CH_EXIT, struct.pack("!I", code & 0xFFFFFFFF))


def parse_exit(frame: bytes) -> int:
    tag, body = split(frame)
    if tag != CH_EXIT:
        raise ValueError("expected EXIT frame")
    if len(body) != 4:
        raise ValueError("EXIT body must be uint32")
    return struct.unpack("!I", body)[0]


def _pack_json(tag: int, obj: Any) -> bytes:
    body = json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(body) > MAX_CONTROL_PAYLOAD:
        raise ValueError(f"control payload too large: {len(body)} bytes")
    return make(tag, body)


def _unpack_json(expected_tag: int, frame: bytes) -> dict[str, Any]:
    tag, body = split(frame)
    if tag != expected_tag:
        raise ValueError(f"expected tag 0x{expected_tag:02x}, got 0x{tag:02x}")
    if len(body) > MAX_CONTROL_PAYLOAD:
        raise ValueError("control payload too large")
    obj = json.loads(body.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("control payload must be a JSON object")
    return obj


def make_exec(cmd: str, timeout_s: float = 60.0) -> bytes:
    return _pack_json(CH_EXEC, {"cmd": cmd, "timeout_s": float(timeout_s)})


def parse_exec(frame: bytes) -> dict[str, Any]:
    obj = _unpack_json(CH_EXEC, frame)
    if "cmd" not in obj or not isinstance(obj["cmd"], str):
        raise ValueError("EXEC missing 'cmd' string")
    obj.setdefault("timeout_s", 60.0)
    return obj


def make_exec_result(exit_code: int, stdout_b64: str, stderr_b64: str,
                     duration_ms: int, timed_out: bool = False) -> bytes:
    return _pack_json(CH_EXEC_RESULT, {
        "exit": int(exit_code),
        "stdout_b64": stdout_b64,
        "stderr_b64": stderr_b64,
        "duration_ms": int(duration_ms),
        "timed_out": bool(timed_out),
    })


def parse_exec_result(frame: bytes) -> dict[str, Any]:
    obj = _unpack_json(CH_EXEC_RESULT, frame)
    for key in ("exit", "stdout_b64", "stderr_b64", "duration_ms", "timed_out"):
        if key not in obj:
            raise ValueError(f"EXEC_RESULT missing {key!r}")
    return obj


def make_file_meta(meta: dict[str, Any]) -> bytes:
    return _pack_json(CH_FILE_META, meta)


def parse_file_meta(frame: bytes) -> dict[str, Any]:
    return _unpack_json(CH_FILE_META, frame)


def make_file_chunk(chunk: bytes) -> bytes:
    if len(chunk) > MAX_CHUNK:
        raise ValueError(f"file chunk too large: {len(chunk)} bytes (max {MAX_CHUNK})")
    return make(CH_FILE_CHUNK, chunk)


def parse_file_chunk(frame: bytes) -> bytes:
    tag, body = split(frame)
    if tag != CH_FILE_CHUNK:
        raise ValueError("expected FILE_CHUNK")
    if len(body) > MAX_CHUNK:
        raise ValueError("file chunk too large")
    return body


def make_file_done() -> bytes:
    return make(CH_FILE_DONE)


def make_file_result(result: dict[str, Any]) -> bytes:
    return _pack_json(CH_FILE_RESULT, result)


def parse_file_result(frame: bytes) -> dict[str, Any]:
    return _unpack_json(CH_FILE_RESULT, frame)
