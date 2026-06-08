"""Shared wire-format helpers for the EmeraldEye protocol.

Both the unencrypted knock channel (heartbeat + authenticated cert
exchange) and the established TLS shell stream carry length-prefixed
frames:

    +----------------+----------------+
    | uint32 length  |    payload     |
    | (big-endian)   | (length bytes) |
    +----------------+----------------+

Frames inside the TLS stream get TLS's confidentiality, integrity and
ordering for free; this layer just preserves message boundaries.

Knock-channel frames carry a one-byte type tag followed by per-message
fields. The cert-exchange messages are authenticated with HMAC-SHA256
under a pre-shared key plus a server-generated nonce, so an on-path
attacker can't substitute a cert.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import struct
import time
from typing import Any, Iterator

_FRAME_HEADER = struct.Struct("!I")
MAX_FRAME = 16 * 1024 * 1024
# The knock channel only ever carries tiny frames (1-byte tags, a HELLO
# capped at 4 KiB, and OFFER/RESPOND certs ~1-2 KiB). Cap its decoder well
# below MAX_FRAME so an unauthenticated peer can't pin large buffers.
KNOCK_MAX_FRAME = 64 * 1024

# Knock-channel message tags
TAG_KNOCK = 0x01
TAG_OFFER = 0x02
TAG_RESPOND = 0x03
TAG_GO = 0x04
TAG_HELLO = 0x05  # agent → server, carries JSON metadata (id, hostname, ...)

NONCE_LEN = 16
HMAC_LEN = 32  # sha256

ROLE_SERVER = b"server"
ROLE_AGENT = b"agent"


def _mac(psk: bytes, role: bytes, nonce: bytes, cert: bytes) -> bytes:
    return hmac.new(psk, role + nonce + cert, hashlib.sha256).digest()


def make_knock() -> bytes:
    return bytes([TAG_KNOCK])


def make_go() -> bytes:
    return bytes([TAG_GO])


def cert_fingerprint(cert_pem: bytes) -> str:
    """Return the SHA-256 fingerprint of a PEM cert as lower-case hex."""
    return hashlib.sha256(cert_pem).hexdigest()


def make_offer(server_cert: bytes, psk: bytes) -> tuple[bytes, bytes]:
    """Build an OFFER message; return (message_bytes, nonce).

    The caller keeps the nonce so it can later verify the matching
    RESPOND.
    """
    nonce = secrets.token_bytes(NONCE_LEN)
    sig = _mac(psk, ROLE_SERVER, nonce, server_cert)
    return bytes([TAG_OFFER]) + nonce + sig + server_cert, nonce


def parse_offer(message: bytes, psk: bytes) -> tuple[bytes, bytes]:
    """Verify an OFFER message; return (nonce, cert) or raise ValueError."""
    min_len = 1 + NONCE_LEN + HMAC_LEN + 1
    if not message or message[0] != TAG_OFFER:
        raise ValueError("Expected OFFER tag")
    if len(message) < min_len:
        raise ValueError("OFFER message too short")
    nonce = message[1:1 + NONCE_LEN]
    sig = message[1 + NONCE_LEN:1 + NONCE_LEN + HMAC_LEN]
    cert = message[1 + NONCE_LEN + HMAC_LEN:]
    expected = _mac(psk, ROLE_SERVER, nonce, cert)
    if not hmac.compare_digest(expected, sig):
        raise ValueError("OFFER HMAC verification failed")
    return nonce, cert


def make_respond(agent_cert: bytes, psk: bytes, nonce: bytes) -> bytes:
    sig = _mac(psk, ROLE_AGENT, nonce, agent_cert)
    return bytes([TAG_RESPOND]) + sig + agent_cert


def parse_respond(message: bytes, psk: bytes, nonce: bytes) -> bytes:
    """Verify a RESPOND message; return cert or raise ValueError."""
    min_len = 1 + HMAC_LEN + 1
    if not message or message[0] != TAG_RESPOND:
        raise ValueError("Expected RESPOND tag")
    if len(message) < min_len:
        raise ValueError("RESPOND message too short")
    sig = message[1:1 + HMAC_LEN]
    cert = message[1 + HMAC_LEN:]
    expected = _mac(psk, ROLE_AGENT, nonce, cert)
    if not hmac.compare_digest(expected, sig):
        raise ValueError("RESPOND HMAC verification failed")
    return cert


def make_hello(metadata: dict[str, Any]) -> bytes:
    """Build a HELLO frame carrying agent metadata as UTF-8 JSON."""
    body = json.dumps(metadata, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return bytes([TAG_HELLO]) + body


MAX_HELLO_BYTES = 4096
MAX_HELLO_FIELD = 256


def parse_hello(message: bytes) -> dict[str, Any]:
    """Parse a HELLO frame; return its metadata dict or raise ValueError.

    HELLO arrives on the unauthenticated knock channel, so we cap both
    the overall payload and individual string fields to keep a hostile
    peer from blowing up server memory or sneaking control sequences
    onto the operator's terminal.
    """
    if not message or message[0] != TAG_HELLO:
        raise ValueError("Expected HELLO tag")
    if len(message) > MAX_HELLO_BYTES:
        raise ValueError(f"HELLO payload too large: {len(message)} bytes (max {MAX_HELLO_BYTES})")
    try:
        meta = json.loads(message[1:].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"HELLO payload not valid JSON: {exc}") from exc
    if not isinstance(meta, dict):
        raise ValueError("HELLO payload must be a JSON object")
    cleaned: dict = {}
    for key, value in meta.items():
        if not isinstance(key, str) or len(key) > MAX_HELLO_FIELD:
            raise ValueError("HELLO key must be a short string")
        # Sanitize keys too, not just values: a hostile agent could otherwise
        # smuggle terminal-control bytes through a JSON *key* that later gets
        # rendered to the operator's screen.
        safe_key = sanitize_terminal_text(key)
        if isinstance(value, str):
            if len(value) > MAX_HELLO_FIELD:
                raise ValueError(f"HELLO field {key!r} exceeds {MAX_HELLO_FIELD} chars")
            cleaned[safe_key] = sanitize_terminal_text(value)
        elif isinstance(value, (int, float, bool)) or value is None:
            cleaned[safe_key] = value
        else:
            raise ValueError(f"HELLO field {key!r} has unsupported type {type(value).__name__}")
    return cleaned


def sanitize_terminal_text(text: str) -> str:
    """Strip control characters that would corrupt operator-side terminal output.

    Replaces any C0/C1 control byte (including ESC, CR, LF, BS, DEL) with
    '?'. Whitespace is collapsed so a hostile HELLO field can't insert
    blank rows in the operator menu.
    """
    out = []
    for ch in text:
        codepoint = ord(ch)
        if codepoint < 0x20 or codepoint == 0x7F or 0x80 <= codepoint <= 0x9F:
            out.append("?")
        else:
            out.append(ch)
    return "".join(out)


def message_tag(message: bytes) -> int:
    if not message:
        raise ValueError("Empty message")
    return message[0]


def pack_frame(payload: bytes) -> bytes:
    """Encode a single frame for transmission."""
    if len(payload) > MAX_FRAME:
        raise ValueError(f"Frame too large: {len(payload)} bytes (max {MAX_FRAME})")
    return _FRAME_HEADER.pack(len(payload)) + payload


def read_one_frame(sock, decoder: "FrameDecoder", timeout: float) -> bytes:
    """Block until ``decoder`` produces one full frame and return it.

    Reads from ``sock`` in 4 KiB chunks, feeding the decoder until at
    least one frame is buffered. ``timeout`` bounds the whole call (not
    each recv).
    """
    deadline = time.monotonic() + timeout
    while True:
        for frame in decoder:
            return frame
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("timed out waiting for channel frame")
        sock.settimeout(remaining)
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("peer closed channel")
        decoder.feed(chunk)


class FrameDecoder:
    """Streaming length-prefixed frame parser.

    Feed arbitrary byte chunks via :meth:`feed`; iterate to drain any
    fully-buffered frames. Partial frames are kept across calls.
    """

    __slots__ = ("_buf", "_max_frame")

    def __init__(self, max_frame: int = MAX_FRAME) -> None:
        self._buf = bytearray()
        # Per-decoder cap. The plaintext knock channel sets a small cap so a
        # peer can't force the server to buffer up to MAX_FRAME (16 MiB) per
        # connection before a higher layer rejects an oversized message.
        self._max_frame = max_frame

    def feed(self, data: bytes) -> None:
        if data:
            self._buf.extend(data)

    def __iter__(self) -> Iterator[bytes]:
        return self

    def __next__(self) -> bytes:
        if len(self._buf) < 4:
            raise StopIteration
        (size,) = _FRAME_HEADER.unpack_from(self._buf, 0)
        if size > self._max_frame:
            raise ValueError(f"Frame too large: {size} bytes (max {self._max_frame})")
        if len(self._buf) < 4 + size:
            raise StopIteration
        frame = bytes(self._buf[4:4 + size])
        del self._buf[:4 + size]
        return frame
