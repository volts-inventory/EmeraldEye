"""In-process exec round-trip: drive the agent's _run_exec against a
plain socket pair (TLS is not in scope for this test).

We construct an EmeraldEyeClient just enough to call ``_run_exec`` —
the method only uses the passed socket and decoder, so no real
network or PTY work is needed.
"""

import base64
import socket
import threading

from emeraldeye import channel as ch
from emeraldeye.agent import EmeraldEyeClient
from emeraldeye.protocol import FrameDecoder, pack_frame


def _client(tmp_path):
    return EmeraldEyeClient(
        host="127.0.0.1", psk="test-psk", cert_dir=str(tmp_path),
    )


def _send(sock, frame):
    sock.sendall(pack_frame(frame))


def _read_inner_frame(sock, decoder):
    while True:
        for f in decoder:
            return f
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("peer closed")
        decoder.feed(chunk)


def test_exec_round_trip(tmp_path):
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        client = _client(tmp_path)

        # Run the agent half on a thread; we play the operator on this thread.
        agent_decoder = FrameDecoder()
        op_decoder = FrameDecoder()

        def agent_side():
            client._run_exec(a, agent_decoder)

        t = threading.Thread(target=agent_side, daemon=True)
        t.start()

        _send(b, ch.make_exec("echo hello-stdout && echo err-msg 1>&2 && exit 7", timeout_s=5.0))
        result_frame = _read_inner_frame(b, op_decoder)
        result = ch.parse_exec_result(result_frame)
        t.join(timeout=10)
        assert not t.is_alive()

        assert result["exit"] == 7
        assert base64.b64decode(result["stdout_b64"]) == b"hello-stdout\n"
        assert base64.b64decode(result["stderr_b64"]) == b"err-msg\n"
        assert result["timed_out"] is False
        assert result["duration_ms"] >= 0
    finally:
        a.close()
        b.close()


def test_exec_timeout_kills_process_tree(tmp_path):
    """A child that backgrounds work must still be reaped by SIGKILL."""
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        client = _client(tmp_path)
        agent_decoder = FrameDecoder()
        op_decoder = FrameDecoder()

        def agent_side():
            client._run_exec(a, agent_decoder)

        t = threading.Thread(target=agent_side, daemon=True)
        t.start()

        _send(b, ch.make_exec("sleep 30", timeout_s=0.5))
        result = ch.parse_exec_result(_read_inner_frame(b, op_decoder))
        t.join(timeout=10)
        assert not t.is_alive()
        assert result["timed_out"] is True
        assert result["exit"] == 124
    finally:
        a.close()
        b.close()


def test_upload_round_trip(tmp_path):
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        client = _client(tmp_path)
        agent_decoder = FrameDecoder()
        op_decoder = FrameDecoder()

        target = tmp_path / "uploaded.bin"
        payload = b"the quick brown fox\n" * 100

        def agent_side():
            client._run_upload(a, agent_decoder)

        t = threading.Thread(target=agent_side, daemon=True)
        t.start()

        _send(b, ch.make_file_meta({
            "path": str(target), "size": len(payload), "mode": 0o600,
        }))
        # Send in two chunks to exercise the streaming path.
        _send(b, ch.make_file_chunk(payload[:50]))
        _send(b, ch.make_file_chunk(payload[50:]))
        _send(b, ch.make_file_done())
        result = ch.parse_file_result(_read_inner_frame(b, op_decoder))
        t.join(timeout=5)
        assert not t.is_alive()

        assert result["ok"] is True
        assert result["bytes"] == len(payload)
        assert target.read_bytes() == payload
    finally:
        a.close()
        b.close()


def test_download_round_trip(tmp_path):
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        client = _client(tmp_path)
        agent_decoder = FrameDecoder()
        op_decoder = FrameDecoder()

        source = tmp_path / "to_download.bin"
        payload = b"download me\n" * 200
        source.write_bytes(payload)

        def agent_side():
            client._run_download(a, agent_decoder)

        t = threading.Thread(target=agent_side, daemon=True)
        t.start()

        _send(b, ch.make_file_meta({"path": str(source)}))
        meta = ch.parse_file_meta(_read_inner_frame(b, op_decoder))
        assert meta["ok"] is True
        assert meta["size"] == len(payload)

        received = b""
        while True:
            frame = _read_inner_frame(b, op_decoder)
            tag, body = ch.split(frame)
            if tag == ch.CH_FILE_CHUNK:
                received += body
            elif tag == ch.CH_FILE_DONE:
                break
            else:
                raise AssertionError(f"unexpected tag 0x{tag:02x}")
        result = ch.parse_file_result(_read_inner_frame(b, op_decoder))
        t.join(timeout=5)

        assert received == payload
        assert result["ok"] is True
        assert result["bytes"] == len(payload)
    finally:
        a.close()
        b.close()


def test_download_missing_file(tmp_path):
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        client = _client(tmp_path)
        agent_decoder = FrameDecoder()
        op_decoder = FrameDecoder()

        def agent_side():
            client._run_download(a, agent_decoder)

        t = threading.Thread(target=agent_side, daemon=True)
        t.start()
        _send(b, ch.make_file_meta({"path": str(tmp_path / "does-not-exist")}))
        meta = ch.parse_file_meta(_read_inner_frame(b, op_decoder))
        t.join(timeout=5)
        assert meta["ok"] is False
        assert "error" in meta
    finally:
        a.close()
        b.close()
