"""Tests for the typed framing layer (emeraldeye.channel)."""

import base64

import pytest

from emeraldeye import channel as ch


class TestMode:
    @pytest.mark.parametrize("mode", [ch.MODE_SHELL, ch.MODE_EXEC, ch.MODE_UPLOAD, ch.MODE_DOWNLOAD])
    def test_roundtrip(self, mode):
        assert ch.parse_mode(ch.make_mode(mode)) == mode

    def test_unknown_mode_make_rejected(self):
        with pytest.raises(ValueError):
            ch.make_mode("telnet")

    def test_unknown_mode_parse_rejected(self):
        bad = bytes([ch.CH_MODE]) + b"telnet"
        with pytest.raises(ValueError, match="unknown mode"):
            ch.parse_mode(bad)

    def test_oversized_mode_rejected(self):
        # Bypass make_mode to construct a manually-too-long body.
        oversize = bytes([ch.CH_MODE]) + b"x" * 33
        with pytest.raises(ValueError, match="too long"):
            ch.parse_mode(oversize)

    def test_wrong_tag_rejected(self):
        with pytest.raises(ValueError, match="MODE"):
            ch.parse_mode(bytes([ch.CH_DATA]) + b"shell")


class TestExitFrame:
    def test_roundtrip(self):
        assert ch.parse_exit(ch.make_exit(0)) == 0
        assert ch.parse_exit(ch.make_exit(127)) == 127
        # Negative codes wrap to uint32 like signed-to-unsigned cast.
        assert ch.parse_exit(ch.make_exit(-1)) == 0xFFFFFFFF

    def test_wrong_tag_rejected(self):
        with pytest.raises(ValueError, match="EXIT"):
            ch.parse_exit(bytes([ch.CH_DATA]) + b"\x00\x00\x00\x00")

    def test_wrong_length_rejected(self):
        with pytest.raises(ValueError, match="uint32"):
            ch.parse_exit(bytes([ch.CH_EXIT]) + b"\x00\x00")


class TestExec:
    def test_request_roundtrip(self):
        msg = ch.make_exec("ls -la", timeout_s=5.0)
        out = ch.parse_exec(msg)
        assert out["cmd"] == "ls -la"
        assert out["timeout_s"] == 5.0

    def test_default_timeout(self):
        msg = ch.make_exec("uptime")
        assert ch.parse_exec(msg)["timeout_s"] == 60.0

    def test_result_roundtrip(self):
        msg = ch.make_exec_result(
            exit_code=2,
            stdout_b64=base64.b64encode(b"hi").decode(),
            stderr_b64=base64.b64encode(b"oops").decode(),
            duration_ms=42,
            timed_out=False,
        )
        result = ch.parse_exec_result(msg)
        assert result["exit"] == 2
        assert base64.b64decode(result["stdout_b64"]) == b"hi"
        assert base64.b64decode(result["stderr_b64"]) == b"oops"
        assert result["duration_ms"] == 42
        assert result["timed_out"] is False

    def test_oversized_payload_rejected(self):
        long_cmd = "x" * (ch.MAX_CONTROL_PAYLOAD + 1)
        with pytest.raises(ValueError, match="control payload too large"):
            ch.make_exec(long_cmd)


class TestFile:
    def test_meta_roundtrip(self):
        msg = ch.make_file_meta({"path": "/tmp/foo", "size": 12, "mode": 0o644})
        assert ch.parse_file_meta(msg) == {"path": "/tmp/foo", "size": 12, "mode": 0o644}

    def test_chunk_roundtrip(self):
        chunk = b"\x00\x01\x02\x03"
        assert ch.parse_file_chunk(ch.make_file_chunk(chunk)) == chunk

    def test_chunk_size_cap(self):
        too_big = b"x" * (ch.MAX_CHUNK + 1)
        with pytest.raises(ValueError, match="chunk too large"):
            ch.make_file_chunk(too_big)

    def test_done_frame(self):
        frame = ch.make_file_done()
        tag, body = ch.split(frame)
        assert tag == ch.CH_FILE_DONE
        assert body == b""

    def test_result_roundtrip(self):
        msg = ch.make_file_result({"ok": True, "sha256": "abc", "bytes": 7})
        out = ch.parse_file_result(msg)
        assert out["ok"] is True
        assert out["sha256"] == "abc"
        assert out["bytes"] == 7


class TestSplit:
    def test_empty_rejected(self):
        with pytest.raises(ValueError):
            ch.split(b"")

    def test_separates_tag_and_body(self):
        tag, body = ch.split(b"\x42hello")
        assert tag == 0x42
        assert body == b"hello"
