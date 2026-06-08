"""Tests for the audit webhook sink."""

from __future__ import annotations

import http.server
import json
import threading
import time

import pytest

from emeraldeye.audit import AuditLog
from emeraldeye.server import _build_webhook_sinks, parse_args
from emeraldeye.webhooks import WebhookSink, parse_webhook_spec


# ---------------------------------------------------------------------------
# parse_webhook_spec
# ---------------------------------------------------------------------------

def test_parse_webhook_spec_plain_url():
    url, events = parse_webhook_spec("https://example.com/hook")
    assert url == "https://example.com/hook"
    assert events is None


def test_parse_webhook_spec_with_filter():
    url, events = parse_webhook_spec("https://h/u,exec,handshake_ok")
    assert url == "https://h/u"
    assert events == ["exec", "handshake_ok"]


def test_parse_webhook_spec_strips_empty_segments():
    url, events = parse_webhook_spec("https://h/u, , exec, ")
    assert events == ["exec"]


def test_parse_webhook_spec_empty():
    url, events = parse_webhook_spec("")
    assert url == "" and events is None


# ---------------------------------------------------------------------------
# WebhookSink (with injected dispatcher to keep tests offline)
# ---------------------------------------------------------------------------

def test_sink_dispatches_each_submitted_record():
    seen = []
    sink = WebhookSink("http://test", dispatcher=lambda rec: seen.append(rec))
    try:
        for i in range(3):
            sink.submit({"event": "exec", "i": i})
        # Drain.
        deadline = time.time() + 1.0
        while len(seen) < 3 and time.time() < deadline:
            time.sleep(0.01)
    finally:
        sink.close(drain_timeout=1.0)
    assert sorted(r["i"] for r in seen) == [0, 1, 2]


def test_sink_filters_to_event_set():
    seen = []
    sink = WebhookSink(
        "http://test", events=["tofu_reject"],
        dispatcher=lambda rec: seen.append(rec),
    )
    try:
        sink.submit({"event": "exec"})
        sink.submit({"event": "tofu_reject", "agent_id": "a"})
        deadline = time.time() + 1.0
        while not seen and time.time() < deadline:
            time.sleep(0.01)
    finally:
        sink.close(drain_timeout=1.0)
    assert len(seen) == 1
    assert seen[0]["event"] == "tofu_reject"


def test_sink_swallows_dispatcher_errors():
    fired = []

    def bad(rec):
        fired.append(rec)
        raise RuntimeError("boom")

    sink = WebhookSink("http://test", dispatcher=bad)
    try:
        # Multiple submits despite the dispatcher raising on each.
        sink.submit({"event": "x"})
        sink.submit({"event": "x"})
        deadline = time.time() + 1.0
        while len(fired) < 2 and time.time() < deadline:
            time.sleep(0.01)
    finally:
        sink.close(drain_timeout=1.0)
    assert len(fired) == 2


def test_sink_drop_when_queue_full():
    blocked = threading.Event()
    released = threading.Event()

    def slow(rec):
        blocked.set()
        released.wait(timeout=2.0)

    sink = WebhookSink(
        "http://test", queue_depth=1, dispatcher=slow,
    )
    try:
        # First submit gets pulled by the worker (blocks).
        sink.submit({"event": "first"})
        blocked.wait(timeout=2.0)
        # Queue is empty; second submit lands in the queue.
        assert sink.submit({"event": "second"}) is True
        # Third submit can't fit; it should be dropped.
        assert sink.submit({"event": "third"}) is False
    finally:
        released.set()
        sink.close(drain_timeout=2.0)


def test_sink_rejects_empty_url():
    with pytest.raises(ValueError):
        WebhookSink("")


# ---------------------------------------------------------------------------
# AuditLog integrates sinks
# ---------------------------------------------------------------------------

def test_audit_log_fans_out_to_sinks(tmp_path):
    seen = []
    sink = WebhookSink("http://test", dispatcher=lambda rec: seen.append(rec))
    try:
        log = AuditLog(str(tmp_path / "a.log"), sinks=[sink])
        log.record("exec", agent_id="a", cmd="uptime", exit=0)
        deadline = time.time() + 1.0
        while not seen and time.time() < deadline:
            time.sleep(0.01)
    finally:
        sink.close(drain_timeout=1.0)
    assert seen[0]["event"] == "exec"
    assert seen[0]["agent_id"] == "a"


# ---------------------------------------------------------------------------
# CLI plumbing
# ---------------------------------------------------------------------------

def test_webhook_cli_flag_parses(tmp_path):
    args = parse_args([
        "--psk", "x", "--cert-dir", str(tmp_path),
        "--webhook", "https://h/u",
        "--webhook", "https://h2/u,exec",
    ])
    assert args.webhook == ["https://h/u", "https://h2/u,exec"]


def test_build_webhook_sinks_skips_blank_spec(tmp_path):
    sinks = _build_webhook_sinks(["", "https://h/u"])
    try:
        assert len(sinks) == 1
        assert sinks[0].url == "https://h/u"
    finally:
        for s in sinks:
            s.close(drain_timeout=1.0)


# ---------------------------------------------------------------------------
# End-to-end with an in-process HTTP server (uses real urllib path)
# ---------------------------------------------------------------------------

class _CapturingHandler(http.server.BaseHTTPRequestHandler):
    received: list = []

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        self.received.append(json.loads(body))
        self.send_response(204)
        self.end_headers()

    def log_message(self, *a, **kw):
        pass


@pytest.fixture
def http_server():
    _CapturingHandler.received = []
    server = http.server.HTTPServer(("127.0.0.1", 0), _CapturingHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


def test_webhook_real_http_post(http_server, tmp_path):
    host, port = http_server.server_address
    sink = WebhookSink(f"http://{host}:{port}/hook")
    try:
        sink.submit({"event": "tofu_reject", "agent_id": "x"})
        deadline = time.time() + 2.0
        while not _CapturingHandler.received and time.time() < deadline:
            time.sleep(0.02)
    finally:
        sink.close(drain_timeout=2.0)
    assert _CapturingHandler.received
    assert _CapturingHandler.received[0]["event"] == "tofu_reject"
