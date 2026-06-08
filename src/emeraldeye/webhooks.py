"""Outbound webhooks for important audit events.

The operator wires up one or more URLs (with optional per-URL event
filters) and every matching audit record is POSTed as a JSON body.
Hooks fire on a background thread so a slow webhook never blocks the
audit log -- a flaky alertmanager must not stop EmeraldEye from
recording the next exec.

Wire format:

    POST <url>
    Content-Type: application/json
    Body: <one audit record, the same dict written to audit.log>

This is intentionally minimal: no signatures, no retries beyond the
in-process queue. Operators should put a real alerting tier behind the
URL if they need reliability. Use HTTPS to a host you trust.
"""

from __future__ import annotations

import json
import logging
import queue
import threading
import time
import urllib.error
import urllib.request

_log = logging.getLogger("emeraldeye.webhooks")


# Conservative defaults: a single bound thread, a small queue. The
# operator can tune by setting more aggressive caps in a future
# revision; for now we'd rather drop late notifications than balloon
# memory under a webhook outage.
_DEFAULT_TIMEOUT = 5.0
_DEFAULT_QUEUE_DEPTH = 256


class WebhookSink:
    """Single URL + optional event filter + drop-on-overflow queue.

    Spawns one daemon thread on first ``submit`` that drains the queue
    until ``close()``. We deliberately do not block in ``submit`` --
    audit must remain non-blocking even if the webhook target is dead.
    """

    def __init__(self, url: str, events=None, *, timeout: float = _DEFAULT_TIMEOUT,
                 queue_depth: int = _DEFAULT_QUEUE_DEPTH,
                 dispatcher=None) -> None:
        if not url:
            raise ValueError("webhook url required")
        self.url = url
        self.events = set(events) if events else None
        self.timeout = float(timeout)
        self._queue: queue.Queue = queue.Queue(maxsize=queue_depth)
        self._stop = threading.Event()
        # Test seam: callers can override how a single record is POSTed.
        # Assign BEFORE starting the worker so _run can never observe an
        # un-set _dispatcher (use-before-init race).
        self._dispatcher = dispatcher or self._post
        self._thread = threading.Thread(target=self._run, daemon=True, name=f"webhook:{url}")
        self._thread.start()

    def submit(self, record: dict) -> bool:
        """Enqueue ``record`` for delivery. Returns False if dropped (queue full)."""
        if self.events is not None and record.get("event") not in self.events:
            return False
        try:
            self._queue.put_nowait(record)
        except queue.Full:
            _log.warning("webhook %s queue full; dropping %s", self.url, record.get("event"))
            return False
        return True

    def close(self, drain_timeout: float = 5.0) -> None:
        self._stop.set()
        self._thread.join(timeout=drain_timeout)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                record = self._queue.get(timeout=0.25)
            except queue.Empty:
                continue
            try:
                self._dispatcher(record)
            except Exception:  # pragma: no cover - safety net only
                _log.warning("webhook %s delivery raised", self.url, exc_info=True)
            finally:
                self._queue.task_done()

    def _post(self, record: dict) -> None:
        body = json.dumps(record, sort_keys=True).encode("utf-8")
        req = urllib.request.Request(
            self.url, data=body, method="POST",
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                resp.read()
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            _log.warning("webhook %s delivery failed: %s", self.url, exc)


def parse_webhook_spec(raw: str):
    """Parse ``URL[,event1[,event2...]]`` from a CLI flag."""
    if not raw or "," not in raw:
        return raw, None
    url, _, rest = raw.partition(",")
    events = [e.strip() for e in rest.split(",") if e.strip()]
    return url, events or None
