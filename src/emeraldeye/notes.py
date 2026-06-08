"""Persistent operator-side per-agent notes.

Operators accumulate small bits of context as they manage a fleet — "this
host's NIC is flaky", "talk to ops before rebooting", "running an old
kernel on purpose for the perf test". Tags can't capture free-form text;
the audit log records actions, not intent. Notes are the third file
('what does the operator *think* about this host?') that closes the loop.

Storage lives next to the tag and lock stores at
``<cert_dir>/agent_notes.json`` keyed by ``agent_id``. Each entry records
the free-form text and an updated-at timestamp.
"""

from __future__ import annotations

import json
import threading
import time
from typing import Optional

from emeraldeye._atomicio import atomic_write_text as _atomic_write


MAX_NOTE_BYTES = 4096


class NoteStore:
    """Map of agent_id -> {"text": str, "updated_at": float}. Thread-safe."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._data = self._load()

    def _load(self) -> dict:
        try:
            with open(self.path, "r") as f:
                raw = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            return {}
        if not isinstance(raw, dict):
            return {}
        out: dict = {}
        for agent_id, entry in raw.items():
            if not isinstance(agent_id, str) or not isinstance(entry, dict):
                continue
            text = str(entry.get("text", ""))
            out[agent_id] = {
                "text": text,
                "updated_at": float(entry.get("updated_at", 0)),
            }
        return out

    def _save_locked(self) -> None:
        _atomic_write(self.path, json.dumps(self._data, sort_keys=True, indent=2))

    def set(self, agent_id: str, text: str) -> dict:
        if not agent_id:
            return {}
        text = (text or "").strip()
        if len(text.encode("utf-8")) > MAX_NOTE_BYTES:
            raise ValueError(f"note exceeds {MAX_NOTE_BYTES} bytes")
        with self._lock:
            if not text:
                self._data.pop(agent_id, None)
                self._save_locked()
                return {}
            entry = {"text": text, "updated_at": time.time()}
            self._data[agent_id] = entry
            self._save_locked()
            return dict(entry)

    def clear(self, agent_id: str) -> bool:
        if not agent_id:
            return False
        with self._lock:
            if self._data.pop(agent_id, None) is None:
                return False
            self._save_locked()
            return True

    def get(self, agent_id: str) -> Optional[dict]:
        with self._lock:
            entry = self._data.get(agent_id)
            return dict(entry) if entry else None

    def all(self) -> dict:
        with self._lock:
            return {k: dict(v) for k, v in self._data.items()}
