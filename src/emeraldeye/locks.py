"""Persistent operator-side quarantine for agents.

A locked agent is one the operator has explicitly marked "do not target".
The selector machinery still resolves to it, but mutating verbs (``run``,
``shell``, ``upload``, ``download``) refuse to act unless the operator
passes ``--force``. Use cases: a host is mid-incident; a node is being
drained for hardware replacement; a tester wants to be sure they don't
accidentally fanout to staging.

Storage lives next to the tag store at ``<cert_dir>/agent_locks.json``
keyed by ``agent_id``. Each entry carries a human-readable reason and a
locked-at timestamp so an investigator can answer "why is this host
locked, and since when?" from the file alone.
"""

from __future__ import annotations

import json
import threading
import time
from typing import Optional

from emeraldeye._atomicio import atomic_write_text as _atomic_write


class LockStore:
    """Map of agent_id -> {"reason": str, "locked_at": float}. Thread-safe."""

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
            out[agent_id] = {
                "reason": str(entry.get("reason", "")),
                "locked_at": float(entry.get("locked_at", 0)),
            }
        return out

    def _save_locked(self) -> None:
        _atomic_write(self.path, json.dumps(self._data, sort_keys=True, indent=2))

    def lock(self, agent_id: str, reason: str = "") -> dict:
        if not agent_id:
            return {}
        with self._lock:
            entry = {"reason": reason or "", "locked_at": time.time()}
            self._data[agent_id] = entry
            self._save_locked()
            return dict(entry)

    def unlock(self, agent_id: str) -> bool:
        if not agent_id:
            return False
        with self._lock:
            if self._data.pop(agent_id, None) is None:
                return False
            self._save_locked()
            return True

    def is_locked(self, agent_id: str) -> bool:
        with self._lock:
            return agent_id in self._data

    def get(self, agent_id: str) -> Optional[dict]:
        with self._lock:
            entry = self._data.get(agent_id)
            return dict(entry) if entry else None

    def all(self) -> dict:
        with self._lock:
            return {k: dict(v) for k, v in self._data.items()}
