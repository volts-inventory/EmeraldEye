"""Persistent operator-side tag store.

Tags are operator-assigned labels applied to a stable ``agent_id`` so
the operator can talk about ``@web`` or ``@prod-us-east`` instead of
listing IPs. They live next to the TOFU pin file in
``<cert_dir>/agent_tags.json`` and survive across server restarts.

Why a separate file from ``known_agents.json``: the pin file is
security state ("we have committed to trusting this fingerprint");
tag state is operational labelling. Mixing them would make it easy
for an operator to accidentally clobber pin records while editing
labels.
"""

from __future__ import annotations

import json
import threading
from typing import Iterable

from emeraldeye._atomicio import atomic_write_text as _atomic_write


class TagStore:
    """Map of agent_id -> sorted list of tags. Thread-safe."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._tags = self._load()

    def _load(self) -> dict:
        try:
            with open(self.path, "r") as f:
                data = json.load(f)
        except FileNotFoundError:
            return {}
        except json.JSONDecodeError:
            # Tag state is operational, not security; reset and move on
            # rather than block the operator's REPL on a malformed file.
            return {}
        if not isinstance(data, dict):
            return {}
        # Normalise: every value is a sorted unique list of strings.
        out: dict = {}
        for agent_id, tags in data.items():
            if isinstance(tags, list):
                out[str(agent_id)] = sorted({str(t) for t in tags if isinstance(t, str)})
        return out

    def _save_locked(self) -> None:
        _atomic_write(self.path, json.dumps(self._tags, indent=2, sort_keys=True))

    def add(self, agent_id: str, tags: Iterable[str]) -> list:
        if not agent_id:
            return []
        with self._lock:
            current = set(self._tags.get(agent_id, []))
            current.update(t for t in tags if t)
            new = sorted(current)
            self._tags[agent_id] = new
            self._save_locked()
            return list(new)

    def remove(self, agent_id: str, tags: Iterable[str]) -> list:
        if not agent_id:
            return []
        with self._lock:
            current = set(self._tags.get(agent_id, []))
            current.difference_update(tags)
            new = sorted(current)
            if new:
                self._tags[agent_id] = new
            else:
                self._tags.pop(agent_id, None)
            self._save_locked()
            return list(new)

    def get(self, agent_id: str) -> list:
        with self._lock:
            return list(self._tags.get(agent_id, []))

    def all(self) -> dict:
        with self._lock:
            return {k: list(v) for k, v in self._tags.items()}

    def by_tag(self) -> dict:
        """Return a dict of tag -> [agent_id, ...]."""
        out: dict = {}
        with self._lock:
            for agent_id, tags in self._tags.items():
                for tag in tags:
                    out.setdefault(tag, []).append(agent_id)
        for v in out.values():
            v.sort()
        return out
