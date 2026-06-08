"""Persistent operator-side REPL verb aliases.

Aliases are pure operator UI sugar — they get expanded into a real verb at
dispatch time. They live next to the rest of the operator's state
(``<cert_dir>/aliases.json``) so they survive server restarts. A failed
persist is logged and swallowed: the REPL must not crash because we
could not save a label.
"""

from __future__ import annotations

import json
import logging
import threading

from emeraldeye._atomicio import atomic_write_text

_log = logging.getLogger("emeraldeye.aliases")


class AliasStore:
    """Tiny persistent map of alias name -> expansion string. Thread-safe."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._data: dict[str, str] = {}
        try:
            with open(self.path, "r") as f:
                raw = json.load(f)
            if isinstance(raw, dict):
                for k, v in raw.items():
                    if isinstance(k, str) and isinstance(v, str):
                        self._data[k] = v
        except (FileNotFoundError, json.JSONDecodeError):
            pass

    def set(self, name: str, expansion: str) -> None:
        with self._lock:
            self._data[name] = expansion
            self._flush_locked()

    def remove(self, name: str) -> bool:
        with self._lock:
            if self._data.pop(name, None) is None:
                return False
            self._flush_locked()
            return True

    def all(self) -> dict[str, str]:
        with self._lock:
            return dict(self._data)

    def expand(self, name: str):
        with self._lock:
            return self._data.get(name)

    def _flush_locked(self) -> None:
        try:
            atomic_write_text(self.path, json.dumps(self._data, sort_keys=True, indent=2))
        except OSError as exc:
            _log.warning("could not persist aliases to %s: %s", self.path, exc)
