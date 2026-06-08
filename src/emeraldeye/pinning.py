"""Trust-on-first-use cert pinning stores for EmeraldEye.

The PSK + HMAC handshake authenticates that whoever is on the other end
holds the pre-shared key, but it does not by itself bind a long-lived
identity. If a PSK leaks, an attacker can impersonate any agent or the
server.

These small JSON-backed stores fix that by recording the certificate
fingerprint observed on first contact and refusing to talk to the same
peer ID later if its cert has changed. Operators rotate by deleting the
file (or just the relevant entry) when an agent legitimately
re-keys -- a deliberate, auditable action.

File layout (server side, ``<cert_dir>/known_agents.json``):

    {
      "agent-uuid": {
        "fingerprint": "<sha256-hex>",
        "hostname": "web-01",
        "first_seen": 1715300000.0,
        "last_seen": 1715380000.0
      },
      ...
    }

Agent side (``<cert_dir>/known_server.json``) stores a single object
with the same keys.
"""

from __future__ import annotations

import json
import threading
import time
from typing import Optional

from emeraldeye._atomicio import atomic_write_text as _atomic_write


class TrustMismatch(Exception):
    """Raised when a peer presents a cert that conflicts with the pin."""


class CorruptStore(Exception):
    """Raised when the JSON pin file exists but cannot be parsed."""


class KnownAgentsStore:
    """Server-side TOFU store mapping agent_id -> cert fingerprint.

    Note on the threat model: ``agent_id`` arrives in an *unauthenticated*
    HELLO frame. An attacker who has the PSK can therefore claim any
    agent_id before the legitimate owner has ever connected and pin
    their own cert against it -- which then locks the legitimate agent
    out (a denial-of-service primitive) but does not let the attacker
    decrypt past sessions.

    Operators rotate by deleting the relevant entry (or the whole file)
    after verifying the agent's identity through some out-of-band
    channel.
    """

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._entries = self._load()

    def _load(self) -> dict:
        try:
            with open(self.path, "r") as f:
                data = json.load(f)
        except FileNotFoundError:
            return {}
        except json.JSONDecodeError as exc:
            raise CorruptStore(
                f"{self.path!r} is not valid JSON; refusing to overwrite. "
                f"Inspect or delete it to reset TOFU state. ({exc})"
            ) from exc
        except OSError as exc:
            # Unreadable pin file (permissions, I/O error): surface a clear
            # error instead of a bare OSError crashing server startup.
            raise CorruptStore(
                f"{self.path!r} could not be read: {exc}"
            ) from exc
        return data if isinstance(data, dict) else {}

    def _save_locked(self) -> None:
        _atomic_write(self.path, json.dumps(self._entries, indent=2, sort_keys=True))

    def remember(self, agent_id: str, fingerprint: str, hostname: str = "") -> bool:
        """Record an agent. Returns True if this was the first time we saw it.

        Raises :class:`TrustMismatch` if the agent_id is already pinned to
        a different fingerprint. The empty agent_id (legacy / pre-HELLO
        agents) bypasses pinning entirely; callers should warn on that
        path.
        """
        if not agent_id:
            return False
        with self._lock:
            existing = self._entries.get(agent_id)
            now = time.time()
            if existing is None:
                self._entries[agent_id] = {
                    "fingerprint": fingerprint,
                    "hostname": hostname,
                    "first_seen": now,
                    "last_seen": now,
                }
                self._save_locked()
                return True
            if existing.get("fingerprint") != fingerprint:
                raise TrustMismatch(
                    f"agent {agent_id!r} cert fingerprint changed: "
                    f"pinned {existing.get('fingerprint')!r}, "
                    f"presented {fingerprint!r}"
                )
            existing["last_seen"] = now
            if hostname:
                existing["hostname"] = hostname
            self._save_locked()
            return False

    def forget(self, agent_id: str) -> None:
        with self._lock:
            if self._entries.pop(agent_id, None) is not None:
                self._save_locked()

    def get(self, agent_id: str) -> Optional[dict]:
        with self._lock:
            entry = self._entries.get(agent_id)
            return dict(entry) if entry else None

    def all(self) -> dict:
        """Snapshot of all entries (deep-copied)."""
        with self._lock:
            return {k: dict(v) for k, v in self._entries.items()}


class KnownServerStore:
    """Agent-side TOFU store with a single pinned server fingerprint."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.Lock()

    def _load(self) -> Optional[dict]:
        try:
            with open(self.path, "r") as f:
                data = json.load(f)
        except FileNotFoundError:
            return None
        if not isinstance(data, dict):
            return None
        return data

    def remember(self, fingerprint: str) -> bool:
        """Record the server fingerprint. Returns True on first-seen.

        Raises :class:`TrustMismatch` if a different fingerprint is
        already pinned. The load-check-write is done under a lock so two
        concurrent handshakes can't race the pin (check-then-act TOCTOU).
        """
        now = time.time()
        with self._lock:
            existing = self._load()
            if existing is None:
                payload = {"fingerprint": fingerprint, "first_seen": now, "last_seen": now}
                _atomic_write(self.path, json.dumps(payload, indent=2, sort_keys=True))
                return True
            if existing.get("fingerprint") != fingerprint:
                raise TrustMismatch(
                    f"server cert fingerprint changed: "
                    f"pinned {existing.get('fingerprint')!r}, "
                    f"presented {fingerprint!r}"
                )
            existing["last_seen"] = now
            _atomic_write(self.path, json.dumps(existing, indent=2, sort_keys=True))
            return False
