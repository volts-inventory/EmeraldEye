"""Named fleet-state snapshots.

A snapshot is a small dict of low-cardinality, slow-changing host facts
captured across a set of agents at a single moment. The operator names
the snapshot ('before-upgrade'), runs a fanout probe to fill it, and can
later re-probe and diff to answer "what changed since then?" without
manually eyeballing the output of N parallel shells.

Storage layout under ``<cert_dir>/snapshots/``:

    <name>.json
      {
        "name": "before-upgrade",
        "captured_at": <epoch>,
        "items": {
          "<agent_id>": {
            "hostname": "web-01",
            "values": {"kernel": "6.1.0", "os": "Debian 12", ...},
            "captured_at": <epoch>
          }, ...
        }
      }
"""

from __future__ import annotations

import json
import os
import time
from typing import Optional

from emeraldeye._atomicio import atomic_write_text


# Probe is intentionally minimal: each line is ``KEY=VALUE``, no shell
# expansion in the values. Adding fields here is a one-line change and
# the diff machinery picks them up automatically.
PROBE_SCRIPT = r"""set -e
printf 'kernel=%s\n' "$(uname -r 2>/dev/null || echo unknown)"
printf 'hostname=%s\n' "$(hostname 2>/dev/null || echo unknown)"
if [ -r /etc/os-release ]; then
    . /etc/os-release
    printf 'os=%s\n' "${PRETTY_NAME:-${NAME:-unknown}}"
else
    printf 'os=%s\n' "unknown"
fi
if command -v dpkg >/dev/null 2>&1; then
    printf 'packages=%s\n' "$(dpkg-query -W 2>/dev/null | wc -l | tr -d ' ')"
elif command -v rpm >/dev/null 2>&1; then
    printf 'packages=%s\n' "$(rpm -qa 2>/dev/null | wc -l | tr -d ' ')"
else
    printf 'packages=%s\n' "unknown"
fi
if [ -r /proc/sys/kernel/random/boot_id ]; then
    printf 'boot_id=%s\n' "$(cat /proc/sys/kernel/random/boot_id)"
fi
"""


def parse_probe_output(text: str) -> dict[str, str]:
    """Convert the probe's ``KEY=VALUE`` lines into a dict.

    Unknown lines are dropped rather than poisoning the result; the
    operator should be able to add fields to the probe without breaking
    older snapshots.
    """
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if key:
            out[key] = value
    return out


class SnapshotStore:
    """Tiny JSON-backed store of named fleet snapshots."""

    def __init__(self, root: str) -> None:
        self.root = root
        os.makedirs(self.root, exist_ok=True)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass

    def path(self, name: str) -> str:
        if not name or "/" in name or "\\" in name or name.startswith("."):
            raise ValueError(f"bad snapshot name: {name!r}")
        return os.path.join(self.root, f"{name}.json")

    def save(self, name: str, items: dict) -> dict:
        """Persist ``items`` under ``name``. Returns the saved payload."""
        payload = {
            "name": name,
            "captured_at": time.time(),
            "items": items,
        }
        atomic_write_text(self.path(name), json.dumps(payload, sort_keys=True, indent=2))
        return payload

    def load(self, name: str) -> Optional[dict]:
        try:
            with open(self.path(name), "r") as f:
                return json.load(f)
        except FileNotFoundError:
            return None
        except json.JSONDecodeError:
            return None

    def list(self) -> list[str]:
        try:
            names = os.listdir(self.root)
        except FileNotFoundError:
            return []
        out = []
        for name in names:
            if name.endswith(".json"):
                out.append(name[:-5])
        out.sort()
        return out

    def delete(self, name: str) -> bool:
        try:
            os.unlink(self.path(name))
        except FileNotFoundError:
            return False
        return True


def diff_snapshots(before: dict, after: dict) -> dict:
    """Return a structured diff of two snapshot payloads.

    The output describes three buckets:

      * ``changed`` -- agents present in both, with per-key before/after
      * ``added``   -- agents present only in ``after``
      * ``removed`` -- agents present only in ``before``

    Agents whose values are identical between the two snapshots are
    omitted entirely so a fleet of 200 hosts where 198 are unchanged
    produces a two-line report.
    """
    before_items = (before or {}).get("items", {})
    after_items = (after or {}).get("items", {})
    changed: list = []
    for agent_id in sorted(set(before_items) & set(after_items)):
        b = before_items[agent_id]
        a = after_items[agent_id]
        per_key: dict = {}
        keys = set(b.get("values", {})) | set(a.get("values", {}))
        for key in sorted(keys):
            bv = b.get("values", {}).get(key)
            av = a.get("values", {}).get(key)
            if bv != av:
                per_key[key] = {"before": bv, "after": av}
        if per_key:
            changed.append({
                "agent_id": agent_id,
                "hostname": a.get("hostname") or b.get("hostname") or "",
                "changes": per_key,
            })
    added = []
    for agent_id in sorted(set(after_items) - set(before_items)):
        added.append({
            "agent_id": agent_id,
            "hostname": after_items[agent_id].get("hostname", ""),
            "values": after_items[agent_id].get("values", {}),
        })
    removed = []
    for agent_id in sorted(set(before_items) - set(after_items)):
        removed.append({
            "agent_id": agent_id,
            "hostname": before_items[agent_id].get("hostname", ""),
            "values": before_items[agent_id].get("values", {}),
        })
    return {"changed": changed, "added": added, "removed": removed}
