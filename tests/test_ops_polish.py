"""Tests for the small ops-polish features:

* ``--stale-seconds`` propagates from CLI to per-agent state.
* ``info`` renders pin first_seen / last_seen times.
* ``forget-pin`` removes pins for agents that are not currently
  connected.
* The PSK file permission warning fires for group/other-readable files.
"""

from __future__ import annotations

import logging
import os
import threading
import time

import pytest

from emeraldeye.pinning import KnownAgentsStore
from emeraldeye.repl import (
    OperatorREPL, _cmd_forget_pin, _cmd_info,
)
from emeraldeye.server import (
    STALE_SECS, _AgentState, _warn_if_psk_file_world_readable, parse_args,
)
from emeraldeye.tags import TagStore


class _Sock:
    def close(self):
        pass


class StubServer:
    def __init__(self, tmp_path):
        self.ping_lock = threading.Lock()
        self.ping_threads = {}
        self.tags = TagStore(str(tmp_path / "tags.json"))
        self.known_agents = KnownAgentsStore(str(tmp_path / "known.json"))

        class _Audit:
            def __init__(self):
                self.records = []

            def record(self, event, **fields):
                self.records.append({"event": event, **fields})

        self.audit = _Audit()


def _add(server, addy, agent_id, hostname, **kw):
    state = _AgentState(con=_Sock(), addy=addy, **kw)
    state.metadata = {"id": agent_id, "hostname": hostname, "platform": "Linux 6.1"}
    server.ping_threads[addy] = state
    return state


# ---------------------------------------------------------------------------
# --stale-seconds wiring
# ---------------------------------------------------------------------------

def test_stale_seconds_propagates_to_agent_state():
    """An _AgentState created with a custom stale_secs honours it in is_stale."""
    state = _AgentState(con=_Sock(), addy=("1.1.1.1", 1), stale_secs=2.0)
    state.last_knock = time.time() - 5.0
    assert state.is_stale
    state.last_knock = time.time() - 0.5
    assert not state.is_stale


def test_stale_seconds_cli_default_is_module_default():
    args = parse_args([
        "--psk", "x", "--cert-dir", "/tmp", "--host", "127.0.0.1",
    ])
    assert args.stale_seconds == float(STALE_SECS)


def test_stale_seconds_cli_override():
    args = parse_args([
        "--psk", "x", "--cert-dir", "/tmp", "--host", "127.0.0.1",
        "--stale-seconds", "5",
    ])
    assert args.stale_seconds == 5.0


# ---------------------------------------------------------------------------
# info renders pin times
# ---------------------------------------------------------------------------

def test_info_includes_pin_times(tmp_path, capsys):
    server = StubServer(tmp_path)
    addy = ("10.0.0.1", 5000)
    aid = "abcd" + "0" * 28
    _add(server, addy, aid, "web-01")
    server.known_agents.remember(aid, "fp-aaa", hostname="web-01")
    repl = OperatorREPL(server)
    repl.last_listing = [addy]
    _cmd_info(repl, ["0"])
    out = capsys.readouterr().out
    assert "pin sha256" in out
    # ISO timestamps end with +00:00 from datetime.fromtimestamp(..., utc).
    assert "+00:00" in out
    assert "pin first" in out
    assert "pin last" in out


# ---------------------------------------------------------------------------
# forget-pin works on offline agents
# ---------------------------------------------------------------------------

def test_forget_pin_removes_offline_pin(tmp_path, capsys):
    server = StubServer(tmp_path)
    server.known_agents.remember("a3f1c0de" + "0" * 24, "fp-a", hostname="web-01")
    server.known_agents.remember("b4f2d1ef" + "0" * 24, "fp-b", hostname="web-02")
    # No agent currently connected -- the host is offline.
    repl = OperatorREPL(server)
    _cmd_forget_pin(repl, ["a3f1"])
    assert server.known_agents.get("a3f1c0de" + "0" * 24) is None
    assert server.known_agents.get("b4f2d1ef" + "0" * 24) is not None
    out = capsys.readouterr().out
    assert "forgot" in out
    assert any(r["event"] == "tofu_forget" and r["offline"] for r in server.audit.records)


def test_forget_pin_no_match(tmp_path, capsys):
    server = StubServer(tmp_path)
    server.known_agents.remember("aaaaaaaa" + "0" * 24, "fp-a")
    repl = OperatorREPL(server)
    _cmd_forget_pin(repl, ["nonexistent"])
    assert server.known_agents.get("aaaaaaaa" + "0" * 24) is not None
    out = capsys.readouterr().out
    assert "no pin matches" in out


def test_forget_pin_usage(tmp_path, capsys):
    server = StubServer(tmp_path)
    repl = OperatorREPL(server)
    _cmd_forget_pin(repl, [])
    assert "usage" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# PSK file permission warning
# ---------------------------------------------------------------------------

def test_psk_file_world_readable_warns(tmp_path, caplog):
    path = tmp_path / "psk.txt"
    path.write_text("secret\n")
    os.chmod(str(path), 0o644)
    with caplog.at_level(logging.WARNING, logger="emeraldeye.server"):
        _warn_if_psk_file_world_readable(str(path))
    assert any("permissions" in rec.message for rec in caplog.records)


def test_psk_file_600_is_silent(tmp_path, caplog):
    path = tmp_path / "psk.txt"
    path.write_text("secret\n")
    os.chmod(str(path), 0o600)
    with caplog.at_level(logging.WARNING, logger="emeraldeye.server"):
        _warn_if_psk_file_world_readable(str(path))
    assert not caplog.records


def test_psk_file_missing_is_silent(tmp_path, caplog):
    with caplog.at_level(logging.WARNING, logger="emeraldeye.server"):
        _warn_if_psk_file_world_readable(str(tmp_path / "nope"))
    assert not caplog.records
