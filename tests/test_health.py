"""Tests for the health probe parser and verb dispatch."""

from __future__ import annotations

import json
import threading

import pytest

from emeraldeye.pinning import KnownAgentsStore
from emeraldeye.repl import (
    OperatorREPL, _cmd_health, _fmt_uptime, _parse_health_output,
)
from emeraldeye.tags import TagStore


def test_parse_health_output_full():
    text = "UP 86400\nLD 0.10 0.20 0.30\nDF 4096\n"
    out = _parse_health_output(text)
    assert out["uptime_s"] == 86400
    assert out["load"] == (0.10, 0.20, 0.30)
    assert out["root_free_mb"] == 4096


def test_parse_health_output_skips_malformed():
    out = _parse_health_output("UP not-a-number\nLD only two\nDF 1024\n")
    assert "uptime_s" not in out
    assert "load" not in out
    assert out["root_free_mb"] == 1024


def test_fmt_uptime_days():
    assert _fmt_uptime(86400 * 3 + 3600 * 5) == "3d05h"


def test_fmt_uptime_hours():
    assert _fmt_uptime(3600 * 4 + 60 * 13) == "04h13m"


class _State:
    def __init__(self, agent_id, hostname):
        import time
        self.agent_id = agent_id
        self.hostname = hostname
        self.addy = ("127.0.0.1", 5000)
        self.metadata = {"id": agent_id, "hostname": hostname}
        self.connected_at = time.time()
        self.last_knock = time.time()

    @property
    def is_stale(self):
        return False


class _Server:
    def __init__(self, tmp_path):
        self.ping_lock = threading.Lock()
        self.ping_threads = {}
        self.tags = TagStore(str(tmp_path / "tags.json"))
        self.known_agents = KnownAgentsStore(str(tmp_path / "known.json"))
        self.cert_dir = str(tmp_path)


@pytest.fixture
def repl(tmp_path):
    s = _Server(tmp_path)
    st = _State("aaaaaaaa" + "0" * 24, "web-01")
    s.ping_threads[st.addy] = st
    return OperatorREPL(s)


def test_health_no_match_prints_no_match(repl, capsys):
    _cmd_health(repl, ["nonexistent-host"])
    assert "no match" in capsys.readouterr().out


def test_health_json_assembles_rows(monkeypatch, repl, capsys):
    """Mock the exec fanout so we exercise the parser + JSON path."""
    from emeraldeye import repl as repl_mod

    def fake_exec(server, addy, state, cmd):
        return {
            "exit": 0,
            "stdout": b"UP 90000\nLD 0.5 0.4 0.3\nDF 8192\n",
            "stderr": b"",
            "duration_ms": 11,
            "timed_out": False,
        }

    monkeypatch.setattr(repl_mod, "_exec_one", fake_exec)
    _cmd_health(repl, ["all", "--json"])
    out = capsys.readouterr().out.strip()
    rows = json.loads(out)
    assert rows[0]["uptime_s"] == 90000
    assert rows[0]["load"] == [0.5, 0.4, 0.3]
    assert rows[0]["root_free_mb"] == 8192


def test_health_renders_error_for_failed_exec(monkeypatch, repl, capsys):
    from emeraldeye import repl as repl_mod

    def fake_exec(server, addy, state, cmd):
        return {
            "exit": 7,
            "stdout": b"",
            "stderr": b"boom\n",
            "duration_ms": 3,
            "timed_out": False,
        }

    monkeypatch.setattr(repl_mod, "_exec_one", fake_exec)
    _cmd_health(repl, ["all"])
    # Smoke check: the agent shows up in the rendered Rich table output.
    assert "web-01" in capsys.readouterr().out
