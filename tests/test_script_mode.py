"""Tests for the non-interactive --script REPL mode.

We exercise OperatorREPL.execute() through a script source rather than
spinning up the whole server; the wiring under main() is a thin shim.
"""

from __future__ import annotations

import io
import threading

import pytest

from emeraldeye.pinning import KnownAgentsStore
from emeraldeye.repl import OperatorREPL
from emeraldeye.server import parse_args
from emeraldeye.tags import TagStore


class _Server:
    def __init__(self, tmp_path):
        self.ping_lock = threading.Lock()
        self.ping_threads = {}
        self.tags = TagStore(str(tmp_path / "tags.json"))
        self.known_agents = KnownAgentsStore(str(tmp_path / "known.json"))
        self.cert_dir = str(tmp_path)


def test_script_runs_commands_and_stops_on_quit(tmp_path, capsys):
    repl = OperatorREPL(_Server(tmp_path))
    script = io.StringIO("ls\nstatus\nquit\nls\n")
    for raw in script:
        if not repl.execute(raw):
            break
    out = capsys.readouterr().out
    # 'ls' on an empty fleet prints the dim no-agents message, status
    # always prints a header, and the second 'ls' must NOT have run.
    assert out.count("Agents") + out.count("no agents") + out.count("agents connected") >= 2
    # quit terminated the loop -- history should have ls, status, but not
    # the second ls.
    assert repl.history.count("ls") == 1


def test_script_ignores_comments_and_blank_lines(tmp_path):
    repl = OperatorREPL(_Server(tmp_path))
    script = io.StringIO("# header\n\n   \nls\n# trailing\n")
    for raw in script:
        if not repl.execute(raw):
            break
    assert repl.history == ["ls"]


def test_script_propagates_alias_expansion(tmp_path, capsys):
    repl = OperatorREPL(_Server(tmp_path))
    repl.aliases.set("w", "ls --json")
    for raw in io.StringIO("w\n"):
        repl.execute(raw)
    out = capsys.readouterr().out.strip()
    assert out == "[]"  # ls --json on empty fleet


def test_script_cli_flag_parses():
    args = parse_args([
        "--psk", "x", "--cert-dir", "/tmp", "--script", "/tmp/foo.eye",
    ])
    assert args.script == "/tmp/foo.eye"
    assert args.script_wait == 0.0


def test_script_wait_cli_flag_parses():
    args = parse_args([
        "--psk", "x", "--cert-dir", "/tmp",
        "--script", "-", "--script-wait", "2.5",
    ])
    assert args.script == "-"
    assert args.script_wait == 2.5
