"""Tests for playbook parsing, substitution, and the REPL verbs."""

from __future__ import annotations

import os
import threading
import time

import pytest

from emeraldeye.audit import AuditLog
from emeraldeye.pinning import KnownAgentsStore
from emeraldeye.playbooks import (
    Playbook, PlaybookError, PlaybookStore, parse_var_assignments,
)
from emeraldeye.repl import OperatorREPL, _cmd_playbook, _cmd_playbooks
from emeraldeye.tags import TagStore


# ---------------------------------------------------------------------------
# Pure-data layer
# ---------------------------------------------------------------------------

def test_playbook_lists_required_variables():
    pb = Playbook("x", "x.eye", "run @{{tag}} systemctl restart {{svc}}\n")
    assert pb.variables == ["svc", "tag"]


def test_playbook_render_substitutes_placeholders():
    pb = Playbook("x", "x.eye", "run @{{tag}} echo hi\n")
    assert pb.render({"tag": "prod"}) == "run @prod echo hi\n"


def test_playbook_render_complains_about_missing_vars():
    pb = Playbook("x", "x.eye", "run @{{tag}} {{cmd}}\n")
    with pytest.raises(PlaybookError) as exc:
        pb.render({"tag": "prod"})
    assert "cmd" in str(exc.value)


def test_playbook_lines_drops_blanks(tmp_path):
    pb = Playbook("x", "x.eye", "\n\nls\n\nstatus\n")
    assert pb.lines() == ["ls", "status"]


def test_playbook_lines_keeps_comments():
    # Comments are skipped by OperatorREPL.execute, but the playbook
    # itself preserves them so dispatch sees the same lines the
    # operator would type.
    pb = Playbook("x", "x.eye", "# header\nls\n")
    assert pb.lines() == ["# header", "ls"]


def test_parse_var_assignments_ok():
    assert parse_var_assignments(["a=1", "b=hello world"]) == {"a": "1", "b": "hello world"}


def test_parse_var_assignments_rejects_missing_equals():
    with pytest.raises(PlaybookError):
        parse_var_assignments(["nope"])


def test_parse_var_assignments_rejects_bad_key():
    with pytest.raises(PlaybookError):
        parse_var_assignments(["1bad=value"])


def test_store_round_trip(tmp_path):
    store = PlaybookStore(str(tmp_path / "pb"))
    (tmp_path / "pb" / "rolling.eye").write_text(
        "# desc: rolling restart\nrun @{{tag}} systemctl restart nginx\n"
    )
    pb = store.load("rolling")
    assert pb.description == "rolling restart"
    assert pb.variables == ["tag"]
    listing = store.list()
    assert [p.name for p in listing] == ["rolling"]


def test_store_rejects_path_traversal(tmp_path):
    store = PlaybookStore(str(tmp_path / "pb"))
    with pytest.raises(PlaybookError):
        store.path("../escape")
    with pytest.raises(PlaybookError):
        store.path(".hidden")


def test_store_load_missing(tmp_path):
    store = PlaybookStore(str(tmp_path / "pb"))
    with pytest.raises(PlaybookError):
        store.load("missing")


# ---------------------------------------------------------------------------
# REPL verb
# ---------------------------------------------------------------------------

class StubServer:
    def __init__(self, tmp_path):
        self.ping_lock = threading.Lock()
        self.ping_threads = {}
        self.tags = TagStore(str(tmp_path / "tags.json"))
        self.known_agents = KnownAgentsStore(str(tmp_path / "known.json"))
        self.cert_dir = str(tmp_path)
        self.audit = AuditLog(str(tmp_path / "audit.log"))


def _write_playbook(tmp_path, name, body):
    pb_dir = tmp_path / "playbooks"
    pb_dir.mkdir(exist_ok=True)
    (pb_dir / f"{name}.eye").write_text(body)


def test_playbook_verb_runs_verbatim(tmp_path, capsys):
    _write_playbook(tmp_path, "sanity", "# desc: dry-run\nls\nstatus\n")
    s = StubServer(tmp_path)
    repl = OperatorREPL(s)
    _cmd_playbook(repl, ["sanity"])
    # Ran ls + status as recorded commands.
    assert "ls" in repl.history
    assert "status" in repl.history


def test_playbook_verb_substitutes_var(tmp_path, capsys):
    _write_playbook(tmp_path, "deploy", "alias dep_label \"deploy {{v}}\"\n")
    s = StubServer(tmp_path)
    repl = OperatorREPL(s)
    _cmd_playbook(repl, ["deploy", "--var", "v=1.2.3"])
    expansion = repl.aliases.expand("dep_label")
    assert expansion == "deploy 1.2.3"


def test_playbook_verb_reports_missing_var(tmp_path, capsys):
    _write_playbook(tmp_path, "broken", "run @{{tag}} uptime\n")
    s = StubServer(tmp_path)
    repl = OperatorREPL(s)
    _cmd_playbook(repl, ["broken"])
    out = capsys.readouterr().out
    assert "requires variables" in out
    assert "tag" in out


def test_playbook_verb_missing_file(tmp_path, capsys):
    s = StubServer(tmp_path)
    repl = OperatorREPL(s)
    _cmd_playbook(repl, ["nope"])
    out = capsys.readouterr().out
    assert "no playbook" in out


def test_playbook_verb_usage_when_no_args(tmp_path, capsys):
    s = StubServer(tmp_path)
    _cmd_playbook(OperatorREPL(s), [])
    out = capsys.readouterr().out
    assert "usage" in out.lower()


def test_playbook_quit_aborts_run(tmp_path, capsys):
    _write_playbook(tmp_path, "halt", "ls\nquit\nstatus\n")
    s = StubServer(tmp_path)
    repl = OperatorREPL(s)
    _cmd_playbook(repl, ["halt"])
    # 'status' must not have executed because 'quit' returned False.
    assert "status" not in repl.history


def test_playbooks_verb_lists_entries(tmp_path, capsys):
    _write_playbook(tmp_path, "a", "# desc: alpha\nls\n")
    _write_playbook(tmp_path, "b", "# desc: beta\nstatus\n")
    s = StubServer(tmp_path)
    _cmd_playbooks(OperatorREPL(s), [])
    out = capsys.readouterr().out
    assert "a" in out and "b" in out


def test_playbooks_verb_empty(tmp_path, capsys):
    s = StubServer(tmp_path)
    _cmd_playbooks(OperatorREPL(s), [])
    out = capsys.readouterr().out
    assert "no playbooks" in out
