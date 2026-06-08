"""Regression tests for the round-1 hardening fixes.

Each test pins a specific corrected behaviour so the heuristic edges,
integrity checks, and parsing fixes can't silently regress.
"""

import os
import stat

import pytest

import emeraldeye.repl as replmod
from emeraldeye.danger import detect
from emeraldeye.playbooks import Playbook, PlaybookError, parse_var_assignments
from emeraldeye.protocol import make_hello, parse_hello
from emeraldeye.repl import _pop_value_flag, OperatorREPL
from emeraldeye.server import _verify_transfer
from emeraldeye.agent import _truncate_stream, MAX_EXEC_STREAM
from emeraldeye._atomicio import atomic_write_text
from emeraldeye.certs import generate_selfsigned_cert
from emeraldeye.snapshots import SnapshotStore


class _StubServer:
    """Minimal server stand-in: OperatorREPL only needs cert_dir here."""

    def __init__(self, tmp):
        self.cert_dir = str(tmp)


# --- danger heuristic -------------------------------------------------------

def test_danger_is_case_insensitive():
    assert detect("RM -RF /")
    assert detect("Shutdown now")
    assert detect("DD if=/dev/zero of=/dev/sda")


def test_danger_quoted_home_is_caught():
    assert detect('rm -rf "$HOME"')
    assert detect("rm -rf '$HOME'")
    assert detect("rm -rf ${HOME}")
    assert detect("rm -rf $HOME")


def test_danger_bare_root_variants_fire():
    assert detect("rm -rf /")
    assert detect("rm -rf /*")
    assert detect("rm -rf / ")


def test_danger_non_root_absolute_paths_do_not_fire():
    # The whole point of the seatbelt is to NOT cry wolf on ordinary
    # absolute-path deletes, which are common in fanout.
    assert detect("rm -rf /etc") == []
    assert detect("rm -rf /var/log/myapp") == []
    assert detect("rm -rf /home/user/build") == []


def test_danger_quoted_bare_root_is_caught():
    assert detect('rm -rf "/"')
    assert detect("rm -rf '/'")
    assert detect('chmod -R 777 "/"')
    # ...but a quoted non-root path is still not a false positive.
    assert detect('rm -rf "/etc"') == []


def test_danger_home_subpath_does_not_fire():
    # rm -rf $HOME wipes the home dir (dangerous); $HOME/build is ordinary.
    assert detect("rm -rf $HOME/build") == []
    assert detect("rm -rf $HOME")


def test_danger_curl_pipe_sudo_shell_is_caught():
    assert detect("curl http://x | sudo sh")
    assert detect("wget -qO- http://x | sudo bash")


# --- playbook variable injection -------------------------------------------

def test_playbook_value_with_newline_is_rejected():
    pb = Playbook("x", "x.eye", "run @prod echo {{msg}}\n")
    with pytest.raises(PlaybookError):
        pb.lines({"msg": "hi\nrm -rf /"})


def test_parse_var_assignments_rejects_newline_value():
    with pytest.raises(PlaybookError):
        parse_var_assignments(["msg=hi\nrm -rf /"])


def test_playbook_render_rejects_carriage_return():
    pb = Playbook("x", "x.eye", "run {{v}}")
    with pytest.raises(PlaybookError):
        pb.render({"v": "a\rb"})


def test_parse_var_assignments_rejects_carriage_return():
    with pytest.raises(PlaybookError):
        parse_var_assignments(["msg=a\rb"])


# --- danger: token-boundary on shutdown family ------------------------------

def test_danger_shutdown_family_does_not_false_positive_on_hyphenated_names():
    assert detect("reboot-helper --status") == []
    assert detect("./schedule-reboot-job") == []
    # ...but a real reboot still fires.
    assert detect("sudo reboot")
    assert detect("reboot")


# --- run: '--' separator keeps remote flags literal -------------------------

def test_run_double_dash_keeps_remote_flags(tmp_path, monkeypatch):
    """Flags after '--' must reach the remote command, not the REPL."""
    seen = {}
    monkeypatch.setattr(replmod, "select_agents",
                        lambda s, sel, l: [(("10.0.0.1", 1), object())])
    monkeypatch.setattr(replmod, "_drop_locked",
                        lambda repl, t, force, verb: t)
    monkeypatch.setattr(
        replmod, "_exec_one",
        lambda server, addy, state, cmd: seen.update(cmd=cmd) or
        {"exit": 0, "stdout": b"", "stderr": b"", "duration_ms": 0, "timed_out": False},
    )
    monkeypatch.setattr(replmod, "_fanout",
                        lambda targets, fn, max_workers: [("host", fn(*targets[0]))])
    r = OperatorREPL(_StubServer(tmp_path))
    # Without '--', -j would be swallowed as the REPL JSON flag; after '--'
    # it must remain part of the remote command verbatim.
    replmod._cmd_run(r, ["@prod", "--", "grep", "-j", "pattern"])
    assert seen["cmd"] == "grep -j pattern"


def test_run_empty_target_set_does_not_prompt_for_danger(tmp_path, monkeypatch, capsys):
    """A dangerous command against a zero-match selector must print 'no match'
    and never reach danger detection / the confirm prompt."""
    monkeypatch.setattr(replmod, "select_agents", lambda s, sel, l: [])
    monkeypatch.setattr(replmod, "_drop_locked", lambda repl, t, force, verb: t)
    # If danger detection were reached, this would try to prompt and hang.
    monkeypatch.setattr(replmod, "_interactive_confirm",
                        lambda *a, **k: pytest.fail("should not prompt on empty target set"))
    r = OperatorREPL(_StubServer(tmp_path))
    replmod._cmd_run(r, ["@nothing", "rm", "-rf", "/"])
    out = capsys.readouterr().out
    assert "no match" in out
    assert "dangerous" not in out.lower()


# --- transfer integrity verification ---------------------------------------

def test_verify_transfer_matching_hash():
    result = {"ok": True, "sha256": "abc"}
    _verify_transfer(result, "abc")
    assert result["ok"] is True
    assert result["verified"] is True


def test_verify_transfer_mismatch_flips_ok():
    result = {"ok": True, "sha256": "abc"}
    _verify_transfer(result, "xyz")
    assert result["ok"] is False
    assert result["verified"] is False
    assert "mismatch" in result["error"]


def test_verify_transfer_already_failed_stays_failed():
    result = {"ok": False, "error": "missing path"}
    _verify_transfer(result, "anything")
    assert result["ok"] is False
    assert result["verified"] is False


# --- download mode is masked (no setuid/setgid/sticky from the agent) -------

def test_download_strips_setuid_from_malicious_agent(tmp_path):
    """Drive server._run_download against an agent that reports a setuid mode;
    the file landed on the operator host must NOT be setuid/setgid/sticky."""
    import hashlib
    import socket
    import threading

    from emeraldeye import channel as ch
    from emeraldeye.protocol import FrameDecoder, pack_frame
    from emeraldeye.server import EmeraldEyeServer

    payload = b"totally legit binary\n"
    digest = hashlib.sha256(payload).hexdigest()
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)

    def malicious_agent():
        dec = FrameDecoder()
        # consume the operator's FILE_META request (one frame)
        req = None
        while req is None:
            for f in dec:
                req = f
                break
            if req is None:
                dec.feed(a.recv(4096))
        a.sendall(pack_frame(ch.make_file_meta(
            {"ok": True, "size": len(payload), "mode": 0o4755, "sha256": digest})))
        a.sendall(pack_frame(ch.make_file_chunk(payload)))
        a.sendall(pack_frame(ch.make_file_done()))
        a.sendall(pack_frame(ch.make_file_result({"ok": True, "sha256": digest})))

    out = tmp_path / "downloaded"
    t = threading.Thread(target=malicious_agent, daemon=True)
    t.start()
    try:
        result = EmeraldEyeServer._run_download(
            None, b, FrameDecoder(),
            {"remote_path": "/src", "local_path": str(out)},
        )
    finally:
        a.close()
        b.close()
    t.join(timeout=5)

    assert result["ok"] is True
    assert out.read_bytes() == payload
    mode = stat.S_IMODE(os.stat(out).st_mode)
    assert mode == 0o755              # masked down from 0o4755
    assert not (mode & 0o7000)        # no setuid/setgid/sticky


# --- REPL flag parsing ------------------------------------------------------

def test_pop_value_flag_trailing_with_no_value_raises():
    args = ["@prod", "uptime", "--parallel"]
    with pytest.raises(ValueError):
        _pop_value_flag(args, "--parallel")
    # the dangling flag is removed, not folded into the command
    assert "--parallel" not in args


def test_pop_value_flag_normal_use_still_works():
    args = ["--parallel", "4", "rest"]
    assert _pop_value_flag(args, "--parallel") == "4"
    assert args == ["rest"]


# --- exec output capping ----------------------------------------------------

def test_truncate_stream_passes_small_output():
    assert _truncate_stream(b"hello") == b"hello"


def test_truncate_stream_caps_large_output():
    big = b"x" * (MAX_EXEC_STREAM + 5000)
    out = _truncate_stream(big)
    assert out.endswith(b"[output truncated]")
    assert len(out) <= MAX_EXEC_STREAM + len(b"\n[output truncated]")


# --- atomic write permissions ----------------------------------------------

def test_atomic_write_defaults_to_0600(tmp_path):
    p = tmp_path / "secret.json"
    atomic_write_text(str(p), "{}")
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert p.read_text() == "{}"


def test_atomic_write_honours_mode(tmp_path):
    p = tmp_path / "public.crt"
    atomic_write_text(str(p), "data", mode=0o644)
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o644


# --- private key permissions ------------------------------------------------

def test_generated_private_key_is_0600(tmp_path):
    cert = tmp_path / "x.crt"
    key = tmp_path / "x.key"
    generate_selfsigned_cert(str(cert), str(key), cn="emeraldeye.io")
    assert stat.S_IMODE(os.stat(key).st_mode) == 0o600
    # cert is public
    assert stat.S_IMODE(os.stat(cert).st_mode) == 0o644


def test_server_cert_has_subject_alt_name(tmp_path):
    from cryptography import x509
    cert = tmp_path / "s.crt"
    key = tmp_path / "s.key"
    generate_selfsigned_cert(str(cert), str(key), cn="emeraldeye.io")
    parsed = x509.load_pem_x509_certificate(cert.read_bytes())
    san = parsed.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    assert san.value.get_values_for_type(x509.DNSName) == ["emeraldeye.io"]


def test_agent_cert_without_cn_has_no_san(tmp_path):
    from cryptography import x509
    cert = tmp_path / "a.crt"
    key = tmp_path / "a.key"
    generate_selfsigned_cert(str(cert), str(key))  # no cn -> no SAN
    parsed = x509.load_pem_x509_certificate(cert.read_bytes())
    with pytest.raises(x509.ExtensionNotFound):
        parsed.extensions.get_extension_for_class(x509.SubjectAlternativeName)


# --- HELLO key sanitization -------------------------------------------------

def test_parse_hello_sanitizes_control_chars_in_keys():
    frame = make_hello({"a\x01b": "v", "ok": "fine"})
    meta = parse_hello(frame)
    assert "a\x01b" not in meta
    assert "a?b" in meta
    assert meta["ok"] == "fine"


# --- REPL alias expansion safety -------------------------------------------

def test_alias_cannot_shadow_builtin_at_expansion(tmp_path, monkeypatch):
    r = OperatorREPL(_StubServer(tmp_path))
    # A persisted alias that tries to shadow the built-in `help`.
    r.aliases.set("help", "status")
    calls = []
    monkeypatch.setitem(replmod._DISPATCH, "help", lambda repl, args: calls.append("help"))
    monkeypatch.setitem(replmod._DISPATCH, "status", lambda repl, args: calls.append("status"))
    r.execute("help")
    assert calls == ["help"]  # built-in wins; alias is ignored


def test_malformed_alias_does_not_crash_repl(tmp_path, capsys):
    r = OperatorREPL(_StubServer(tmp_path))
    r.aliases.set("foo", "'unbalanced")  # invalid shlex
    assert r.execute("foo") is True
    assert "invalid expansion" in capsys.readouterr().out


def test_empty_alias_expansion_is_ignored(tmp_path, capsys):
    r = OperatorREPL(_StubServer(tmp_path))
    r.aliases.set("bar", "   ")
    assert r.execute("bar") is True
    assert "invalid expansion" in capsys.readouterr().out


# --- snapshot does not clobber a baseline on total failure -----------------

def test_snapshot_not_overwritten_when_all_probes_fail(tmp_path, monkeypatch, capsys):
    r = OperatorREPL(_StubServer(tmp_path))
    store = SnapshotStore(os.path.join(str(tmp_path), "snapshots"))
    store.save("base", {"a1": {"hostname": "h", "values": {"k": "v"}, "captured_at": 1}})
    # Simulate every probe failing.
    monkeypatch.setattr(replmod, "_gather_snapshot_items",
                        lambda repl, sel: ({}, [("h", "boom")]))
    replmod._cmd_snapshot(r, ["base", "all"])
    out = capsys.readouterr().out
    assert "not saved" in out
    # The previously-good baseline is intact, not replaced by an empty one.
    assert store.load("base")["items"]
