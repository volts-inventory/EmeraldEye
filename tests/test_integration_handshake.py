"""End-to-end integration test: real server + real agent on loopback.

This is the only test that actually opens TCP sockets and runs the
``emeraldeye-server`` / ``emeraldeye-agent`` console scripts. Everything
else uses ``socket.socketpair`` or in-memory codec checks.

The test asserts the *minimum interesting handshake*: the agent
connects, sends HELLO, the server records both ``agent_check_in`` and
``agent_hello`` events in its JSON-lines audit log. We don't drive a
shell session here; pty + subprocess + tls coordination is exercised
in ``tests/test_exec_loopback.py`` already.
"""

import json
import os
import socket
import subprocess
import sys
import time


def _free_port_pair():
    """Reserve two distinct ephemeral ports, close, return them.

    Holding both sockets open across the second bind() guarantees the
    kernel hands us a different port the second time, fixing the same-
    port collision the previous single-shot helper could hit on a busy
    host. The tiny window between close() and the daemon binding is
    unavoidable but harmless on loopback.
    """
    s1 = socket.socket()
    s2 = socket.socket()
    try:
        s1.bind(("127.0.0.1", 0))
        s2.bind(("127.0.0.1", 0))
        return s1.getsockname()[1], s2.getsockname()[1]
    finally:
        s1.close()
        s2.close()


def _wait_for_log(path, predicate, timeout=10.0, interval=0.1):
    """Poll a JSON-lines audit log until ``predicate(records)`` is true."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        records = []
        try:
            with open(path) as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        records.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        except FileNotFoundError:
            records = []
        if predicate(records):
            return records
        time.sleep(interval)
    raise AssertionError(
        f"audit log {path!r} never reached the expected state within {timeout}s"
    )


def test_real_server_real_agent_handshake(tmp_path):
    psk = "integration-test-psk-aaaaaaaaaaaaaaa"
    knock_port, tls_port = _free_port_pair()
    server_dir = tmp_path / "server"
    agent_dir = tmp_path / "agent"
    server_dir.mkdir()
    agent_dir.mkdir()

    common_env = {
        **os.environ,
        "PYTHONPATH": str(_src_dir()),
        "EMERALDEYE_PSK": psk,
    }

    server = None
    agent = None
    try:
        server = subprocess.Popen(
            [
                sys.executable, "-m", "emeraldeye.server",
                "--host", "127.0.0.1",
                "--knock-port", str(knock_port),
                "--tls-port", str(tls_port),
                "--cert-dir", str(server_dir),
                "--no-session-recording",
                "--log-level", "WARNING",
            ],
            env=common_env,
            # PIPE (not DEVNULL): the REPL's input() blocks waiting for a
            # line, which keeps the listener thread alive for the whole
            # test. DEVNULL would EOFError immediately and the daemon
            # listener would die with the main thread.
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        agent = subprocess.Popen(
            [
                sys.executable, "-m", "emeraldeye.agent",
                "--host", "127.0.0.1",
                "--knock-port", str(knock_port),
                "--tls-port", str(tls_port),
                "--cert-dir", str(agent_dir),
                "--retry-seconds", "1",
                "--log-level", "WARNING",
            ],
            env=common_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )

        audit = server_dir / "audit.log"
        try:
            records = _wait_for_log(
                str(audit),
                lambda rs: any(r["event"] == "agent_check_in" for r in rs)
                and any(r["event"] == "agent_hello" for r in rs),
                timeout=30.0,
            )
        except AssertionError:
            # Surface stderr so flakes are diagnosable instead of opaque.
            server_err = _read_nonblocking(server.stderr) if server else ""
            agent_err = _read_nonblocking(agent.stderr) if agent else ""
            raise AssertionError(
                "integration handshake never landed in audit.log\n"
                f"server stderr:\n{server_err}\n"
                f"agent stderr:\n{agent_err}"
            )

        events = [r["event"] for r in records]
        assert "agent_check_in" in events
        assert "agent_hello" in events

        hello = next(r for r in records if r["event"] == "agent_hello")
        assert hello["agent_id"]
        assert hello["hostname"]
        assert "platform" in hello

        for r in records:
            assert "ts" in r
            assert "ts_iso" in r
    finally:
        for proc in (agent, server):
            if proc is None:
                continue
            proc.terminate()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def _read_nonblocking(stream):
    """Drain whatever bytes are immediately available from a Popen pipe."""
    if stream is None:
        return ""
    try:
        os.set_blocking(stream.fileno(), False)
    except (OSError, ValueError):
        return ""
    try:
        chunk = stream.read() or b""
    except (BlockingIOError, OSError):
        chunk = b""
    return chunk.decode(errors="replace") if isinstance(chunk, bytes) else str(chunk)


def _src_dir():
    """Return the repo's src/ directory regardless of where pytest is run."""
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.normpath(os.path.join(here, "..", "src"))


def test_agent_persists_uuid_across_runs(tmp_path):
    """Two short agent processes against the same cert_dir keep the same id.

    We import the agent class directly here -- spinning up two real
    subprocess agents against a shared cert dir would race on the agent_id
    file, which is precisely the case the persistence logic is supposed
    to handle, but spawning two daemons in CI is overkill for it.
    """
    sys.path.insert(0, _src_dir())
    try:
        from emeraldeye.agent import EmeraldEyeClient
    finally:
        sys.path.pop(0)
    a = EmeraldEyeClient(host="127.0.0.1", psk="x", cert_dir=str(tmp_path))
    b = EmeraldEyeClient(host="127.0.0.1", psk="x", cert_dir=str(tmp_path))
    assert a.agent_id == b.agent_id
    assert (tmp_path / "agent_id").read_text().strip() == a.agent_id
