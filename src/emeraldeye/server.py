import argparse
import base64
import dataclasses
import hashlib
import logging
import os
import socket
import ssl
import tempfile
import threading
import time

from emeraldeye import channel as ch
from emeraldeye._atomicio import atomic_write_text, fsync_parent
from emeraldeye.certs import generate_selfsigned_cert
from emeraldeye.audit import AuditLog, SessionRecorder, new_session_id
from emeraldeye.protocol import (
    FrameDecoder, pack_frame, cert_fingerprint, read_one_frame,
    make_knock, make_offer, parse_respond, make_go, parse_hello,
    message_tag, TAG_KNOCK, TAG_RESPOND, TAG_HELLO, KNOCK_MAX_FRAME,
)
from emeraldeye.locks import LockStore
from emeraldeye.notes import NoteStore
from emeraldeye.pinning import KnownAgentsStore, TrustMismatch
from emeraldeye.tags import TagStore

DEFAULT_KNOCK_PORT = 31415
DEFAULT_TLS_PORT = 31416
DEFAULT_HOST = "127.0.0.1"
DEFAULT_CERT_DIR = "."
DEFAULT_LOG_LEVEL = "INFO"

log = logging.getLogger("emeraldeye.server")


STALE_SECS = 60  # default stale window; overridable via --stale-seconds


@dataclasses.dataclass
class _AgentState:
    con: socket.socket
    addy: tuple
    cert_file: str = ""
    handshake_request: threading.Event = dataclasses.field(default_factory=threading.Event)
    handshake_done: threading.Event = dataclasses.field(default_factory=threading.Event)
    stop: threading.Event = dataclasses.field(default_factory=threading.Event)
    agent_cert: list = dataclasses.field(default_factory=list)
    metadata: dict = dataclasses.field(default_factory=dict)
    connected_at: float = dataclasses.field(default_factory=time.time)
    last_knock: float = dataclasses.field(default_factory=time.time)
    stale_secs: float = STALE_SECS

    @property
    def is_stale(self) -> bool:
        return time.time() - self.last_knock > self.stale_secs

    @property
    def agent_id(self) -> str:
        return self.metadata.get("id", "")

    @property
    def hostname(self) -> str:
        return self.metadata.get("hostname", "")

    def display_label(self) -> str:
        host = self.hostname or "?"
        ip, port = self.addy[0], self.addy[1]
        short_id = (self.agent_id[:8] + "...") if self.agent_id else "no-id"
        plat = self.metadata.get("platform") or "unknown"
        return f"{host} [{short_id}] {ip}:{port} ({plat})"


class EmeraldEyeServer():

    def __init__(self, host, psk, knock_port=DEFAULT_KNOCK_PORT,
                 tls_port=DEFAULT_TLS_PORT, cert_dir=DEFAULT_CERT_DIR,
                 audit_log_path=None, session_dir=None,
                 record_sessions=True, stale_secs=STALE_SECS,
                 audit_max_bytes=0, webhook_sinks=None):
        self.host = host
        self.stale_secs = float(stale_secs)
        if isinstance(psk, (list, tuple)):
            self.psks = [p if isinstance(p, bytes) else p.encode() for p in psk]
        else:
            self.psks = [psk if isinstance(psk, bytes) else psk.encode()]
        if not self.psks:
            raise ValueError("at least one PSK is required")
        # Legacy attribute: first PSK as a single value, used in places
        # that don't care about rotation (logging, tests).
        self.psk = self.psks[0]
        self.knock_port = knock_port
        self.tls_port = tls_port
        os.makedirs(cert_dir, exist_ok=True)
        try:
            os.chmod(cert_dir, 0o700)  # holds the TLS private key
        except OSError:
            pass
        self.cert_dir = cert_dir
        self.tls_private_key_file = os.path.join(cert_dir, "server.key")
        self.tls_cert_file = os.path.join(cert_dir, "server.crt")
        self.known_agents = KnownAgentsStore(os.path.join(cert_dir, "known_agents.json"))
        self.tags = TagStore(os.path.join(cert_dir, "agent_tags.json"))
        self.locks = LockStore(os.path.join(cert_dir, "agent_locks.json"))
        self.notes = NoteStore(os.path.join(cert_dir, "agent_notes.json"))
        self.webhook_sinks = list(webhook_sinks or [])
        self.audit = AuditLog(
            audit_log_path or os.path.join(cert_dir, "audit.log"),
            max_bytes=audit_max_bytes,
            sinks=self.webhook_sinks,
        )
        self.session_dir = session_dir or os.path.join(cert_dir, "sessions")
        self.record_sessions = record_sessions
        if self.record_sessions:
            os.makedirs(self.session_dir, exist_ok=True)
            try:
                os.chmod(self.session_dir, 0o700)
            except OSError:
                pass
        self.server_hostname = 'emeraldeye.io'

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, self.tls_port))
        self.sock.listen(15)
        self.knock_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.knock_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.knock_sock.bind((host, self.knock_port))
        self.ping_threads = {}
        self.ping_lock = threading.Lock()
        # Bound concurrent knock connections so the plaintext port can't be
        # used to exhaust server threads/memory with many idle connections.
        self.max_knock_conns = 512
        # Pairing (handshake on knock channel + accept on TLS port) must
        # be serialized so two parallel operator actions can't have
        # agent A's TLS connect get matched against agent B's pinned
        # cert. The lock is only held across send_start + _accept_tls;
        # once we have a TLS socket we drop it and the rest of the
        # session runs concurrently with other sessions.
        self.session_open_lock = threading.Lock()
        self.ping_master = threading.Thread(target=self.listen, args=(), daemon=True)
        self.ping_master.start()
        self.my_crt = self.cert_gen()

    def cert_gen(self) -> bytes:
        return generate_selfsigned_cert(
            self.tls_cert_file, self.tls_private_key_file, cn="emeraldeye.io"
        )

    def shutdown(self) -> None:
        """Drain webhook sinks so queued audit notifications aren't lost.

        Webhook workers are daemon threads; without an explicit drain on
        exit, anything still queued is discarded when the interpreter dies.
        """
        for sink in getattr(self, "webhook_sinks", []):
            try:
                sink.close()
            except Exception:
                log.debug("error closing webhook sink", exc_info=True)

    def _cert_file_for(self, addy):
        safe_ip = addy[0].replace(":", "_")
        return os.path.join(self.cert_dir, f"client-{safe_ip}-{addy[1]}.crt")

    def listen(self):
        self.knock_sock.listen(5)
        while True:
            con, addy = self.knock_sock.accept()
            with self.ping_lock:
                at_capacity = len(self.ping_threads) >= self.max_knock_conns
            if at_capacity:
                log.warning(
                    "Knock connection cap (%d) reached; rejecting %s",
                    self.max_knock_conns, addy,
                )
                try:
                    con.close()
                except OSError:
                    pass
                continue
            state = _AgentState(
                con=con, addy=addy, cert_file=self._cert_file_for(addy),
                stale_secs=self.stale_secs,
            )
            with self.ping_lock:
                self.ping_threads[addy] = state
            log.info("Agent checked in from %s", addy)
            self.audit.record("agent_check_in", addy=list(addy))
            threading.Thread(target=self.handle_health, args=(state, addy), daemon=True).start()

    def handle_health(self, state, addy):
        con = state.con
        decoder = FrameDecoder(max_frame=KNOCK_MAX_FRAME)
        try:
            while True:
                # Owner of the socket: react to a prune/stop request here and
                # close it ourselves (in finally) rather than letting another
                # thread close the fd out from under an in-flight recv/send.
                if state.stop.is_set():
                    log.info("Stop requested for %s; closing", addy)
                    break
                try:
                    con.settimeout(1.0)
                    data = con.recv(4096)
                except socket.timeout:
                    if state.stop.is_set():
                        break
                    if state.handshake_request.is_set():
                        self._do_handshake(state, addy, decoder)
                        return
                    continue
                if not data:
                    log.debug("Heartbeat closed by %s", addy)
                    break
                decoder.feed(data)
                for frame in decoder:
                    tag = message_tag(frame)
                    if tag == TAG_KNOCK:
                        state.last_knock = time.time()
                        con.sendall(pack_frame(make_knock()))
                        log.debug("Knock heartbeat echoed to %s", addy)
                    elif tag == TAG_HELLO:
                        try:
                            meta = parse_hello(frame)
                        except ValueError as exc:
                            log.warning("Malformed HELLO from %s: %s", addy, exc)
                            self.audit.record("hello_malformed", addy=list(addy), error=str(exc))
                            continue
                        state.metadata = meta
                        log.info(
                            "HELLO from %s: %s on %s (id=%s)",
                            addy,
                            meta.get("hostname", "?"),
                            meta.get("platform", "?"),
                            meta.get("id", "?"),
                        )
                        self.audit.record(
                            "agent_hello",
                            addy=list(addy),
                            agent_id=meta.get("id", ""),
                            hostname=meta.get("hostname", ""),
                            platform=meta.get("platform", ""),
                            agent_version=meta.get("agent_version", ""),
                        )
                    else:
                        log.debug("Unknown knock-channel tag 0x%02x from %s", tag, addy)
        except Exception:
            log.debug("Heartbeat error for %s", addy, exc_info=True)
        finally:
            with self.ping_lock:
                if addy in self.ping_threads and self.ping_threads[addy] is state:
                    del self.ping_threads[addy]
                    log.info("Agent %s removed", addy)
            try:
                con.close()
            except OSError:
                pass
            if not state.handshake_done.is_set():
                state.handshake_done.set()

    def _do_handshake(self, state, addy, decoder):
        con = state.con
        try:
            # One OFFER per accepted PSK so an agent on any current PSK
            # can find a matching one. The agent picks the first OFFER
            # whose HMAC verifies under its PSK and replies with the
            # nonce from that OFFER; we then identify which PSK was
            # used by re-verifying RESPOND against each (psk, nonce).
            sent = []
            for psk in self.psks:
                offer, nonce = make_offer(self.my_crt, psk)
                con.sendall(pack_frame(offer))
                sent.append((psk, nonce))
            log.info("Sent %d OFFER(s) to %s, awaiting RESPOND", len(sent), addy)
            con.settimeout(15.0)
            while True:
                data = con.recv(4096)
                if not data:
                    raise ConnectionError("Connection closed during handshake")
                decoder.feed(data)
                for frame in decoder:
                    if message_tag(frame) != TAG_RESPOND:
                        continue
                    agent_cert = None
                    matched_psk_index = -1
                    for index, (psk, nonce) in enumerate(sent):
                        try:
                            agent_cert = parse_respond(frame, psk, nonce)
                            matched_psk_index = index
                            break
                        except ValueError:
                            continue
                    if agent_cert is None:
                        raise ValueError("RESPOND HMAC did not match any accepted PSK")
                    fingerprint = cert_fingerprint(agent_cert)
                    agent_id = state.metadata.get("id", "")
                    hostname = state.metadata.get("hostname", "")
                    if not agent_id:
                        log.warning(
                            "Agent at %s sent no id (legacy or malformed HELLO); "
                            "TOFU pin not recorded",
                            addy,
                        )
                    try:
                        first_seen = self.known_agents.remember(
                            agent_id, fingerprint, hostname=hostname,
                        )
                    except TrustMismatch as exc:
                        log.error("TOFU rejection for %s: %s", addy, exc)
                        self.audit.record(
                            "tofu_reject", addy=list(addy),
                            agent_id=agent_id, fingerprint=fingerprint, error=str(exc),
                        )
                        state.handshake_done.set()
                        return
                    con.sendall(pack_frame(make_go()))
                    state.agent_cert.append(agent_cert)
                    log.info(
                        "Handshake complete with %s (psk[%d], fp=%s, %s)",
                        addy, matched_psk_index, fingerprint[:16],
                        "first-seen" if first_seen else "pinned",
                    )
                    self.audit.record(
                        "handshake_ok", addy=list(addy),
                        agent_id=agent_id, fingerprint=fingerprint,
                        psk_index=matched_psk_index, first_seen=first_seen,
                    )
                    state.handshake_done.set()
                    return
        except Exception:
            log.warning("Handshake failed for %s", addy, exc_info=True)
            state.handshake_done.set()

    def send_start(self, addy):
        """Trigger cert handshake with agent. Returns cert_file path on success, None on failure."""
        with self.ping_lock:
            state = self.ping_threads.get(addy)
        if state is None:
            log.warning("Agent %s no longer connected", addy)
            return None
        state.handshake_request.set()
        if not state.handshake_done.wait(timeout=30.0):
            log.warning("Handshake timed out for %s", addy)
            return None
        if not state.agent_cert:
            log.warning("Handshake failed for %s", addy)
            return None
        # The per-agent cert is the TLS trust anchor _accept_tls verifies
        # against; write it atomically (0644 — it is public) so a crash or a
        # reconnecting agent can never leave a truncated CA file behind.
        atomic_write_text(state.cert_file, state.agent_cert[0].decode("utf-8"), mode=0o644)
        log.info("Agent cert stored at %s", state.cert_file)
        return state.cert_file

    def _accept_tls(self, cert_file, expected_ip=None,
                    accept_timeout=30.0, handshake_timeout=15.0):
        """Accept the agent's TLS connection and verify it against ``cert_file``.

        The accept and the TLS handshake are both time-bounded so a no-show
        agent or a stray connection to the TLS port can't block forever while
        ``session_open_lock`` is held (which would wedge every other session).
        When ``expected_ip`` is given, connections from any other peer are
        dropped and we keep waiting, so a concurrent connect isn't mistaken
        for the agent we just paired with.
        """
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=cert_file)
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_cert_chain(certfile=self.tls_cert_file, keyfile=self.tls_private_key_file)
        deadline = time.monotonic() + accept_timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError("timed out waiting for agent TLS connection")
            self.sock.settimeout(remaining)
            try:
                new_sock, addy = self.sock.accept()
            except socket.timeout:
                raise RuntimeError("timed out waiting for agent TLS connection")
            if expected_ip is not None and addy[0] != expected_ip:
                log.warning(
                    "Dropping TLS connect from %s; expected agent at %s",
                    addy, expected_ip,
                )
                try:
                    new_sock.close()
                except OSError:
                    pass
                continue
            break
        new_sock.settimeout(handshake_timeout)
        try:
            con = context.wrap_socket(new_sock, server_side=True)
        except Exception:
            try:
                new_sock.close()
            except OSError:
                pass
            raise
        con.settimeout(None)  # blocking for the rest of the session
        return con, addy

    def session(self, addy, mode="shell", agent_id=None, **kwargs):
        """Run a full session: handshake + TLS pairing + dispatch.

        Returns the same dict as :meth:`handle_agent` (or ``None`` for
        ``shell``); raises ``RuntimeError("handshake failed")`` if the
        knock-channel handshake times out or trust is mismatched.

        Safe to call concurrently across different agents -- the
        knock + accept pairing is serialized on
        :attr:`session_open_lock` so an inbound TLS connect is never
        misattributed to the wrong agent's pinned cert. Once paired,
        sessions run in parallel.
        """
        with self.session_open_lock:
            cert_file = self.send_start(addy)
            if not cert_file:
                raise RuntimeError("handshake failed")
            con, peer_addy = self._accept_tls(cert_file, expected_ip=addy[0])
        return self._drive_session(con, peer_addy, mode, agent_id, kwargs)

    def handle_agent(self, cert_file, mode="shell", agent_id=None, **kwargs):
        """Legacy entry point: accept a TLS connection then dispatch.

        ``cert_file`` must be the per-agent CA file from
        :meth:`send_start`. Use :meth:`session` instead for new code --
        it serializes the handshake/accept pairing.
        """
        with self.session_open_lock:
            con, addy = self._accept_tls(cert_file)
        return self._drive_session(con, addy, mode, agent_id, kwargs)

    def _drive_session(self, con, addy, mode, agent_id, kwargs):
        session_id = new_session_id()
        log.info("TLS session %s (%s) opened with %s", session_id, mode, addy)
        self.audit.record(
            "session_open", session_id=session_id, mode=mode,
            agent_id=agent_id or "", addy=list(addy),
        )
        decoder = FrameDecoder()
        result = None
        outcome = "ok"
        try:
            con.sendall(pack_frame(ch.make_mode(mode)))
            if mode == ch.MODE_SHELL:
                self._run_shell(con, decoder, addy, session_id, agent_id)
            elif mode == ch.MODE_EXEC:
                result = self._run_exec(con, decoder, kwargs)
                self.audit.record(
                    "exec", session_id=session_id, agent_id=agent_id or "",
                    cmd=kwargs.get("cmd", ""),
                    exit=result["exit"], duration_ms=result["duration_ms"],
                    timed_out=result["timed_out"],
                    stdout_bytes=len(result["stdout"]),
                    stderr_bytes=len(result["stderr"]),
                )
            elif mode == ch.MODE_UPLOAD:
                result = self._run_upload(con, decoder, kwargs)
                self.audit.record(
                    "upload", session_id=session_id, agent_id=agent_id or "",
                    local_path=kwargs.get("local_path", ""),
                    remote_path=kwargs.get("remote_path", ""),
                    ok=result.get("ok", False),
                    bytes=result.get("bytes", 0),
                    sha256=result.get("sha256", ""),
                    error=result.get("error", ""),
                )
            elif mode == ch.MODE_DOWNLOAD:
                result = self._run_download(con, decoder, kwargs)
                self.audit.record(
                    "download", session_id=session_id, agent_id=agent_id or "",
                    remote_path=kwargs.get("remote_path", ""),
                    local_path=kwargs.get("local_path", ""),
                    ok=result.get("ok", False),
                    bytes=result.get("bytes", 0),
                    sha256=result.get("sha256", ""),
                    error=result.get("error", ""),
                )
            else:
                raise ValueError(f"unknown mode {mode!r}")
            return result
        except Exception as exc:
            outcome = f"error: {exc}"
            raise
        finally:
            try:
                con.close()
            except Exception:
                pass
            log.info("TLS session %s with %s closed (%s)", session_id, addy, outcome)
            self.audit.record(
                "session_close", session_id=session_id, mode=mode,
                agent_id=agent_id or "", addy=list(addy), outcome=outcome,
            )

    def _run_shell(self, con, decoder, addy, session_id, agent_id):
        """Interactive shell. Operator types lines on stdin; agent emits
        DATA frames carrying PTY output, plus a final EXIT."""
        recorder = None
        if self.record_sessions:
            recorder = SessionRecorder(
                os.path.join(self.session_dir, f"{session_id}.log"), session_id,
            )
        try:
            self._drain_data(con, decoder, deadline=2.0, recorder=recorder)
            while True:
                try:
                    command = input("")
                except EOFError:
                    break
                if command == "exit":
                    break
                line = (command + "\n").encode()
                if recorder is not None:
                    recorder.from_operator(line)
                con.sendall(pack_frame(ch.make_data(line)))
                if not self._drain_data(con, decoder, deadline=2.0, recorder=recorder):
                    break
        finally:
            if recorder is not None:
                recorder.close()

    def _drain_data(self, con, decoder, deadline, recorder=None):
        """Print all DATA frames; surface EXIT cleanly. Returns False on EXIT."""
        end = time.time() + deadline
        alive = True
        while time.time() < end:
            try:
                con.settimeout(0.2)
                data = con.recv(4096)
            except socket.timeout:
                continue
            except Exception:
                return False
            if not data:
                return False
            decoder.feed(data)
            for frame in decoder:
                tag, body = ch.split(frame)
                if tag == ch.CH_DATA:
                    if recorder is not None:
                        recorder.from_agent(body)
                    try:
                        print(body.decode(errors="replace"), end="", flush=True)
                    except Exception:
                        log.debug("Failed to print frame", exc_info=True)
                elif tag == ch.CH_EXIT:
                    code = ch.parse_exit(frame)
                    if recorder is not None:
                        recorder.close(exit_code=code)
                    print(f"\n[agent shell exited with status {code}]")
                    alive = False
                    return False
            end = time.time() + 0.5
        return alive

    def _run_exec(self, con, decoder, kwargs):
        cmd = kwargs.get("cmd")
        timeout_s = float(kwargs.get("timeout_s", 60.0))
        if not cmd:
            raise ValueError("exec mode requires kwargs['cmd']")
        con.sendall(pack_frame(ch.make_exec(cmd, timeout_s=timeout_s)))
        frame = read_one_frame(con, decoder, timeout=timeout_s + 30.0)
        result = ch.parse_exec_result(frame)
        return {
            "exit": result["exit"],
            "stdout": base64.b64decode(result["stdout_b64"]),
            "stderr": base64.b64decode(result["stderr_b64"]),
            "duration_ms": result["duration_ms"],
            "timed_out": result["timed_out"],
        }

    def _run_upload(self, con, decoder, kwargs):
        local = kwargs["local_path"]
        remote = kwargs["remote_path"]
        mode = int(kwargs.get("mode", 0o600))
        size = os.path.getsize(local)
        con.sendall(pack_frame(ch.make_file_meta({
            "path": remote, "size": size, "mode": mode,
        })))
        hasher = hashlib.sha256()
        with open(local, "rb") as f:
            while True:
                chunk = f.read(64 * 1024)
                if not chunk:
                    break
                hasher.update(chunk)
                con.sendall(pack_frame(ch.make_file_chunk(chunk)))
        con.sendall(pack_frame(ch.make_file_done()))
        result_frame = read_one_frame(con, decoder, timeout=120.0)
        result = ch.parse_file_result(result_frame)
        local = hasher.hexdigest()
        result["local_sha256"] = local
        result["bytes"] = size
        _verify_transfer(result, local)
        return result

    def _run_download(self, con, decoder, kwargs):
        remote = kwargs["remote_path"]
        local = kwargs["local_path"]
        con.sendall(pack_frame(ch.make_file_meta({"path": remote})))
        meta_frame = read_one_frame(con, decoder, timeout=30.0)
        meta = ch.parse_file_meta(meta_frame)
        if not meta.get("ok", False):
            return {"ok": False, "error": meta.get("error", "unknown")}
        hasher = hashlib.sha256()
        received = 0
        # Stream into a temp file in the destination dir and only os.replace
        # it into place once the transfer is verified, so a failed/corrupt
        # download never leaves a truncated file at `local`.
        dest_dir = os.path.dirname(os.path.abspath(local)) or "."
        tmp_fd, tmp_local = tempfile.mkstemp(prefix=".download-", dir=dest_dir)
        try:
            with os.fdopen(tmp_fd, "wb") as out:
                while True:
                    frame = read_one_frame(con, decoder, timeout=120.0)
                    tag, body = ch.split(frame)
                    if tag == ch.CH_FILE_CHUNK:
                        out.write(body)
                        hasher.update(body)
                        received += len(body)
                    elif tag == ch.CH_FILE_DONE:
                        break
                    else:
                        raise ValueError(f"unexpected tag 0x{tag:02x}")
                out.flush()
                os.fsync(out.fileno())
            result_frame = read_one_frame(con, decoder, timeout=30.0)
            result = ch.parse_file_result(result_frame)
            local_hash = hasher.hexdigest()
            result["local_sha256"] = local_hash
            result["bytes"] = received
            _verify_transfer(result, local_hash)
            if not result.get("ok"):
                os.unlink(tmp_local)
                return result
            if "mode" in meta:
                # Mask to the permission bits only: never honor setuid/setgid/
                # sticky from a (possibly compromised) agent, which could land
                # an attacker-controlled setuid file on the operator host.
                os.chmod(tmp_local, int(meta["mode"]) & 0o777)
            os.replace(tmp_local, local)
            fsync_parent(local)
            return result
        except Exception as exc:
            try:
                os.unlink(tmp_local)
            except OSError:
                pass
            return {"ok": False, "error": str(exc)}


def _verify_transfer(result: dict, local_sha256: str) -> None:
    """Compare the peer-reported sha256 against our locally computed one.

    Mutates ``result`` in place: sets ``verified`` and, on a mismatch of an
    otherwise-ok transfer, flips ``ok`` to False with an explanatory error so
    a corrupted/altered transfer is surfaced rather than silently trusted.
    """
    remote = result.get("sha256")
    if not result.get("ok", False):
        result["verified"] = False
        return
    if remote and remote != local_sha256:
        result["ok"] = False
        result["verified"] = False
        result["error"] = (
            f"sha256 mismatch: local {local_sha256}, remote {remote}"
        )
    else:
        result["verified"] = bool(remote)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="emeraldeye-server",
        description="EmeraldEye operator server: accepts agent check-ins and opens TLS shell sessions.",
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("EMERALDEYE_HOST", DEFAULT_HOST),
        help=f"Address to bind on (default: {DEFAULT_HOST}; env EMERALDEYE_HOST).",
    )
    parser.add_argument(
        "--knock-port",
        type=int,
        default=int(os.environ.get("EMERALDEYE_KNOCK_PORT", DEFAULT_KNOCK_PORT)),
        help=f"TCP port for the agent check-in / heartbeat channel (default: {DEFAULT_KNOCK_PORT}).",
    )
    parser.add_argument(
        "--tls-port",
        type=int,
        default=int(os.environ.get("EMERALDEYE_TLS_PORT", DEFAULT_TLS_PORT)),
        help=f"TCP port for the encrypted shell channel (default: {DEFAULT_TLS_PORT}).",
    )
    parser.add_argument(
        "--cert-dir",
        default=os.environ.get("EMERALDEYE_CERT_DIR", DEFAULT_CERT_DIR),
        help="Directory to read/write TLS material in (default: current directory).",
    )
    parser.add_argument(
        "--psk",
        default=os.environ.get("EMERALDEYE_PSK"),
        help="Pre-shared key for knock-channel authentication (env EMERALDEYE_PSK).",
    )
    parser.add_argument(
        "--psk-file",
        default=os.environ.get("EMERALDEYE_PSK_FILE"),
        help=(
            "Path to a file with one PSK per line. All listed PSKs are accepted, "
            "enabling rotation: add the new key, distribute it to agents, then "
            "drop the old key. Lines starting with '#' and blank lines are "
            "ignored. (env EMERALDEYE_PSK_FILE)"
        ),
    )
    parser.add_argument(
        "--log-level",
        default=os.environ.get("EMERALDEYE_LOG_LEVEL", DEFAULT_LOG_LEVEL),
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        help=f"Python logging level (default: {DEFAULT_LOG_LEVEL}).",
    )
    parser.add_argument(
        "--audit-log",
        default=os.environ.get("EMERALDEYE_AUDIT_LOG"),
        help="Path to JSON-lines audit log (default: <cert-dir>/audit.log).",
    )
    parser.add_argument(
        "--session-dir",
        default=os.environ.get("EMERALDEYE_SESSION_DIR"),
        help="Directory for per-session shell recordings (default: <cert-dir>/sessions/).",
    )
    parser.add_argument(
        "--no-session-recording",
        action="store_true",
        default=bool(os.environ.get("EMERALDEYE_NO_SESSION_RECORDING")),
        help="Disable per-session shell recording. Audit log is still written.",
    )
    parser.add_argument(
        "--stale-seconds",
        type=float,
        default=float(os.environ.get("EMERALDEYE_STALE_SECONDS", STALE_SECS)),
        help=(
            f"Seconds without a knock heartbeat before an agent is reported as "
            f"offline / eligible for `prune` (default: {STALE_SECS})."
        ),
    )
    parser.add_argument(
        "--audit-max-bytes",
        type=int,
        default=int(os.environ.get("EMERALDEYE_AUDIT_MAX_BYTES", 0)),
        help=(
            "Rotate the audit log to <path>.1 when an append would push it past "
            "this size. 0 disables rotation (default)."
        ),
    )
    parser.add_argument(
        "--webhook",
        action="append",
        default=[],
        help=(
            "POST audit records to URL as JSON. Repeatable. Append "
            "',event1,event2' to filter, e.g. "
            "'https://h/u,tofu_reject,handshake_ok'. Without a filter, "
            "every audit record is forwarded."
        ),
    )
    parser.add_argument(
        "--script",
        default=None,
        help=(
            "Run REPL verbs read from FILE (or '-' for stdin), then exit. "
            "Comments (#...) and blank lines are skipped. Useful for cron / "
            "fire-and-forget fanout."
        ),
    )
    parser.add_argument(
        "-c", "--command",
        dest="command",
        default=None,
        help=(
            "Run a single REPL verb and exit. Mutually exclusive with "
            "--script. Example: --psk ... -c 'run @prod uptime'."
        ),
    )
    parser.add_argument(
        "--script-wait",
        type=float,
        default=float(os.environ.get("EMERALDEYE_SCRIPT_WAIT", 0.0)),
        help=(
            "With --script, pause N seconds after the server starts so agents "
            "have time to check in before the first verb runs. Default 0."
        ),
    )
    return parser.parse_args(argv)


def configure_logging(level):
    logging.basicConfig(
        level=getattr(logging, level),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def load_psks(args):
    """Resolve --psk and --psk-file into the list of accepted PSKs.

    Returns a deduplicated list of byte-string PSKs in the order the
    operator wants them tried. ``--psk`` (if given) goes first so it
    becomes the "primary" used for log labels and during single-agent
    rollout; entries from ``--psk-file`` follow.
    """
    seen: set = set()
    psks: list[bytes] = []
    if args.psk:
        psk_bytes = args.psk.encode()
        psks.append(psk_bytes)
        seen.add(psk_bytes)
    if args.psk_file:
        _warn_if_psk_file_world_readable(args.psk_file)
        with open(args.psk_file, "r") as f:
            for line in f:
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                value = stripped.encode()
                if value in seen:
                    continue
                seen.add(value)
                psks.append(value)
    return psks


def _warn_if_psk_file_world_readable(path):
    """Log a WARNING if ``path`` is readable by group or other.

    The PSK is the only thing protecting first-contact identity binding,
    so a `0644` PSK file on a shared host is a real foot-gun. We don't
    refuse to start -- some operators legitimately group-share via setgid
    dirs -- but we make sure the warning shows up in the audit trail.
    """
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return
    perm = mode & 0o777
    if perm & 0o077:
        log.warning(
            "PSK file %s has permissions 0%o; recommend chmod 600 (group/other can read it)",
            path, perm,
        )


def main(argv=None):
    args = parse_args(argv)
    configure_logging(args.log_level)
    psks = load_psks(args)
    if not psks:
        import sys
        print(
            "error: provide --psk, EMERALDEYE_PSK, or --psk-file with at "
            "least one entry",
            file=sys.stderr,
        )
        sys.exit(2)
    log.info("Knock channel accepting %d PSK(s)", len(psks))
    webhook_sinks = _build_webhook_sinks(args.webhook)
    t = EmeraldEyeServer(
        host=args.host,
        psk=psks,
        knock_port=args.knock_port,
        tls_port=args.tls_port,
        cert_dir=args.cert_dir,
        audit_log_path=args.audit_log,
        session_dir=args.session_dir,
        record_sessions=not args.no_session_recording,
        stale_secs=args.stale_seconds,
        audit_max_bytes=args.audit_max_bytes,
        webhook_sinks=webhook_sinks,
    )
    if args.script and args.command:
        import sys
        print("error: --script and -c/--command are mutually exclusive", file=sys.stderr)
        sys.exit(2)
    try:
        if args.command:
            _run_command(t, args.command, args.script_wait)
        elif args.script:
            _run_script(t, args.script, args.script_wait)
        else:
            _server_main_loop(t)
    except KeyboardInterrupt:
        print("\nShutting down.")
    finally:
        t.shutdown()


def _build_webhook_sinks(specs):
    """Translate the repeated --webhook flag into live WebhookSinks."""
    from emeraldeye.webhooks import WebhookSink, parse_webhook_spec
    sinks = []
    for spec in specs or []:
        url, events = parse_webhook_spec(spec)
        if not url:
            log.warning("ignoring empty --webhook spec %r", spec)
            continue
        log.info("webhook → %s (events=%s)", url, events or "all")
        sinks.append(WebhookSink(url, events=events))
    return sinks


def _server_main_loop(t):
    """Run the operator REPL until the user quits."""
    from emeraldeye.repl import OperatorREPL
    OperatorREPL(t).run()


def _run_command(server_obj, command, script_wait):
    """Execute a single REPL verb and exit, honouring --script-wait."""
    from emeraldeye.repl import OperatorREPL
    if script_wait > 0:
        time.sleep(script_wait)
    OperatorREPL(server_obj).execute(command)


def _run_script(server_obj, script_path, script_wait):
    """Execute REPL verbs from ``script_path`` (or '-' for stdin) and return."""
    import sys as _sys
    from emeraldeye.repl import OperatorREPL
    if script_wait > 0:
        time.sleep(script_wait)
    if script_path == "-":
        source = _sys.stdin
        opened = None
    else:
        try:
            opened = open(script_path, "r")
        except OSError as exc:
            print(f"error: cannot read --script file {script_path!r}: {exc}", file=_sys.stderr)
            return
        source = opened
    repl = OperatorREPL(server_obj)
    try:
        for raw in source:
            if not repl.execute(raw):
                break
    finally:
        if opened is not None:
            opened.close()


if __name__ == "__main__":
    main()
