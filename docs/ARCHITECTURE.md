# Architecture

EmeraldEye is two long-lived TCP connections per agent and a small typed
framing layer over each. This document walks the wire format, the threading
model, and the on-disk state so a new contributor can read the source without
holding the whole picture in their head.

## Module layout

```
src/emeraldeye/
├── _atomicio.py    atomic_write_text helper shared by every JSON-state file
├── protocol.py     length-prefixed framing + knock-channel tags + HMAC helpers
├── channel.py      typed inner frames carried inside the TLS shell channel
├── pinning.py      TOFU stores: KnownAgentsStore (server) and KnownServerStore (agent)
├── tags.py         persistent operator-side tag store (agent_id -> [labels])
├── locks.py        quarantine store (agent_id -> {reason, locked_at})
├── notes.py        free-form per-agent operator notes
├── aliases.py      persistent REPL verb aliases
├── audit.py        JSON-lines audit log (SHA-256 hash chain), recorder, query, replay
├── webhooks.py     outbound HTTP fan-out of audit records (background thread)
├── snapshots.py    named fleet-state baselines and diff machinery
├── playbooks.py    parameterized REPL recipes ({{var}} substitution only)
├── danger.py       heuristic dangerous-pattern detector for `run --confirm`
├── repl.py         the operator REPL: verbs, selectors, fanout, aliases
├── server.py       knock listener, handshake, TLS dispatch, mode handlers
└── agent.py        dial-out loop, HELLO, mode dispatch, exec/upload/download
```

The split mirrors the physical separation of concerns: `protocol.py` and
`channel.py` are pure codec modules with no I/O; everything else is one of
"server-side state", "agent-side state", or "operator UI".

## Channels

Each agent maintains two TCP connections to the operator server.

### Knock channel (port 31415, plaintext)

Used for check-in, heartbeats, and the cert-exchange handshake. Lives for the
agent's whole uptime.

```
agent ──── HELLO  (metadata JSON, length capped 4 KB)             ──▶ server   (on connect)
agent ──── KNOCK  (1-byte tag)                                    ──▶ server   (~12s heartbeat)
agent ◀─── KNOCK  (ack)                                            ─── server

[operator initiates a session]

agent ◀─── OFFER₀ ‖ OFFER₁ ‖ ... ‖ OFFERₙ                          ─── server   (one per accepted PSK)
agent ──── RESPOND   (HMAC over agent's cert under the PSK that    ──▶ server
            matched whichever OFFER it could verify)
agent ◀─── GO                                                      ─── server
```

OFFER / RESPOND are HMAC-SHA256 over `role || nonce || cert` keyed by the
PSK. Role-binding (`b"server"` for OFFER, `b"agent"` for RESPOND) makes the
two MACs non-interchangeable.

### TLS shell channel (port 31416, mutual TLS)

Opened by the agent in response to GO. Once TLS is up, every byte is wrapped
in a length-prefixed outer frame (4-byte big-endian length, body up to 16
MB) whose body is itself a typed inner frame (`uint8 tag || body`):

```
operator ──── MODE("shell" | "exec" | "upload" | "download") ──▶ agent
            (the agent dispatches the appropriate sub-protocol)
```

The four sub-protocols are all variations on the same idea:

* **shell** — bidirectional CH_DATA frames carry raw PTY bytes; agent emits
  one final CH_EXIT frame with the bash exit code.
* **exec** — operator sends one CH_EXEC (`{cmd, timeout_s}`); agent runs it
  in a fresh process group and replies with one CH_EXEC_RESULT
  (`{exit, stdout_b64, stderr_b64, duration_ms, timed_out}`). On timeout the
  whole process group is SIGKILLed so forks don't leak.
* **upload** — operator sends CH_FILE_META, N CH_FILE_CHUNK frames (max
  256 KB each), CH_FILE_DONE; agent writes to `<path>.part`, atomically
  renames, replies with CH_FILE_RESULT including the SHA-256.
* **download** — same framing in the reverse direction.

All of `protocol.py` and `channel.py` are pure: feed bytes, get frames, no
sockets. That makes both modules trivially unit-testable.

## Threading model (server)

```
main thread        (REPL: input(), command dispatch)
└── ping_master    (knock listener: accept + spawn handler per agent)
    └── handle_health  (one per agent: heartbeats + handshake-on-demand)

operator → session_open_lock → send_start (signals handle_health) → _accept_tls
                                                                 ↓
                                                          _drive_session
                                                          (per-mode work)
```

Why `session_open_lock`: `_accept_tls` accepts on a single shared listening
port and pairs that incoming TLS connection with the per-agent CA file from
`send_start`. Without serialization, two parallel operator actions could
match agent A's TLS connect against agent B's pinned cert. The lock is held
only across `send_start + _accept_tls` so once paired, sessions run
concurrently.

`KnownAgentsStore`, `TagStore`, and `AuditLog` all carry their own lock and
serialize their own writes; the read paths are short and held under the
same lock so callers get a consistent snapshot.

## Threading model (agent)

A single-threaded loop drives the knock channel: HELLO, then alternating
heartbeats and recv. When the server sends OFFER → RESPOND → GO the agent
opens a fresh TLS connection, calls `interact()`, dispatches by MODE, and
returns to the heartbeat loop on completion. The shell mode uses
`select.select` over four file descriptors (TLS socket + three PTY masters);
the others are simple request/response.

The bash subprocess in shell mode runs in its own process group
(`os.setsid`) and is SIGTERM/SIGKILLed + reaped on every exit path so neither
the bash itself nor any of its forks survive a session.

## State on disk

Both sides write all persistent state into `--cert-dir`. The operator's
collection grows over time (one pin per ever-seen agent, plus tags); the
agent's stays small (its UUID and the server pin).

See the *State on disk* section in [`README.md`](../README.md) for the file
list. All security-sensitive files (`*.key`, `audit.log`, `sessions/*`) are
created with mode `0o600` and the `sessions/` directory is `0o700`.

## Adding a new TLS sub-protocol

1. Add a `CH_*` tag constant in `channel.py`.
2. Add `make_*` and `parse_*` helpers next to the existing ones — same style:
   bounded JSON or raw chunks.
3. Add a `MODE_*` string and put it in `VALID_MODES`.
4. Add a server-side `_run_*(con, decoder, kwargs)` returning a result dict
   (see `_run_exec` for the simplest shape).
5. Add an agent-side `_run_*(ss, decoder)` mirror.
6. Add a REPL verb in `repl.py` that calls `server.session(addy, mode=...)`.
7. Add audit-log fields in `_drive_session` for the new mode.
8. Add codec tests in `tests/test_channel.py` and an end-to-end loopback
   test in `tests/test_exec_loopback.py`.

That's it — there is no plugin layer, just one new method per side and a
couple of tag constants.
