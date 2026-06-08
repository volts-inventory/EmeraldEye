# Security model

EmeraldEye is small enough to read end-to-end; this page is the working
threat model behind that code.

## What we trust

* The operator's machine: PSK file, cert directory, audit log, session
  recordings. Everything that lands on disk is mode `0o600` so other
  local users can't read typed sudo passwords or pinned-cert state.
* The agent host: the agent runs as whatever user starts it; it has access
  to that user's filesystem.
* The PSK at the time the cert pin is established. After that, the pin
  takes over.

## What we defend against

| Threat                                       | Mitigation                                                                                          |
|----------------------------------------------|-----------------------------------------------------------------------------------------------------|
| Network eavesdropping                        | TLS 1.2+ on the shell channel                                                                       |
| Active MITM during cert exchange             | OFFER and RESPOND are HMAC-SHA256(PSK, role ‖ nonce ‖ cert); attacker can't substitute a cert       |
| Reflection of OFFER as RESPOND               | Role binding: HMAC includes `b"server"` vs `b"agent"`                                              |
| Replay of an old handshake                   | 16-byte server nonce in OFFER; RESPOND is keyed to it                                               |
| Leaked PSK ➜ identity swap (server or agent) | TOFU pin: `known_agents.json` (server) and `known_server.json` (agent). Mismatch aborts the handshake |
| Frame exhaustion / OOM                       | 16 MiB cap on outer frames; 4 KB cap on HELLO; 64 KB cap on control payloads; 256 KB cap on chunks  |
| Terminal-injection from hostile metadata     | HELLO strings have C0/C1 bytes replaced with `?` before they touch any operator output             |
| Fanout collision on the TLS port             | `session_open_lock` makes `send_start + _accept_tls` atomic per agent                              |
| Forked grandchildren outliving timeout       | Exec runs in a new process group and SIGKILLs the whole tree on `subprocess.TimeoutExpired`         |
| World-readable secrets at rest               | Keys, audit log, session files all `0o600`; `sessions/` is `0o700`                                  |
| Unauthenticated check-in DoS                 | None directly. Operator should firewall the knock port.                                             |

## What we *don't* defend against

* **PSK-knower → DoS via TOFU squat.** The PSK is the only thing protecting
  the very first OFFER/RESPOND. An attacker who has the PSK and can reach
  the server before a legitimate agent connects can complete a handshake
  with their own cert and pin themselves as that `agent_id`. The
  legitimate agent will then be locked out (`TrustMismatch`). The fix is
  manual: the operator deletes the bad entry from `known_agents.json`
  after verifying identity out-of-band. We log every TOFU rejection and
  every first-seen pin in the audit log so investigators can see this
  happen.
* **PSK rotation across an offline agent.** An agent that has been off the
  network long enough for *all* of the server's accepted PSKs to be
  rotated cannot rejoin. Rotate slowly, or push the new PSK to that agent
  out-of-band before retiring the old one.
* **Malicious operator.** Anyone with shell on the operator host can read
  the audit log and session recordings. They are records *of* the
  operator's actions, not protection *against* them. Apply normal
  least-privilege to the operator host.
* **Compromised agent host.** The agent runs as a user with shell access on
  that host. We don't try to defend against an attacker who has root on
  the agent — they can replace the binary and the cert directory.
* **Side channels in the operator's terminal.** We strip control bytes from
  agent-supplied HELLO fields, but the bytes flowing through `shell` mode
  are whatever the agent's bash chose to print. A compromised agent can
  print ANSI escapes; that's expected for an interactive shell.

## Cryptography choices

* **HMAC-SHA256.** Mature, widely-deployed, no key-extension issues.
* **PSK is just bytes.** Any unguessable string works; 32 bytes is the
  recommended length (`openssl rand -base64 32`). The PSK is `hmac.new`'d
  directly; we don't run a KDF over it because the only consumer is HMAC,
  which is happy with any keying material that has enough entropy.
* **TLS 1.2+** by `ssl.create_default_context`; cipher choice is whatever
  the operator's OpenSSL prefers. We don't pin a cipher list because
  pinning ages badly.
* **Self-signed certs.** Identity is asserted by the cert exchange and the
  PSK; pinning takes over thereafter. There is no PKI to maintain.
* **Per-startup cert regeneration.** Both sides generate a fresh keypair
  on each process start. This is intentionally noisy under TOFU — the
  *first* time an agent reconnects with a new cert the server logs a
  TrustMismatch — because the alternative would be to stop pinning, which
  is the whole point. To rotate a legitimate agent's cert: stop the agent,
  start it once, then `forget <selector>` from the operator REPL on the
  reconnect cycle.

## Audit & forensics

The JSON-lines audit log captures every meaningful event with both an
epoch and an ISO-8601 timestamp. Each shell session also has a tagged
recording of every byte typed and printed. Together these reconstruct an
operator's actions on a fleet without relying on the operator's memory or
host-side syslog.

Investigator queries (examples):

```
# From inside the REPL:
emeraldeye> audit --event tofu_reject --since 1h
emeraldeye> audit --agent a3f2bc --event exec
emeraldeye> replay <session-id>            # timing-accurate playback

# Or directly against the on-disk file:
jq -c 'select(.event=="tofu_reject") | select(.ts > (now-3600))' audit.log
jq -c 'select(.event=="exec" and .agent_id|startswith("a3f2bc"))' audit.log
```

For real-time forwarding, point `--webhook URL[,tofu_reject,...]` at
your SIEM / alertmanager; matching audit records are POSTed as JSON.

## Reporting an issue

Open a private issue or email the maintainer; do **not** attach a working
exploit to a public issue. We will acknowledge within a week and try to
ship a fix in the next minor release.
