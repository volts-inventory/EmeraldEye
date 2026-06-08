# Operations runbook

Day-to-day care and feeding of an EmeraldEye deployment.

## Bootstrapping a new fleet

1. Pick a `--cert-dir` on the operator host. Everything the server writes
   lives there: TLS keys, peer certs, TOFU pins, audit log, session
   recordings. A typical choice is `~/.emeraldeye/`.
2. Generate a PSK:

   ```bash
   openssl rand -base64 32 > ~/.emeraldeye/psk.txt
   chmod 600 ~/.emeraldeye/psk.txt
   ```

3. Start the server:

   ```bash
   emeraldeye-server \
       --host 0.0.0.0 \
       --cert-dir ~/.emeraldeye \
       --psk-file ~/.emeraldeye/psk.txt
   ```

4. Distribute the PSK to managed hosts via your usual secret channel
   (config-management secret, Vault, age-encrypted file, …) and start
   each agent:

   ```bash
   emeraldeye-agent \
       --host operator.example.com \
       --psk "$(cat /etc/emeraldeye/psk)" \
       --cert-dir /var/lib/emeraldeye
   ```

5. Tag agents as they appear. Tags are persisted, so this is a one-time
   step per host:

   ```
   emeraldeye> ls
   emeraldeye> tag 0 prod web us-east
   emeraldeye> tag 1 prod web us-west
   emeraldeye> tag 2 stage db
   ```

## Rotating a PSK

The server can hold multiple PSKs at once. The rotation workflow is:

1. Generate the new PSK on the operator side and append it to the PSK
   file. Comments and blank lines are allowed.

   ```bash
   echo '# rotated 2026-05-01' >> ~/.emeraldeye/psk.txt
   openssl rand -base64 32      >> ~/.emeraldeye/psk.txt
   ```

2. SIGINT the running server and start it again so it loads the new file
   (the server reads the PSK file once at boot).
3. Roll your agents over to the new PSK on whatever cadence works
   (config management, restart-on-deploy, …).
4. Once an audit log review confirms that no agent is still
   authenticating under the old PSK, edit the file to remove the old
   line and restart the server.

```bash
# Find the last handshake under the old (first) PSK:
jq -c 'select(.event=="handshake_ok" and .psk_index==0) | .ts_iso' \
   ~/.emeraldeye/audit.log | tail -1
```

## Rotating an agent's cert

EmeraldEye regenerates the agent's keypair on every process start, so an
agent restart is already a cert rotation. Because we pin, the server's
first reconnect after restart will fail with `TrustMismatch`. To accept
the new cert:

```
emeraldeye> forget <selector>
```

Subsequent reconnects re-pin against the new fingerprint. The action is
recorded in the audit log as a `tofu_forget` event.

To suppress the rotation noise altogether for a fleet that restarts often,
mount `--cert-dir` on persistent storage on each agent and stop deleting
`client.key` between runs. (We don't do this by default because regenerate-
on-boot makes our threat model simpler.)

## Investigating a TOFU rejection

```
2026-05-10 14:23:01 ERROR emeraldeye.server TOFU rejection for ('10.0.0.5', 51234): \
   agent 'a3f2bc...' cert fingerprint changed: pinned 'abc...', presented 'def...'
```

What likely happened, in order of probability:

1. The agent was restarted on a host where `--cert-dir` is on tmpfs or was
   wiped — new cert, same agent_id. Verify the host is the one you
   expect (check the audit log's `agent_check_in` events for the
   matching IP/port), then `forget <selector>`.
2. The host was reimaged. Verify out-of-band, then `forget`.
3. **Someone with the PSK is impersonating an agent.** Check the audit log
   for `agent_check_in` events from unexpected source IPs; investigate
   the source.

## Audit log queries

The audit log is JSON-lines, mode `0o600`. Most questions are
answerable from inside the REPL with the `audit` verb:

```
emeraldeye> audit --event exec --grep nginx
emeraldeye> audit --agent a3f1c0de --since 1h
emeraldeye> audit --since 15m -f                 # follow new entries
emeraldeye> audit -j --event tofu_reject | jq    # pipe JSON to jq
```

The verb reads the active log plus the rotated `.log.1` if one exists,
and never blocks on disk IO -- a slow audit log will not stall the
REPL. Filters compose; `--since` accepts bare seconds or units (`15m`,
`2h`, `1d`).

For one-off queries you can still drive `jq` directly:

```bash
# Slowest 5 commands ever:
jq -s 'map(select(.event=="exec"))
       | sort_by(-.duration_ms)
       | .[0:5]' audit.log

# Was anything uploaded to /etc this month?
jq -c 'select(.event=="upload" and .remote_path|startswith("/etc/"))
       | select(.ts_iso|startswith("2026-05"))' audit.log
```

## Replaying a shell session

Each interactive shell becomes one JSON-lines file under `sessions/`,
with header / per-chunk / footer records:

```
{"event":"session_start","session_id":"a1b2c3","ts":...}
{"data":"id\n","dir":"in","ts":...}
{"data":"uid=1001(deploy) gid=1001(deploy)\n","dir":"out","ts":...}
{"data":"exit\n","dir":"in","ts":...}
{"event":"session_end","session_id":"a1b2c3","exit":0,"ts":...}
```

`dir` is `in` for bytes the operator typed and `out` for bytes the
agent emitted. Binary chunks are base64-encoded under `data_b64`. To
list recent sessions and play one back with realistic timing:

```
emeraldeye> sessions
emeraldeye> replay a1b2c3 --speed 4 --max-gap 2
```

`--speed N` divides every gap by N; `--max-gap S` caps any single
inter-chunk pause at S seconds so an overnight idle does not stall the
replay. `--with-typed` also prints operator keystrokes (they are
filtered by default because the agent's PTY echoes them back).

For ad-hoc inspection without timing, the file is `jq`-friendly:

```bash
jq -r 'select(.dir=="out") | .data // (.data_b64 | @base64d)' \
   sessions/a1b2c3.log
```

## Disabling session recording

For users who want the audit log but not raw shell capture (e.g. because
operators occasionally type secrets that *aren't* sudo passwords):

```
emeraldeye-server --no-session-recording ...
```

The audit log still records `session_open` / `session_close` and
exec/upload/download events; only the per-session shell-byte capture is
suppressed.

## Cron-driven fanout

Both the audit log and the REPL can run unattended. The server's
`--script` flag reads a list of REPL verbs from a file (or `-` for
stdin) and exits after the last one:

```bash
emeraldeye-server \
    --cert-dir ~/.emeraldeye \
    --psk-file ~/.emeraldeye/psk.txt \
    --script /etc/emeraldeye/nightly.eye \
    --script-wait 5
```

The `--script-wait` flag pauses N seconds after the server starts so
agents have time to check in before the first verb fires. Blank lines
and lines starting with `#` are skipped, so the script reads like a
shell file:

```
# nightly fleet health report
ls
status -j > /var/log/emeraldeye/status.json
health @prod -j > /var/log/emeraldeye/health-prod.json
run @prod 'systemctl is-active nginx'
```

## Audit log rotation

By default the audit log grows forever. To cap it at, say, 10 MiB:

```bash
emeraldeye-server --audit-max-bytes $((10 * 1024 * 1024)) ...
```

When the next append would push the file past the cap, the server
renames the current `audit.log` to `audit.log.1` (overwriting any
previous `.1`) and starts a fresh `audit.log`. The cap is per-file;
there is no multi-generation retention. If you need that, pipe the
file into your existing log rotator (`logrotate`, `vector`, …).

## Cleaning up a stale TOFU pin

If a host is gone for good — decommissioned, reimaged, replaced — its
entry in `known_agents.json` keeps blocking any fresh agent that happens
to claim the same `agent_id`. The `forget-pin` verb removes the entry
without needing the host to be online:

```
emeraldeye> forget-pin a3f1
forgot pin for web-01
```

The verb matches on id-prefix (≥1 char). Every removal is recorded in
the audit log with `offline=true`.

## Connectivity tests

```bash
# Server is up, listening:
nc -zv operator.example.com 31415 31416

# Agent is checking in: tail the audit log for agent_check_in:
tail -F audit.log | jq -c 'select(.event=="agent_check_in")'

# Agent thinks it's connected (its log line):
journalctl -u emeraldeye-agent -f
```

## Fleet-state snapshots

Before any risky change (kernel upgrade, package roll, image swap),
capture a named baseline; after the change, diff against it:

```
emeraldeye> snapshot before-upgrade @prod
saved snapshot 'before-upgrade': 42 host(s)

# ... do the upgrade ...

emeraldeye> snapshot-diff before-upgrade @prod
```

The probe captures kernel version, hostname, OS pretty-name, installed
package count, and `boot_id` (which changes on every reboot). The diff
prints one row per host per changed key, and separates **new hosts**
(checked in since the snapshot) from **missing hosts** (didn't respond
this round). Add `-j` for machine-readable output.

Snapshots persist under `<cert-dir>/snapshots/<name>.json`; `snapshots`
lists them.

## Playbooks

Reusable REPL recipes live under `<cert-dir>/playbooks/<name>.eye`
and run from inside the REPL:

```
# rolling-restart.eye
# desc: restart a service across @prod
ls
run @prod systemctl restart {{svc}}
run @prod systemctl is-active {{svc}}
```

```
emeraldeye> playbook rolling-restart --var svc=nginx
emeraldeye> playbooks                # lists name, description, required vars
```

Substitution is a literal `{{name}}` -> value swap; there is no
expression evaluation, so playbook files are not a remote-shell hazard
beyond the verbs they themselves contain. `playbook --dry-run NAME`
prints the rendered verb list without dispatching them — useful for
confirming the substitutions before fanout.

## Quarantining a host

When a host needs to be left alone (mid-incident, draining for a
hardware swap, scheduled for retirement) the operator can quarantine
it: `run`, `shell`, `upload`, and `download` will all refuse it until
the lock is lifted.

```
emeraldeye> lock 4 draining for hardware swap
locked web-01 (draining for hardware swap)
emeraldeye> run @prod uptime
run: skipping locked host web-01: draining for hardware swap
emeraldeye> locks
emeraldeye> unlock 4
```

Pass `--force` to override a lock for a single command; the override
prints a yellow banner and the lock state is unchanged. `lock` / `unlock`
events go to the audit log so an investigator can see who quarantined
what, when, and why.

## Operator notes

Free-form context that doesn't fit a tag. Each agent gets at most one
note (4 KB cap); setting an empty note clears it.

```
emeraldeye> note 0 flaky NIC; talk to ops before rebooting
emeraldeye> notes               # lists all attached notes
emeraldeye> info 0              # shows the note inline with tags / pin
```

Notes live in `<cert-dir>/agent_notes.json`. `note_set` / `note_clear`
events are recorded in the audit log.

## Verifying the audit chain

Every record carries `prev` (sha256 of the previous record) and `hash`
(sha256 of the canonical-JSON record without the `hash` field). Any
in-place edit, insertion, deletion, or reordering breaks the chain.
`audit --verify` walks the active and rotated files and reports the
first break:

```
emeraldeye> audit --verify
audit chain ok: 4214 record(s)

emeraldeye> audit --verify -j | jq
{ "records": 4214, "breaks": [] }
```

Legacy records written before the chain was introduced have no `hash`
field; the verifier skips over them and resumes from the next chained
record. After a single rotation the chain still verifies end-to-end
because `audit.log.1` is walked before `audit.log`. Older rotations are
discarded by policy (single-file rotation), so verification is bounded
to the data we still have.

## Outbound webhooks

To fan audit records out to a SIEM or alertmanager:

```bash
emeraldeye-server \
    --webhook https://siem.example.com/emeraldeye \
    --webhook 'https://pagerduty/x,tofu_reject,hello_malformed' \
    ...
```

Each `--webhook` (repeatable) posts the same JSON record that lands in
`audit.log`. Append `,event1,event2` to filter to a subset. Delivery is
best-effort on a background thread with a small per-URL queue; if the
remote is down, records are dropped rather than blocking audit writes.

## Backups

Worth backing up:

* `known_agents.json`     — losing this triggers a TrustMismatch storm
* `agent_tags.json`       — operator labels
* `aliases.json`          — REPL shortcuts
* `audit.log`             — compliance evidence
* `sessions/*.log`        — compliance evidence
* `snapshots/*.json`      — known-good baselines
* `playbooks/*.eye`       — operator recipes

Don't bother backing up TLS keys (they regenerate) or the per-agent peer
cert files (they're written fresh on every handshake).
