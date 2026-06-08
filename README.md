<div align="center">

# EmeraldEye

[Install](#install) • [Usage](#usage) • [Architecture] • [Security] • [Getting help](#getting-help) • [Contribute](#contribute)

![Release](https://img.shields.io/badge/release-1.1.0-50a14f.svg?style=flat-square)
![Supports Python 3.9+](https://img.shields.io/badge/Supports-Python_3.9+-blueviolet.svg?style=flat-square&logo=python&logoColor=white)
![Two dependencies](https://img.shields.io/badge/dependencies-2-58839b.svg?style=flat-square)
![License: MIT](https://img.shields.io/badge/license-MIT-green.svg?style=flat-square)

</div>

```
EmeraldEye operator console.  Type 'help' for commands, 'quit' to leave.
emeraldeye> ls
  #  agent       host            tags              last seen
  0  a3f1c0de…   web-01.us-east  prod web us-east  2s ago
  1  9b7e22a1…   web-02.us-west  prod web us-west  4s ago
emeraldeye> run --diff @prod uname -r
  6.1.0-21-amd64   ← web-01.us-east, web-02.us-west  (2 hosts)
emeraldeye> audit --verify
  chain OK — 1,284 records, no edits/insertions/deletions detected
```

<div align="center">

**⚠️ Authorized use only.** EmeraldEye opens shells and runs arbitrary
commands across a fleet — use it solely on systems you own or are
authorized in writing to administer. [Full disclaimer ↓](#authorized-use--disclaimer)

</div>

### Table of Contents
- [Introduction](#introduction)
- [Features](#features)
- [Prerequisites](#prerequisites)
- [Install](#install)
- [Usage](#usage)
- [State on disk](#state-on-disk)
- [Getting help](#getting-help)
- [Authorized use & disclaimer](#authorized-use--disclaimer)
- [License](#license)
- [Contribute](#contribute)

# Introduction

> It is a story as old as the on-call rotation. A weary, NAT-trapped, and
> compliance-haunted sysadmin—envious of the slick dashboards of heavier
> fleet tools, yet unwilling to stand up a certificate authority or punch
> inbound holes in a hundred firewalls—spirals into despair before he
> succumbs to hand-rolling SSH-over-Tailscale glue. This is his console.

EmeraldEye is a small remote-administration tool for managing a fleet of
Linux hosts from a single operator console. Each managed host runs a
lightweight **agent** that dials home to your **operator server** over
pinned, mutually-authenticated TLS; you drive the whole fleet from one
interactive REPL — tags and fanout, an interactive shell, file transfer,
a queryable and hash-chained audit log, replayable shell recordings,
named fleet snapshots you can diff, parameterized playbooks, quarantine
locks, and per-agent operator notes.

It exists because most fleet tools assume the operator can reach every
host on demand. EmeraldEye inverts that: **agents reverse-connect
outbound**, so hosts behind NAT, captive portals, or restrictive
firewalls all phone home the same way. Its design mantras:

- **Reverse by default.** Hosts dial home; no inbound ports on the
  managed side, no jump boxes, no VPN to babysit.
- **No PKI.** Identity is bootstrapped from a pre-shared key and pinned
  on first contact (TOFU) — real mutual TLS without a certificate
  authority to run.
- **Auditable as git.** Every exec, upload, shell, and trust decision
  lands in a SHA-256 hash-chained JSON-lines log you can search, follow,
  and replay from inside the same REPL.
- **Small enough to read.** A few thousand lines of Python with two
  runtime dependencies ([cryptography] and [rich]) — readable end-to-end
  in an afternoon.

It is built for sysadmins, SREs, and home-lab tinkerers who want
something more focused than [Ansible] or [SaltStack] and easier to reason
about than rolling their own SSH-over-[Tailscale] setup. For the wire
format and threading model see the [architecture notes][architecture];
for what EmeraldEye does and does not defend against, the [threat
model][security]; for day-to-day care, the [operations guide][operations].

# Features

- **Reverse-connect agents.** Hosts dial home; no inbound ports needed on
  the managed side.
- **PSK-bootstrapped mutual TLS with TOFU pinning.** A pre-shared key
  authenticates a role-bound, nonce-fresh `OFFER`/`RESPOND` handshake;
  each side then pins the peer's certificate fingerprint on first contact
  and refuses a changed cert thereafter. Self-signed certs carry a
  `subjectAltName`, so hostname verification is correct rather than
  leaning on a deprecated fallback. Once a host has checked in, no shared
  secret can impersonate it.
- **Multi-PSK rotation.** The server accepts several PSKs at once, so you
  can roll a new secret without a flag day.
- **Verb-based REPL with tags and fanout.** `ls`, `info`, `tag`/`untag`/
  `tags`, `shell`, `run`, `upload`/`download`, `ping`, `status`,
  `health`, `watch`, `forget`/`forget-pin`, `prune`, `history`, plus
  `lock`/`unlock`/`locks`, `note`/`unnote`/`notes`, `lookup`, and
  `alias`/`unalias`. `ls --all` includes pinned-but-offline hosts; `ls`,
  `info`, `tags`, `status`, and `run` all take `-j` for JSON to pipe to
  <kbd>jq</kbd>.
- **Safer fanouts.** `run --parallel N` bounds concurrency; `run
  --confirm` (plus a heuristic for `rm -rf /`, `dd of=/dev/sda`, fork
  bombs, piped `curl | sh`, …) gates dangerous commands behind a typed
  `yes`. Put `--` before the command and everything after it is passed to
  the host verbatim, so a remote flag is never mistaken for a REPL flag:
  `run @web -- grep -c needle /etc/hosts`.
- **Quarantine + operator notes.** `lock SEL REASON …` marks a host
  do-not-touch; `run`/`shell`/`upload`/`download` skip it until `unlock`
  (or a one-off `run --force`). `note SEL …` attaches free-form context
  that shows up in `info` and survives restarts.
- **Hash-chained audit log.** Every record carries `prev`/`hash`; `audit
  --verify` re-derives the chain and reports any edit, insertion,
  deletion, or reorder. Filters compose: `audit --event exec,upload
  --grep nginx --since 1h --agent a3f1c0de`; `-f` follows new entries.
- **Replayable shell sessions.** Every interactive shell becomes a
  JSON-lines recording. `sessions` lists them; `replay <id>` plays one
  back with realistic timing.
- **Consensus diff for fanouts.** `run --diff @prod uname -r` groups
  identical outputs so you eyeball the divergence, not the consensus.
- **Snapshot the fleet.** `snapshot before-upgrade @prod` captures
  kernel/os/boot_id/package-count per host; `snapshot-diff` re-probes and
  shows exactly which hosts changed.
- **Playbooks.** `playbook rolling-restart --var svc=nginx` runs a
  parameterized recipe from `playbooks/`. Plain `{{var}}` substitution —
  no expression evaluation — and `--dry-run` prints the expanded verbs
  without dispatching them.
- **Webhooks on audit events.** `--webhook URL[,event1,…]` POSTs matching
  records to alerting / SIEM tiers on a background thread — best-effort,
  non-blocking, drained on shutdown.
- **Verified, atomic file transfer.** Upload and download stream in
  bounded chunks, land atomically via a temp file + rename, and the
  operator verifies the peer-reported SHA-256 against its own before
  trusting the result. Permission bits from the peer are masked so a
  transfer can never set setuid/setgid.
- **Non-interactive modes.** Pipe a sequence of verbs in with `--script`,
  or run a single verb with `-c`, for cron-driven fanout.

# Prerequisites

- **Python 3.9 or newer**, on a POSIX/Linux host for both server and
  agents.
- **[cryptography]** ≥ 41.0 and **[rich]** ≥ 13.0 — the only two runtime
  dependencies; both are pulled in automatically by `pip`.
- **`openssl`** (or any CSPRNG) on the operator host to mint the PSK.

> [!IMPORTANT]
> EmeraldEye runs **no certificate authority**. Trust is bootstrapped from
> a pre-shared key and then pinned on first contact (TOFU). Protect the PSK
> file like any other secret — `chmod 600` it — and rotate with the
> multi-PSK flow rather than a flag day. Private keys and all operator
> state are written `0600` in a `0700` directory.

> [!WARNING]
> The knock channel (port **31415**) is plaintext and carries
> unauthenticated agent metadata before the handshake. EmeraldEye caps and
> sanitizes that input, but do not expose the operator ports to the open
> internet without a network-level control in front of them. See the
> [threat model][security] for exactly what EmeraldEye does and does not
> defend against.

# Install

EmeraldEye is distributed as source — install it from a clone. Either set
up the package and its two runtime dependencies, or, for development, pull
in the dev extras and run the test suite:

``` sh
git clone https://github.com/volts-inventory/EmeraldEye
cd EmeraldEye
pip install -e .          # runtime only
pip install -e ".[dev]"   # plus pytest, for development
pytest
```

The install puts two entry points on your `PATH`:

+ `emeraldeye-server` runs on the operator host. It listens on **31415**
  for plaintext check-ins/heartbeats and **31416** for the mutual-TLS
  shell channel, and drops you into the operator REPL.
+ `emeraldeye-agent` runs on each managed host. It checks in, exchanges
  certs under the PSK, pins the server's fingerprint, and heartbeats until
  the operator opens a session.
+ `emeraldeye-server --script FILE` (or `-c "VERB"`) runs REPL verbs
  non-interactively — for cron-driven fanout — instead of opening the
  console.
+ `emeraldeye-server --replay <session-id>` plays a recorded shell session
  back from disk with realistic timing.

# Usage

### 1. Generate a PSK and start the server

``` sh
mkdir -p ~/.emeraldeye
openssl rand -base64 32 > ~/.emeraldeye/psk.txt
chmod 600 ~/.emeraldeye/psk.txt

emeraldeye-server \
    --host 0.0.0.0 \
    --cert-dir ~/.emeraldeye \
    --psk-file ~/.emeraldeye/psk.txt
```

### 2. Start an agent on each managed host

``` sh
emeraldeye-agent \
    --host operator.example.com \
    --psk "$(cat /etc/emeraldeye/psk)" \
    --cert-dir /var/lib/emeraldeye
```

The agent checks in, exchanges certs under the PSK, and pins the server's
fingerprint. Restart and rotation behaviour lives in the
[operations guide][operations].

### 3. Drive the fleet from the REPL

Selectors are: integer index (from the last `ls`), agent-id prefix (≥ 4
hex chars), hostname, `@tag`, or `all`. Type `help` for the full verb
list.

```
emeraldeye> ls
emeraldeye> tag 0 prod web us-east
emeraldeye> tag 1 prod web us-west
emeraldeye> run @prod uptime
emeraldeye> run --diff @prod uname -r            # group identical outputs
emeraldeye> run --parallel 4 --confirm @prod systemctl restart nginx
emeraldeye> run @web -- grep -c ServerName /etc/nginx/nginx.conf  # everything after -- is verbatim
emeraldeye> shell 0
emeraldeye> upload @web ./nginx.conf /etc/nginx/nginx.conf        # sha256-verified
emeraldeye> health @prod                         # uptime / load / free disk
emeraldeye> lock 0 draining for hardware swap    # quarantine: skipped by run/shell
emeraldeye> note 0 flaky NIC; talk to ops first
emeraldeye> lookup web                           # reverse-selector: who matches?
emeraldeye> snapshot before-upgrade @prod        # capture kernel/os/boot_id
emeraldeye> snapshot-diff before-upgrade @prod   # what changed since?
emeraldeye> audit --event exec,upload --grep nginx
emeraldeye> audit --verify                        # check the hash chain
emeraldeye> sessions; replay <session-id>         # play back a recorded shell
emeraldeye> playbook --dry-run rolling-restart --var svc=nginx
emeraldeye> playbook rolling-restart --var svc=nginx
emeraldeye> ls -j | jq                            # JSON output for automation
```

# State on disk

Everything either side writes lives under `--cert-dir`. Security-sensitive
files are created `0600` and directories `0700`.

On the operator host, after a few agents have checked in:

```
~/.emeraldeye/
├── server.crt, server.key   server's self-signed TLS material (key 0600)
├── client-<ip>-<port>.crt   per-agent pinned cert (TLS trust anchor)
├── known_agents.json        TOFU pin store (server-side)
├── agent_tags.json          operator labels for selectors
├── agent_locks.json         quarantine state: who is locked, and why
├── agent_notes.json         free-form per-agent operator notes
├── aliases.json             operator-defined REPL verb shortcuts
├── audit.log                JSON-lines audit log, hash-chained (0600)
├── audit.log.1              previous log after --audit-max-bytes rotation
├── sessions/<id>.log        per-session shell recordings as JSONL (dir 0700)
├── snapshots/<name>.json    saved fleet-state baselines for snapshot-diff
├── playbooks/<name>.eye     parameterized REPL recipes
└── psk.txt                  one or more PSKs, one per line
```

On the agent host:

```
/var/lib/emeraldeye/
├── client.crt, client.key   agent's self-signed TLS material (key 0600)
├── agent_id                 stable UUID (created on first run)
└── known_server.json        TOFU pin of the operator's cert
```

# Getting help

- Read the [architecture notes][architecture] for the wire format, the
  threading model, and the on-disk layout.
- Read the [operations guide][operations] for restarts, PSK rotation, and
  routine care.
- Read the [threat model][security] for what EmeraldEye defends against —
  and what it deliberately does not.
- Skim the [changelog] to see what landed in each release.
- Found a bug or have an idea? Open an issue on the [issue tracker].

> [!IMPORTANT]
> Security issues should be reported **privately**, not on the public
> issue tracker. See [Reporting an issue][security-reporting] for the
> disclosure process.

# Authorized use & disclaimer

> [!CAUTION]
> EmeraldEye is a remote-administration tool. It opens interactive shells,
> executes arbitrary commands, and transfers files across a fleet of hosts.
> Use it **only** on systems you own or are explicitly authorized in
> writing to administer.

Usage of EmeraldEye for connecting to or acting on systems without prior
mutual consent is illegal. It is the end user's responsibility to obey all
applicable local, state, national, and international laws, and to obtain any
authorization required before operating against a host. The authors and
contributors assume no liability and are not responsible for any misuse or
damage caused by this program.

EmeraldEye is provided "as is", without warranty of any kind, express or
implied, including but not limited to the warranties of merchantability,
fitness for a particular purpose, and non-infringement. In no event shall
the authors or contributors be liable for any claim, damages, or other
liability arising from, out of, or in connection with the software or its
use. See the [License](#license) for the full terms.

# License

EmeraldEye is released under the **MIT License** — see [`LICENSE`][license]
for the full text. As reflected there, the software is provided "as is",
without warranty and without liability.

# Contribute

[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg?style=flat-square)](CONTRIBUTING.md)

Patches, bug reports, and ideas are welcome. EmeraldEye is small on
purpose; please help keep it that way. See [`CONTRIBUTING.md`][contribute]
for local setup, code style, and test conventions — adding a new TLS
sub-protocol, for instance, is one method per side plus codec and loopback
tests.


[architecture]: docs/ARCHITECTURE.md
[security]: docs/SECURITY.md
[security-reporting]: docs/SECURITY.md#reporting-an-issue
[operations]: docs/OPERATIONS.md
[contribute]: CONTRIBUTING.md
[changelog]: CHANGELOG.md
[license]: LICENSE
[issue tracker]: https://github.com/volts-inventory/EmeraldEye/issues
[cryptography]: https://cryptography.io/
[rich]: https://github.com/Textualize/rich
[ansible]: https://www.ansible.com/
[saltstack]: https://saltproject.io/
[tailscale]: https://tailscale.com/
