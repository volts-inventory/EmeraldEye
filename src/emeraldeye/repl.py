"""Operator REPL.

A line-based command shell sitting in front of an
:class:`emeraldeye.server.EmeraldEyeServer`. Each line is a single
verb plus arguments. A "selector" is either:

* an integer index into the most recent ``ls`` output,
* an agent_id prefix of >= 4 hex characters,
* a hostname (case-insensitive),
* ``@tag`` -- every agent carrying that tag, or
* ``all`` -- every connected agent.

Verbs:

    ls, list [-j] [--all]      list connected agents (--all: include pinned-but-offline)
    info [-j] SEL              metadata + tags for one or more agents
    tag SEL TAG [TAG ...]      attach tags
    untag SEL TAG [TAG ...]    detach tags
    tags [-j]                  summary of all known tags
    shell SEL                  interactive bash on one agent
    run [-j] [--diff] [--parallel N] [--confirm] [--yes] [--force] SEL CMD ...
                               fan-out exec across all matches (-j: JSON,
                               --parallel bounds concurrency, --confirm/--yes
                               gates dangerous-pattern commands)
    upload SEL LOCAL REMOTE    push file to all matches
    download SEL REMOTE LOCAL  pull file from all matches
    forget SEL                 drop the TOFU pin for a connected agent
    forget-pin PREFIX ...      drop a TOFU pin by id-prefix (works while offline)
    lock SEL [REASON ...]      quarantine: refuse run/shell/upload/download without --force
    unlock SEL                 remove the quarantine on matched agents
    locks [-j]                 list quarantined agents and the reason given
    note SEL TEXT ...          attach a free-form operator note to one agent
    unnote SEL                 clear the operator note on matched agents
    notes [-j]                 list all attached notes (shown in info too)
    lookup TEXT                reverse-lookup a selector fragment across hosts/ids/tags
    prune [-n|--dry-run]       remove agents that have gone silent (past stale window)
    ping SEL                   measure round-trip exec latency
    health [SEL] [-j]          fleet uptime / load / free disk via one probe
    status [-j]                fleet summary: counts by platform and tag (-j: JSON)
    watch [N]                  refresh ls every N seconds (default 5; Ctrl-C to stop)
    history [N]                show the last N entered commands (default 20)
    audit [N] [-j] [--event E[,E...]] [--agent A[,A...]] [--since DUR] [--grep TEXT] [-f]
                               search/tail the JSON-lines audit log
    audit --verify [-j]        re-derive the audit-log hash chain and report breaks
    replay SESSION_ID [--speed N] [--with-typed] [--max-gap S]
                               play back a recorded shell session with realistic timing
    sessions [N]               list the most recent recorded shell sessions
    snapshot NAME [SEL]        capture kernel/os/boot_id/etc. across SEL into NAME
    snapshot-diff NAME [SEL]   re-probe SEL and diff against the saved NAME snapshot
    snapshots                  list saved snapshots
    playbook [--dry-run] NAME [--var K=V ...]
                               run a parameterized REPL recipe from playbooks/
                               (--dry-run prints expanded verbs without executing)
    playbooks                  list saved playbooks
    alias [NAME [EXP ...]]     list/define a verb alias persisted to disk
    unalias NAME ...           remove one or more aliases
    help, ?                    print this list
    quit, exit, q              leave the REPL

If you can ``readline``, command history and editing work for free.

Selector resolution order is fixed: ``all`` -> ``@tag`` -> integer
index -> id-prefix -> hostname. A literal hostname of ``all`` or one
that looks like an integer is therefore unreachable; reach for
``info`` then ``shell <id-prefix>`` if you ever hit that case.
"""

from __future__ import annotations

import datetime as _dt
import json
import logging
import os
import shlex
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from rich.console import Console
from rich.table import Table

from emeraldeye import __version__ as _SERVER_VERSION
from emeraldeye import channel as ch
from emeraldeye.aliases import AliasStore

console = Console()

log = logging.getLogger("emeraldeye.repl")

_HISTORY_FILE = os.path.expanduser("~/.emeraldeye_history")

try:  # readline is stdlib on Linux/macOS but absent on some minimal builds.
    import readline as _readline

    def _completer(text: str, state: int):
        verbs = list(_DISPATCH.keys())
        matches = [v for v in verbs if v.startswith(text)]
        return matches[state] if state < len(matches) else None

    _readline.set_completer(_completer)
    _readline.parse_and_bind("tab: complete")
    try:
        # Ensure the history file exists at 0600 before any write, so the
        # later write_history_file preserves the restrictive mode (and there
        # is no world-readable creation window).
        os.close(os.open(_HISTORY_FILE, os.O_CREAT | os.O_WRONLY, 0o600))
        os.chmod(_HISTORY_FILE, 0o600)
    except OSError:
        pass
    try:
        _readline.read_history_file(_HISTORY_FILE)
    except (FileNotFoundError, OSError):
        pass
    _readline.set_history_length(1000)
except ImportError:  # pragma: no cover
    _readline = None  # type: ignore[assignment]


def select_agents(server, raw_selector, last_listing):
    """Resolve a selector string into a list of (addy, state) tuples.

    Returns the list (possibly empty) and never raises on a bad
    selector -- the caller decides how to surface "no matches".
    """
    selector = (raw_selector or "").strip()
    if not selector:
        return []
    with server.ping_lock:
        snapshot = list(server.ping_threads.items())
    if selector == "all":
        return snapshot
    if selector.startswith("@"):
        wanted = selector[1:]
        out = []
        for addy, state in snapshot:
            if wanted in server.tags.get(state.agent_id):
                out.append((addy, state))
        return out
    # Numeric index into the last 'ls' output.
    if selector.isdigit() and last_listing:
        idx = int(selector)
        if 0 <= idx < len(last_listing):
            target_addy = last_listing[idx]
            for addy, state in snapshot:
                if addy == target_addy:
                    return [(addy, state)]
        return []
    # Try agent_id prefix (>=4 hex chars).
    if len(selector) >= 4:
        out = [
            (addy, state)
            for addy, state in snapshot
            if state.agent_id and state.agent_id.startswith(selector)
        ]
        if out:
            return out
    # Hostname match (case-insensitive, exact).
    needle = selector.lower()
    return [
        (addy, state)
        for addy, state in snapshot
        if state.hostname.lower() == needle
    ]


_HISTORY_LIMIT = 200


class OperatorREPL:
    """Stateful loop. Owns the ``last_listing`` cache used by index selectors."""

    def __init__(self, server) -> None:
        self.server = server
        self.last_listing = []  # list[addy] in display order
        self.history: list[str] = []
        self.aliases = AliasStore(
            os.path.join(getattr(server, "cert_dir", "."), "aliases.json")
        )

    def run(self) -> None:
        print("EmeraldEye operator console.  Type 'help' for commands, 'quit' to leave.")
        try:
            self._repl_loop()
        finally:
            if _readline is not None:
                try:
                    _readline.write_history_file(_HISTORY_FILE)
                    # Command history can contain selectors, remote commands,
                    # and inline secrets — restrict to the operator's user.
                    os.chmod(_HISTORY_FILE, 0o600)
                except OSError:
                    pass

    def execute(self, raw: str) -> bool:
        """Run one command line. Returns False if the user quit."""
        raw = raw.strip()
        if not raw or raw.startswith("#"):
            return True
        try:
            tokens = shlex.split(raw)
        except ValueError as exc:
            print(f"parse error: {exc}")
            return True
        verb, args = tokens[0].lower(), tokens[1:]
        if verb in {"quit", "exit", "q"}:
            return False
        # Alias expansion happens after history recording so the user can
        # see exactly what they typed, but before dispatch so aliases can
        # chain to real verbs.
        self._record_history(raw)
        # Only expand aliases for non-built-in verbs, so a hand-edited or
        # stale aliases.json can never shadow a real verb (run/shell/...).
        # The creation-time guard in _cmd_alias is not enough on its own
        # because it doesn't cover aliases already on disk.
        if verb not in _DISPATCH:
            expanded = self.aliases.expand(verb)
            if expanded is not None:
                # A hand-edited aliases.json can hold a malformed expansion
                # (unbalanced quotes, or empty). Don't let that crash the
                # REPL on dispatch — report and ignore it.
                try:
                    expanded_tokens = shlex.split(expanded)
                except ValueError:
                    expanded_tokens = []
                if not expanded_tokens:
                    print(f"alias {verb!r} has an invalid expansion; ignoring")
                    return True
                verb, args = expanded_tokens[0].lower(), expanded_tokens[1:] + args
        handler = _DISPATCH.get(verb)
        if handler is None:
            print(f"unknown command {verb!r}; type 'help' for a list")
            return True
        try:
            handler(self, args)
        except ValueError as exc:
            print(f"error: {exc}")
        except Exception:
            log.exception("Command %r raised", verb)
            print("(command raised; see log)")
        return True

    def _record_history(self, raw: str) -> None:
        self.history.append(raw)
        if len(self.history) > _HISTORY_LIMIT:
            del self.history[: len(self.history) - _HISTORY_LIMIT]

    def _repl_loop(self) -> None:
        while True:
            try:
                raw = input("emeraldeye> ")
            except (EOFError, KeyboardInterrupt):
                print()
                return
            if not self.execute(raw):
                return

    # -- output helpers ----------------------------------------------------

    def _refresh_listing(self):
        with self.server.ping_lock:
            snapshot = list(self.server.ping_threads.items())
        self.last_listing = [addy for addy, _ in snapshot]
        return snapshot


# ---------------------------------------------------------------------------
# Command handlers
# ---------------------------------------------------------------------------


def _format_ts(ts):
    try:
        return _dt.datetime.fromtimestamp(float(ts), tz=_dt.timezone.utc).isoformat()
    except (TypeError, ValueError):
        return str(ts)


def _cmd_help(repl, args):
    print(__doc__)


def _pop_json_flag(args):
    """Strip ``-j`` / ``--json`` from ``args`` in-place; return True if found."""
    out = []
    found = False
    for tok in args:
        if tok in ("-j", "--json"):
            found = True
        else:
            out.append(tok)
    args[:] = out
    return found


def _pop_flag(args, *names):
    """Strip any flag in ``names`` from ``args`` in-place; return True if found."""
    out, found = [], False
    for tok in args:
        if tok in names:
            found = True
        else:
            out.append(tok)
    args[:] = out
    return found


def _cmd_list(repl, args):
    as_json = _pop_json_flag(args)
    show_all = _pop_flag(args, "-a", "--all")
    snapshot = repl._refresh_listing()
    extra = []
    if show_all:
        # Pinned-but-disconnected hosts come from the TOFU store. The
        # operator should be able to see "is dead-host still trusted?"
        # without waiting for it to come back online.
        connected_ids = {state.agent_id for _, state in snapshot if state.agent_id}
        for agent_id, entry in sorted(repl.server.known_agents.all().items()):
            if agent_id in connected_ids:
                continue
            extra.append((agent_id, entry))
    if as_json:
        rows = []
        for addy, state in snapshot:
            tags = repl.server.tags.get(state.agent_id)
            rows.append({
                "addy": list(addy),
                "agent_id": state.agent_id,
                "hostname": state.hostname,
                "platform": state.metadata.get("platform", ""),
                "user": state.metadata.get("user", ""),
                "agent_version": state.metadata.get("agent_version", ""),
                "connected_at": state.connected_at,
                "last_knock": state.last_knock,
                "stale": state.is_stale,
                "tags": tags,
                "connected": True,
                "locked": _is_locked(repl.server, state.agent_id),
            })
        for agent_id, entry in extra:
            rows.append({
                "addy": None,
                "agent_id": agent_id,
                "hostname": entry.get("hostname", ""),
                "platform": "",
                "user": "",
                "agent_version": "",
                "connected_at": None,
                "last_knock": entry.get("last_seen"),
                "stale": True,
                "tags": repl.server.tags.get(agent_id),
                "connected": False,
            })
        print(json.dumps(rows, sort_keys=True))
        return
    if not snapshot and not extra:
        console.print("[dim](no agents connected)[/dim]")
        return
    show_ver = any(
        s.metadata.get("agent_version", "") not in ("", _SERVER_VERSION)
        for _, s in snapshot
    )
    title = "All known agents" if show_all else "Connected Agents"
    table = Table(title=title, show_lines=True)
    table.add_column("#", style="bold cyan", width=4)
    table.add_column("Agent ID", style="green")
    table.add_column("Hostname", style="white")
    table.add_column("Platform", style="dim")
    table.add_column("User", style="yellow")
    table.add_column("Tags", style="magenta")
    table.add_column("Uptime", style="dim")
    table.add_column("Status", style="dim")
    if show_ver:
        table.add_column("Version", style="yellow")
    for index, (addy, state) in enumerate(snapshot):
        age = int(time.time() - state.connected_at)
        h, rem = divmod(age, 3600)
        m, s = divmod(rem, 60)
        uptime = f"{h:02d}:{m:02d}:{s:02d}"
        short_id = (state.agent_id[:8] + "...") if state.agent_id else "?"
        tags = repl.server.tags.get(state.agent_id)
        if state.is_stale:
            status = "[red][offline][/red]"
        elif _is_locked(repl.server, state.agent_id):
            status = "[yellow][locked][/yellow]"
        else:
            status = "[green]ok[/green]"
        row = [
            str(index),
            short_id,
            state.hostname or addy[0],
            state.metadata.get("platform", "?"),
            state.metadata.get("user", "?"),
            " ".join(f"@{t}" for t in tags) if tags else "",
            uptime,
            status,
        ]
        if show_ver:
            agent_ver = state.metadata.get("agent_version", "")
            row.append(f"[yellow]{agent_ver}[/yellow]" if agent_ver != _SERVER_VERSION else agent_ver)
        table.add_row(*row)
    # Offline-but-pinned hosts are flagged separately and contribute no
    # index (selectors by index always refer to live agents).
    for agent_id, entry in extra:
        last_seen = entry.get("last_seen")
        when = _format_ts(last_seen) if last_seen else "?"
        short_id = (agent_id[:8] + "...") if agent_id else "?"
        tags = repl.server.tags.get(agent_id)
        row = [
            "-",
            short_id,
            entry.get("hostname") or "?",
            "",
            "",
            " ".join(f"@{t}" for t in tags) if tags else "",
            when,
            "[red][pinned/disconnected][/red]",
        ]
        if show_ver:
            row.append("")
        table.add_row(*row)
    console.print(table)


def _cmd_info(repl, args):
    as_json = _pop_json_flag(args)
    if not args:
        print("usage: info [-j] SEL")
        return
    targets = select_agents(repl.server, args[0], repl.last_listing)
    if not targets:
        if as_json:
            print(json.dumps([]))
        else:
            print("no match")
        return
    if as_json:
        rows = []
        for addy, state in targets:
            pin = repl.server.known_agents.get(state.agent_id) or {}
            lock = _lock_entry(repl.server, state.agent_id)
            note = _note_entry(repl.server, state.agent_id)
            rows.append({
                "addy": list(addy),
                "agent_id": state.agent_id,
                "hostname": state.hostname,
                "metadata": dict(state.metadata),
                "tags": repl.server.tags.get(state.agent_id),
                "pin": pin,
                "lock": lock,
                "note": note,
            })
        print(json.dumps(rows, sort_keys=True))
        return
    for addy, state in targets:
        tags = repl.server.tags.get(state.agent_id)
        print(f"agent_id    : {state.agent_id or '(none)'}")
        print(f"hostname    : {state.hostname or '(unknown)'}")
        print(f"address     : {addy[0]}:{addy[1]}")
        for key in ("platform", "machine", "user", "agent_version"):
            if key in state.metadata:
                print(f"{key:<12}: {state.metadata[key]}")
        if tags:
            print(f"tags        : {' '.join(tags)}")
        lock = _lock_entry(repl.server, state.agent_id)
        if lock:
            reason = lock.get("reason") or "(no reason)"
            when = _format_ts(lock.get("locked_at", 0))
            print(f"lock        : {reason} (since {when})")
        note = _note_entry(repl.server, state.agent_id)
        if note:
            text = note.get("text", "")
            when = _format_ts(note.get("updated_at", 0))
            print(f"note        : {text}  ({when})")
        pin = repl.server.known_agents.get(state.agent_id)
        if pin:
            print(f"pin sha256  : {pin.get('fingerprint', '?')[:32]}...")
            for label, key in (("pin first  ", "first_seen"), ("pin last   ", "last_seen")):
                ts = pin.get(key)
                if ts:
                    print(f"{label} : {_format_ts(ts)}")
        print()


def _cmd_tag(repl, args):
    if len(args) < 2:
        print("usage: tag SEL TAG [TAG ...]")
        return
    targets = select_agents(repl.server, args[0], repl.last_listing)
    if not targets:
        print("no match")
        return
    for _, state in targets:
        if not state.agent_id:
            print(f"skip {state.hostname}: no agent_id")
            continue
        tags = repl.server.tags.add(state.agent_id, args[1:])
        print(f"{state.hostname or state.agent_id}: {' '.join(tags) if tags else '(none)'}")


def _cmd_untag(repl, args):
    if len(args) < 2:
        print("usage: untag SEL TAG [TAG ...]")
        return
    targets = select_agents(repl.server, args[0], repl.last_listing)
    if not targets:
        print("no match")
        return
    for _, state in targets:
        if not state.agent_id:
            continue
        tags = repl.server.tags.remove(state.agent_id, args[1:])
        print(f"{state.hostname or state.agent_id}: {' '.join(tags) if tags else '(none)'}")


def _cmd_tags(repl, args):
    as_json = _pop_json_flag(args)
    table = repl.server.tags.by_tag()
    if as_json:
        print(json.dumps(table, sort_keys=True))
        return
    if not table:
        print("(no tags assigned)")
        return
    for tag in sorted(table):
        agents = table[tag]
        print(f"  @{tag}  ({len(agents)} agent{'s' if len(agents) != 1 else ''})")
        for agent_id in agents:
            print(f"      {agent_id}")


def _cmd_shell(repl, args):
    force = _pop_flag(args, "--force")
    if not args:
        print("usage: shell [--force] SEL")
        return
    targets = select_agents(repl.server, args[0], repl.last_listing)
    targets = _drop_locked(repl, targets, force=force, verb="shell")
    if len(targets) != 1:
        print(f"shell needs exactly one agent, got {len(targets)}")
        return
    addy, state = targets[0]
    try:
        repl.server.session(addy, mode=ch.MODE_SHELL, agent_id=state.agent_id)
    except RuntimeError as exc:
        print(f"could not open shell: {exc}")


def _cmd_run(repl, args):
    from emeraldeye.danger import detect as _detect_danger
    # A literal "--" ends REPL flag parsing: everything after it is the
    # remote command verbatim, so flags meant for the command (e.g. a remote
    # `grep -j`) aren't swallowed and reinterpreted as REPL flags.
    if "--" in args:
        sep = args.index("--")
        flag_args = args[:sep]
        trailing_cmd = args[sep + 1:]
    else:
        flag_args = args
        trailing_cmd = []
    as_json = _pop_json_flag(flag_args)
    diff_mode = _pop_flag(flag_args, "--diff", "-d")
    force = _pop_flag(flag_args, "--force")
    confirm = _pop_flag(flag_args, "--confirm")
    yes = _pop_flag(flag_args, "--yes", "-y")
    parallel_raw = _pop_value_flag(flag_args, "--parallel") or _pop_value_flag(flag_args, "-p")
    # Need a selector plus a command (from before and/or after "--").
    if not flag_args or (len(flag_args) < 2 and not trailing_cmd):
        print("usage: run [-j] [--diff] [--force] [--confirm] [--yes] "
              "[--parallel N] SEL CMD ...  (use '--' before a CMD that has flags)")
        return
    try:
        parallel = max(1, int(parallel_raw)) if parallel_raw else 16
    except ValueError:
        print(f"run: --parallel needs an integer, got {parallel_raw!r}")
        return
    selector = flag_args[0]
    cmd_tokens = flag_args[1:] + trailing_cmd
    cmd = " ".join(cmd_tokens)
    targets = select_agents(repl.server, selector, repl.last_listing)
    targets = _drop_locked(repl, targets, force=force, verb="run")
    if not targets:
        print("no match")
        return
    # Danger detection runs before dispatch (we've already returned on an
    # empty target set above); --confirm forces operator acknowledgement even
    # when no pattern matched, and --yes short-circuits the prompt.
    danger = _detect_danger(cmd)
    if danger:
        for label in danger:
            console.print(f"[red]run: dangerous pattern detected — {label}[/red]")
    if (danger or confirm) and not yes:
        if not _interactive_confirm(cmd, len(targets)):
            print("run: aborted")
            return
    if not as_json:
        print(f"running on {len(targets)} agent(s): {cmd}")
    results = _fanout(
        targets,
        lambda addy, state: _exec_one(repl.server, addy, state, cmd),
        max_workers=min(parallel, len(targets)),
    )
    if diff_mode:
        _render_run_diff(cmd, results, as_json=as_json)
        return
    if as_json:
        rows = []
        for label, result in results:
            if isinstance(result, Exception):
                rows.append({"host": label, "error": str(result)})
                continue
            rows.append({
                "host": label,
                "exit": result["exit"],
                "duration_ms": result["duration_ms"],
                "timed_out": result["timed_out"],
                "stdout": result.get("stdout", b"").decode(errors="replace"),
                "stderr": result.get("stderr", b"").decode(errors="replace"),
            })
        print(json.dumps(rows, sort_keys=True))
        return
    table = Table(show_lines=True)
    table.add_column("Hostname", style="white")
    table.add_column("Exit", justify="right", width=5)
    table.add_column("ms", justify="right", width=7)
    table.add_column("Output")
    for label, result in results:
        if isinstance(result, Exception):
            table.add_row(label, "-", "-", f"[red]ERROR: {result}[/red]")
            continue
        if result.get("timed_out"):
            exit_cell = "[yellow]TIMEOUT[/yellow]"
        elif result["exit"] == 0:
            exit_cell = f"[green]{result['exit']}[/green]"
        else:
            exit_cell = f"[red]{result['exit']}[/red]"
        ms_cell = str(result["duration_ms"])
        out = result.get("stdout", b"").decode(errors="replace").strip()
        err = result.get("stderr", b"").decode(errors="replace").strip()
        snippet = out or err
        # Keep the table tidy: one line per agent; truncate at 120 chars.
        first_line = snippet.split("\n")[0][:120] if snippet else ""
        has_more = len(snippet.split("\n")) > 1 or len(snippet) > 120
        if has_more:
            first_line += " [dim]…[/dim]"
        table.add_row(label, exit_cell, ms_cell, first_line)
    console.print(table)
    # Full output printed below the table for agents with multi-line results.
    for label, result in results:
        if isinstance(result, Exception):
            continue
        out = result.get("stdout", b"").decode(errors="replace")
        err = result.get("stderr", b"").decode(errors="replace")
        if out.count("\n") > 1 or err.count("\n") > 1:
            console.rule(f"[dim]{label}[/dim]")
            if out:
                sys.stdout.write(out)
                if not out.endswith("\n"):
                    print()
            if err:
                sys.stderr.write(err)
                if not err.endswith("\n"):
                    print()


def _render_run_diff(cmd, results, *, as_json):
    """Group identical outputs across hosts and render the consensus view.

    The win condition: when 90 of 100 hosts return the same kernel
    version and 10 return something else, the operator only needs to
    eyeball *two* output blocks to know what to investigate. The
    grouping key is (exit_code, stdout, stderr) so a host that emits
    the same text with a non-zero status is still a different group.
    """
    from collections import defaultdict
    groups: dict = defaultdict(list)
    errors = []
    for label, result in results:
        if isinstance(result, Exception):
            errors.append((label, str(result)))
            continue
        key = (
            result.get("exit"),
            bool(result.get("timed_out")),
            result.get("stdout", b"").decode(errors="replace"),
            result.get("stderr", b"").decode(errors="replace"),
        )
        groups[key].append(label)
    sorted_groups = sorted(
        ((key, sorted(hosts)) for key, hosts in groups.items()),
        key=lambda kv: -len(kv[1]),
    )
    if as_json:
        rows = []
        for (exit_code, timed_out, stdout, stderr), hosts in sorted_groups:
            rows.append({
                "hosts": hosts,
                "count": len(hosts),
                "exit": exit_code,
                "timed_out": timed_out,
                "stdout": stdout,
                "stderr": stderr,
            })
        if errors:
            rows.append({"errors": [
                {"host": h, "error": e} for h, e in sorted(errors)
            ]})
        print(json.dumps(rows, sort_keys=True))
        return
    console.rule(f"[dim]diff: {cmd}[/dim]")
    if not sorted_groups and not errors:
        print("(no results)")
        return
    for idx, ((exit_code, timed_out, stdout, stderr), hosts) in enumerate(sorted_groups):
        majority = idx == 0 and len(sorted_groups) > 1
        marker = "[green]MAJORITY[/green]" if majority else ("[yellow]divergent[/yellow]" if len(sorted_groups) > 1 else "[green]consensus[/green]")
        status = "TIMEOUT" if timed_out else f"exit={exit_code}"
        console.rule(f"{marker}  {len(hosts)} host(s)  {status}")
        console.print("[dim]hosts:[/dim] " + ", ".join(hosts))
        body = stdout or stderr or "(empty)"
        # Truncate at 40 lines so a noisy command does not flood the table.
        lines = body.split("\n")
        if len(lines) > 40:
            body = "\n".join(lines[:40]) + f"\n... ({len(lines) - 40} more lines)"
        sys.stdout.write(body)
        if not body.endswith("\n"):
            print()
    if errors:
        console.rule("[red]errors[/red]")
        for label, msg in errors:
            console.print(f"  {label}: [red]{msg}[/red]")


def _cmd_upload(repl, args):
    force = _pop_flag(args, "--force")
    if len(args) != 3:
        print("usage: upload [--force] SEL LOCAL REMOTE")
        return
    selector, local, remote = args
    if not os.path.exists(local):
        print(f"local file not found: {local}")
        return
    targets = select_agents(repl.server, selector, repl.last_listing)
    targets = _drop_locked(repl, targets, force=force, verb="upload")
    if not targets:
        print("no match")
        return
    results = _fanout(
        targets,
        lambda addy, state: _upload_one(repl.server, addy, state, local, remote),
        max_workers=min(8, len(targets)),
    )
    for label, result in results:
        if isinstance(result, Exception):
            print(f"--- {label}: ERROR {result}")
            continue
        if result.get("ok"):
            print(f"--- {label}: ok ({result.get('bytes', 0)} bytes)")
        else:
            print(f"--- {label}: FAIL {result.get('error')}")


def _cmd_download(repl, args):
    force = _pop_flag(args, "--force")
    if len(args) != 3:
        print("usage: download [--force] SEL REMOTE LOCAL_BASE")
        return
    selector, remote, local_base = args
    targets = select_agents(repl.server, selector, repl.last_listing)
    targets = _drop_locked(repl, targets, force=force, verb="download")
    if not targets:
        print("no match")
        return

    def go(addy, state):
        # Per-agent suffix prevents N agents from clobbering each other.
        suffix = state.agent_id[:8] if state.agent_id else f"{addy[0]}_{addy[1]}"
        local = f"{local_base}.{suffix}"
        return _download_one(repl.server, addy, state, remote, local), local

    results = _fanout(targets, go, max_workers=min(8, len(targets)))
    for label, payload in results:
        if isinstance(payload, Exception):
            print(f"--- {label}: ERROR {payload}")
            continue
        result, local = payload
        if result.get("ok"):
            print(f"--- {label}: ok -> {local} ({result.get('bytes', 0)} bytes)")
        else:
            print(f"--- {label}: FAIL {result.get('error')}")


def _cmd_ping(repl, args):
    if not args:
        print("usage: ping SEL")
        return
    targets = select_agents(repl.server, args[0], repl.last_listing)
    if not targets:
        print("no match")
        return
    results = _fanout(
        targets,
        lambda addy, state: _exec_one(repl.server, addy, state, "true"),
        max_workers=min(16, len(targets)),
    )
    table = Table(title="Ping", show_lines=True)
    table.add_column("Hostname", style="white")
    table.add_column("RTT (ms)", justify="right", style="cyan")
    table.add_column("Status")
    for label, result in results:
        if isinstance(result, Exception):
            table.add_row(label, "-", f"[red]ERROR: {result}[/red]")
        elif result.get("timed_out"):
            table.add_row(label, "-", "[yellow]TIMEOUT[/yellow]")
        else:
            table.add_row(label, str(result["duration_ms"]), "[green]ok[/green]")
    console.print(table)


HEALTH_PROBE_CMD = (
    "printf 'UP %s\\nLD %s\\nDF %s\\n' "
    "\"$(awk '{print int($1)}' /proc/uptime)\" "
    "\"$(awk '{printf \"%s %s %s\", $1, $2, $3}' /proc/loadavg)\" "
    "\"$(df -BM --output=avail / | tail -1 | tr -dc '0-9')\""
)


def _parse_health_output(text: str) -> dict:
    """Parse the three-line response from :data:`HEALTH_PROBE_CMD`."""
    out: dict = {}
    for line in text.splitlines():
        if line.startswith("UP "):
            try:
                out["uptime_s"] = int(line[3:].strip())
            except ValueError:
                pass
        elif line.startswith("LD "):
            parts = line[3:].split()
            if len(parts) == 3:
                try:
                    out["load"] = tuple(float(p) for p in parts)
                except ValueError:
                    pass
        elif line.startswith("DF "):
            try:
                out["root_free_mb"] = int(line[3:].strip())
            except ValueError:
                pass
    return out


def _fmt_uptime(seconds: int) -> str:
    d, rem = divmod(int(seconds), 86400)
    h, rem = divmod(rem, 3600)
    m, _ = divmod(rem, 60)
    if d:
        return f"{d}d{h:02d}h"
    return f"{h:02d}h{m:02d}m"


def _cmd_health(repl, args):
    """Fan out one probe-shell across matching agents; render uptime / load / free."""
    as_json = _pop_json_flag(args)
    selector = args[0] if args else "all"
    targets = select_agents(repl.server, selector, repl.last_listing)
    if not targets:
        print("no match")
        return
    results = _fanout(
        targets,
        lambda addy, state: _exec_one(repl.server, addy, state, HEALTH_PROBE_CMD),
        max_workers=min(16, len(targets)),
    )
    parsed = []
    for label, result in results:
        if isinstance(result, Exception):
            parsed.append((label, {"error": str(result)}))
            continue
        if result.get("timed_out") or result["exit"] != 0:
            err = result.get("stderr", b"").decode(errors="replace").strip() or "exit %d" % result["exit"]
            parsed.append((label, {"error": err}))
            continue
        info = _parse_health_output(result.get("stdout", b"").decode(errors="replace"))
        info["duration_ms"] = result["duration_ms"]
        parsed.append((label, info))
    if as_json:
        print(json.dumps(
            [{"label": label, **info} for label, info in parsed],
            sort_keys=True,
        ))
        return
    table = Table(title="Fleet health", show_lines=True)
    table.add_column("Host", style="white")
    table.add_column("Uptime", justify="right", style="cyan")
    table.add_column("Load 1/5/15", justify="right", style="yellow")
    table.add_column("Free / MB", justify="right", style="green")
    table.add_column("Notes", style="dim")
    for label, info in parsed:
        if "error" in info:
            table.add_row(label, "-", "-", "-", f"[red]{info['error']}[/red]")
            continue
        load = info.get("load")
        load_cell = "/".join(f"{x:.2f}" for x in load) if load else "-"
        uptime = info.get("uptime_s")
        uptime_cell = _fmt_uptime(uptime) if uptime is not None else "-"
        free = info.get("root_free_mb")
        free_cell = str(free) if free is not None else "-"
        table.add_row(label, uptime_cell, load_cell, free_cell, f"{info['duration_ms']} ms")
    console.print(table)


def _cmd_status(repl, args):
    from collections import Counter
    as_json = _pop_json_flag(args)
    with repl.server.ping_lock:
        snapshot = list(repl.server.ping_threads.items())
    total = len(snapshot)
    online = sum(1 for _, s in snapshot if not s.is_stale)
    offline = total - online
    platforms = dict(Counter(
        state.metadata.get("platform", "unknown") for _, state in snapshot
    ))
    tag_table = repl.server.tags.by_tag()
    if as_json:
        print(json.dumps({
            "total": total,
            "online": online,
            "offline": offline,
            "platforms": platforms,
            "tags": {tag: len(agents) for tag, agents in tag_table.items()},
        }, sort_keys=True))
        return
    console.print(f"[bold]Agents[/bold]  {total} total  •  [green]{online} online[/green]  •  [red]{offline} stale[/red]")
    if platforms:
        console.print("[bold]Platforms[/bold]")
        for plat in sorted(platforms):
            console.print(f"  {plat}: {platforms[plat]}")
    if tag_table:
        console.print("[bold]Tags[/bold]")
        for tag in sorted(tag_table):
            console.print(f"  @{tag}: {len(tag_table[tag])}")


def _cmd_watch(repl, args):
    try:
        interval = max(1, int(args[0])) if args else 5
    except ValueError:
        print("usage: watch [SECONDS]")
        return
    print(f"Watching agents every {interval}s — Ctrl-C to stop.")
    try:
        while True:
            print("\033[2J\033[H", end="", flush=True)
            _cmd_list(repl, [])
            time.sleep(interval)
    except KeyboardInterrupt:
        print()


def _cmd_prune(repl, args):
    """Remove agents that haven't knocked within the stale window.

    With ``--dry-run`` / ``-n`` the table is printed but nothing is
    removed -- useful for sanity-checking before a real prune in cron.
    """
    dry_run = _pop_flag(args, "-n", "--dry-run")
    with repl.server.ping_lock:
        stale = [
            (addy, state) for addy, state in repl.server.ping_threads.items()
            if state.is_stale
        ]
        if not dry_run:
            for addy, _ in stale:
                del repl.server.ping_threads[addy]
    if not stale:
        print("(no stale agents to prune)")
        return
    for addy, state in stale:
        label = state.hostname or state.agent_id or f"{addy[0]}:{addy[1]}"
        if dry_run:
            print(f"would prune {label}")
            continue
        # Signal the health thread to stop and let it close its own socket,
        # rather than closing the fd from this thread mid-recv/send.
        state.stop.set()
        print(f"pruned {label}")


def _cmd_forget(repl, args):
    if not args:
        print("usage: forget SEL")
        return
    targets = select_agents(repl.server, args[0], repl.last_listing)
    if not targets:
        print("no match")
        return
    for _, state in targets:
        if state.agent_id:
            repl.server.known_agents.forget(state.agent_id)
            repl.server.audit.record(
                "tofu_forget",
                agent_id=state.agent_id,
                hostname=state.hostname,
            )
            print(f"forgot pin for {state.hostname or state.agent_id}")


def _cmd_history(repl, args):
    """Print the last N entered commands (default 20)."""
    try:
        n = int(args[0]) if args else 20
    except ValueError:
        print("usage: history [N]")
        return
    n = max(1, n)
    items = repl.history[-n:]
    for i, line in enumerate(items, start=max(1, len(repl.history) - len(items) + 1)):
        print(f"{i:>4}  {line}")
    if not items:
        print("(history empty)")


def _cmd_alias(repl, args):
    """alias [NAME [EXPANSION ...]]

    Without args, list current aliases. With NAME only, print that
    alias. With NAME EXPANSION..., create/replace.
    """
    if not args:
        data = repl.aliases.all()
        if not data:
            print("(no aliases)")
            return
        for name in sorted(data):
            print(f"  {name} -> {data[name]}")
        return
    name = args[0]
    if len(args) == 1:
        value = repl.aliases.expand(name)
        if value is None:
            print(f"no such alias: {name}")
        else:
            print(f"{name} -> {value}")
        return
    expansion = " ".join(args[1:])
    if name in _DISPATCH:
        print(f"refusing to shadow built-in verb {name!r}")
        return
    repl.aliases.set(name, expansion)
    print(f"alias {name} -> {expansion}")


def _cmd_unalias(repl, args):
    if not args:
        print("usage: unalias NAME [NAME ...]")
        return
    for name in args:
        if repl.aliases.remove(name):
            print(f"removed alias {name}")
        else:
            print(f"no such alias: {name}")


def _interactive_confirm(cmd, n_targets):
    """Ask the operator to type 'yes' before fanning out. Returns bool.

    A non-tty (script mode, automation) is treated as a refusal — the
    operator must pass ``--yes`` explicitly to skip the prompt.
    """
    if not sys.stdin.isatty():
        return False
    prompt = (
        f"About to run on {n_targets} host(s): {cmd!r}\n"
        f"Type 'yes' to proceed: "
    )
    try:
        answer = input(prompt).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return answer == "yes"


def _lock_entry(server, agent_id):
    """Return the lock entry dict for ``agent_id`` or ``None``.

    Centralised so test stubs without a ``.locks`` attribute keep working.
    """
    locks = getattr(server, "locks", None)
    if locks is None or not agent_id:
        return None
    return locks.get(agent_id)


def _is_locked(server, agent_id) -> bool:
    locks = getattr(server, "locks", None)
    if locks is None or not agent_id:
        return False
    return locks.is_locked(agent_id)


def _note_entry(server, agent_id):
    """Return the note entry dict for ``agent_id`` or ``None``."""
    notes = getattr(server, "notes", None)
    if notes is None or not agent_id:
        return None
    return notes.get(agent_id)


def _drop_locked(repl, targets, *, force, verb):
    """Filter ``targets`` against the lock store. Print one line per skip.

    Returns the filtered list. With ``force=True`` the original list is
    returned unchanged; a notice is printed so the audit trail makes clear
    the operator overrode the lock.
    """
    if not targets:
        return targets
    if force:
        locked_labels = [
            _label_for(addy, state)
            for addy, state in targets
            if _is_locked(repl.server, state.agent_id)
        ]
        if locked_labels:
            console.print(
                f"[yellow]--force: targeting {len(locked_labels)} locked host(s): "
                + ", ".join(locked_labels) + "[/yellow]"
            )
        return targets
    kept, skipped = [], []
    for addy, state in targets:
        entry = _lock_entry(repl.server, state.agent_id)
        if entry is not None:
            reason = entry.get("reason") or "(no reason)"
            skipped.append((_label_for(addy, state), reason))
            continue
        kept.append((addy, state))
    for label, reason in skipped:
        console.print(
            f"[yellow]{verb}: skipping locked host {label}: {reason}[/yellow]"
        )
    return kept


def _split_commas(value):
    """Turn ``"a,b,c"`` into ``["a","b","c"]``; ``None`` stays ``None``."""
    if value is None:
        return None
    parts = [p.strip() for p in str(value).split(",") if p.strip()]
    if not parts:
        return None
    return parts[0] if len(parts) == 1 else parts


def _pop_value_flag(args, name):
    """Extract ``--name VALUE`` from ``args`` in-place; return value or None."""
    for i, tok in enumerate(args):
        if tok == name:
            if i + 1 < len(args):
                value = args[i + 1]
                del args[i:i + 2]
                return value
            # Flag given as the final token with no value: surface a usage
            # error rather than silently folding "--parallel" into the
            # remote command string.
            del args[i]
            raise ValueError(f"{name} requires a value")
        if tok.startswith(name + "="):
            value = tok[len(name) + 1:]
            del args[i]
            return value
    return None


def _cmd_audit(repl, args):
    """Search or tail the operator's JSON-lines audit log.

    ``audit [N]`` shows the last N records (default 20). Filters compose:

        audit 100 --event handshake_ok           only handshake_ok lines
        audit --event exec --grep nginx          all exec records mentioning nginx
        audit --agent a3f1c0de... --since 1h     one host, last hour
        audit --since 15m -f                     follow new entries indefinitely

    ``-j`` prints the filtered records as JSON. ``-f`` enables follow
    mode (Ctrl-C to stop). Filters apply to follow mode too.
    """
    from emeraldeye.audit import (
        filter_records, iter_audit_records, parse_since, verify_audit_chain,
    )

    as_json = _pop_json_flag(args)
    verify = _pop_flag(args, "--verify")
    follow = _pop_flag(args, "-f", "--follow")
    if verify:
        audit_path = getattr(repl.server.audit, "path", None)
        if not audit_path:
            print("audit: no audit log path configured")
            return
        n, breaks = verify_audit_chain(audit_path)
        if as_json:
            print(json.dumps({
                "records": n,
                "breaks": [{"line": ln, "reason": why} for ln, why in breaks],
            }, sort_keys=True))
            return
        if not breaks:
            console.print(f"[green]audit chain ok: {n} record(s)[/green]")
            return
        console.print(f"[red]audit chain BROKEN: {len(breaks)} issue(s) across {n} record(s)[/red]")
        for line_no, reason in breaks:
            console.print(f"  line {line_no}: {reason}")
        return
    event_raw = _pop_value_flag(args, "--event") or _pop_value_flag(args, "-e")
    agent_raw = _pop_value_flag(args, "--agent") or _pop_value_flag(args, "-a")
    grep = _pop_value_flag(args, "--grep") or _pop_value_flag(args, "-g")
    # Comma-separated multi-values: --event exec,handshake_ok matches either.
    event = _split_commas(event_raw)
    agent = _split_commas(agent_raw)
    since_raw = _pop_value_flag(args, "--since")
    try:
        since = parse_since(since_raw) if since_raw else None
    except ValueError as exc:
        print(f"audit: {exc}")
        return
    since_ts = time.time() - since if since else None
    n = 20
    if args:
        try:
            n = max(1, int(args[0]))
        except ValueError:
            print("usage: audit [N] [-j] [--event E] [--agent A] [--since DUR] [--grep TEXT] [-f]")
            return
    audit_path = getattr(repl.server.audit, "path", None)
    if not audit_path:
        print("audit: no audit log path configured")
        return
    common = dict(event=event, agent_id=agent, since=since_ts, substring=grep)
    history = list(filter_records(iter_audit_records(audit_path), **common))
    history.sort(key=lambda r: r.get("ts", 0))
    tail = history[-n:]
    for rec in tail:
        if as_json:
            print(json.dumps(rec, sort_keys=True))
        else:
            _print_audit_record(rec)
    if not follow:
        return
    # Follow loop: stream just the records newer than the last we printed.
    last_ts = tail[-1]["ts"] if tail else (history[-1]["ts"] if history else 0)
    try:
        while True:
            time.sleep(1.0)
            fresh = list(filter_records(iter_audit_records(audit_path, include_rotated=False), **common))
            fresh = [r for r in fresh if r.get("ts", 0) > last_ts]
            fresh.sort(key=lambda r: r.get("ts", 0))
            for rec in fresh:
                if as_json:
                    print(json.dumps(rec, sort_keys=True))
                else:
                    _print_audit_record(rec)
                last_ts = max(last_ts, rec.get("ts", 0))
    except KeyboardInterrupt:
        print()


def _cmd_replay(repl, args):
    """Replay a recorded shell session by id (the basename before .log).

    Defaults to a 4x speed-up with a 2-second max idle gap. ``--with-typed``
    includes operator keystrokes (they normally get filtered because the
    agent's PTY echoes them).
    """
    from emeraldeye.audit import replay_session
    speed_raw = _pop_value_flag(args, "--speed")
    gap_raw = _pop_value_flag(args, "--max-gap")
    include_op = _pop_flag(args, "--with-typed")
    if not args:
        print("usage: replay SESSION_ID [--speed N] [--max-gap S] [--with-typed]")
        return
    session_id = args[0]
    session_dir = getattr(repl.server, "session_dir", None)
    if not session_dir:
        print("replay: session recording is disabled on this server")
        return
    # Operator can paste the bare id or a full path; we normalize.
    if os.path.sep in session_id or session_id.endswith(".log"):
        path = session_id
    else:
        path = os.path.join(session_dir, f"{session_id}.log")
    if not os.path.exists(path):
        print(f"replay: no recording at {path}")
        return
    try:
        speed = float(speed_raw) if speed_raw else 4.0
    except ValueError:
        print("replay: --speed needs a number")
        return
    try:
        max_gap = float(gap_raw) if gap_raw else 2.0
    except ValueError:
        print("replay: --max-gap needs a number")
        return
    try:
        replay_session(path, speed=speed, max_gap=max_gap, include_operator=include_op)
    except KeyboardInterrupt:
        print()


def _cmd_sessions(repl, args):
    """List recent recorded sessions so the operator can pick one to replay."""
    try:
        n = int(args[0]) if args else 20
    except ValueError:
        print("usage: sessions [N]")
        return
    session_dir = getattr(repl.server, "session_dir", None)
    if not session_dir or not os.path.isdir(session_dir):
        print("sessions: recording disabled or directory missing")
        return
    entries = []
    for name in os.listdir(session_dir):
        if not name.endswith(".log"):
            continue
        path = os.path.join(session_dir, name)
        try:
            stat = os.stat(path)
        except OSError:
            continue
        entries.append((stat.st_mtime, name[:-4], stat.st_size))
    entries.sort(reverse=True)
    if not entries:
        print("(no recorded sessions)")
        return
    table = Table(title="Recorded sessions", show_lines=False)
    table.add_column("Session ID", style="green")
    table.add_column("When", style="dim")
    table.add_column("Size", justify="right", style="cyan")
    for mtime, sid, size in entries[:n]:
        table.add_row(sid, _format_ts(mtime), f"{size} B")
    console.print(table)


def _gather_snapshot_items(repl, selector):
    """Run the snapshot probe against ``selector`` and return ``items``-shaped dict."""
    from emeraldeye.snapshots import PROBE_SCRIPT, parse_probe_output
    targets = select_agents(repl.server, selector, repl.last_listing)
    if not targets:
        return {}, []
    results = _fanout(
        targets,
        lambda addy, state: (state, _exec_one(repl.server, addy, state, PROBE_SCRIPT)),
        max_workers=min(16, len(targets)),
    )
    items: dict = {}
    errors: list = []
    for label, payload in results:
        if isinstance(payload, Exception):
            errors.append((label, str(payload)))
            continue
        state, exec_result = payload
        if exec_result.get("timed_out") or exec_result.get("exit", 1) != 0:
            err = exec_result.get("stderr", b"").decode(errors="replace").strip() or f"exit={exec_result.get('exit')}"
            errors.append((label, err))
            continue
        if not state.agent_id:
            errors.append((label, "no agent_id; cannot key snapshot"))
            continue
        values = parse_probe_output(exec_result.get("stdout", b"").decode(errors="replace"))
        items[state.agent_id] = {
            "hostname": state.hostname,
            "values": values,
            "captured_at": time.time(),
        }
    return items, errors


def _cmd_snapshot(repl, args):
    """Capture a probe across selected hosts and save under NAME."""
    from emeraldeye.snapshots import SnapshotStore
    if not args:
        print("usage: snapshot NAME [SEL]")
        return
    name = args[0]
    selector = args[1] if len(args) > 1 else "all"
    store = SnapshotStore(os.path.join(getattr(repl.server, "cert_dir", "."), "snapshots"))
    try:
        store.path(name)
    except ValueError as exc:
        print(f"snapshot: {exc}")
        return
    items, errors = _gather_snapshot_items(repl, selector)
    if not items:
        # Don't overwrite a previously-good baseline with an empty snapshot
        # when every probe failed (a transient fanout failure shouldn't
        # destroy the operator's saved baseline).
        if errors:
            print(f"snapshot {name!r} not saved: all {len(errors)} probe(s) failed")
            for label, msg in errors:
                print(f"  warn: {label}: {msg}")
        else:
            print("no match")
        return
    store.save(name, items)
    print(f"saved snapshot {name!r}: {len(items)} host(s)")
    for label, msg in errors:
        print(f"  warn: {label}: {msg}")


def _cmd_snapshot_diff(repl, args):
    """Re-probe and diff against the saved snapshot."""
    from emeraldeye.snapshots import SnapshotStore, diff_snapshots
    as_json = _pop_json_flag(args)
    if not args:
        print("usage: snapshot-diff NAME [SEL]")
        return
    name = args[0]
    selector = args[1] if len(args) > 1 else "all"
    store = SnapshotStore(os.path.join(getattr(repl.server, "cert_dir", "."), "snapshots"))
    before = store.load(name)
    if before is None:
        print(f"snapshot-diff: no snapshot named {name!r}")
        return
    items, errors = _gather_snapshot_items(repl, selector)
    after = {"name": name, "captured_at": time.time(), "items": items}
    diff = diff_snapshots(before, after)
    if as_json:
        print(json.dumps(diff, sort_keys=True))
        return
    if not diff["changed"] and not diff["added"] and not diff["removed"]:
        console.print(f"[green]no changes vs snapshot {name!r}[/green]")
        return
    if diff["changed"]:
        table = Table(title=f"Changed since {name!r}", show_lines=True)
        table.add_column("Host", style="white")
        table.add_column("Key", style="cyan")
        table.add_column("Before", style="dim")
        table.add_column("After", style="yellow")
        for entry in diff["changed"]:
            host = entry["hostname"] or entry["agent_id"][:12]
            for key, change in entry["changes"].items():
                table.add_row(host, key, str(change["before"]), str(change["after"]))
        console.print(table)
    if diff["added"]:
        console.print("[bold]New hosts[/bold]")
        for entry in diff["added"]:
            console.print(f"  + {entry['hostname'] or entry['agent_id']}")
    if diff["removed"]:
        console.print("[bold]Missing hosts[/bold]")
        for entry in diff["removed"]:
            console.print(f"  - {entry['hostname'] or entry['agent_id']}")
    for label, msg in errors:
        console.print(f"[red]warn[/red]: {label}: {msg}")


def _cmd_snapshots(repl, args):
    from emeraldeye.snapshots import SnapshotStore
    store = SnapshotStore(os.path.join(getattr(repl.server, "cert_dir", "."), "snapshots"))
    names = store.list()
    if not names:
        print("(no snapshots)")
        return
    table = Table(title="Snapshots")
    table.add_column("Name", style="green")
    table.add_column("Captured", style="dim")
    table.add_column("Hosts", justify="right", style="cyan")
    for name in names:
        payload = store.load(name) or {}
        hosts = len(payload.get("items", {}))
        when = _format_ts(payload.get("captured_at"))
        table.add_row(name, when, str(hosts))
    console.print(table)


def _cmd_playbook(repl, args):
    """Run a parameterized playbook by name. Each line is dispatched normally."""
    from emeraldeye.playbooks import (
        PlaybookError, PlaybookStore, parse_var_assignments,
    )
    dry_run = _pop_flag(args, "--dry-run", "-n")
    if not args:
        print("usage: playbook [--dry-run] NAME [--var K=V ...]")
        return
    name = args[0]
    var_tokens: list = []
    rest = args[1:]
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok in ("--var", "-v"):
            if i + 1 >= len(rest):
                print("playbook: --var needs a key=value argument")
                return
            var_tokens.append(rest[i + 1])
            i += 2
            continue
        if tok.startswith("--var="):
            var_tokens.append(tok[len("--var="):])
            i += 1
            continue
        # Unknown trailing token -- best to surface rather than silently drop.
        print(f"playbook: unexpected argument {tok!r}")
        return
    store = PlaybookStore(os.path.join(getattr(repl.server, "cert_dir", "."), "playbooks"))
    try:
        playbook = store.load(name)
        variables = parse_var_assignments(var_tokens)
        lines = playbook.lines(variables)
    except PlaybookError as exc:
        print(f"playbook: {exc}")
        return
    if dry_run:
        console.print(f"[bold]playbook {name!r}[/bold] (dry-run): {len(lines)} verb(s)")
        for line in lines:
            console.print(f"[dim]> {line}[/dim]")
        return
    console.print(f"[bold]playbook {name!r}[/bold]: {len(lines)} verb(s)")
    for line in lines:
        console.print(f"[dim]> {line}[/dim]")
        if not repl.execute(line):
            return


def _cmd_playbooks(repl, args):
    from emeraldeye.playbooks import PlaybookStore
    store = PlaybookStore(os.path.join(getattr(repl.server, "cert_dir", "."), "playbooks"))
    entries = store.list()
    if not entries:
        print("(no playbooks)")
        return
    table = Table(title="Playbooks")
    table.add_column("Name", style="green")
    table.add_column("Description", style="white")
    table.add_column("Variables", style="cyan")
    for pb in entries:
        table.add_row(pb.name, pb.description or "—",
                      ", ".join(pb.variables) or "—")
    console.print(table)


def _print_audit_record(record):
    ts = record.get("ts_iso") or _format_ts(record.get("ts", 0))
    event = record.get("event", "?")
    bits = []
    for key in ("agent_id", "hostname", "session_id", "cmd", "exit",
                "fingerprint", "outcome", "ok", "error"):
        if key in record:
            value = record[key]
            if isinstance(value, str) and len(value) > 32:
                value = value[:32] + "..."
            bits.append(f"{key}={value}")
    extras = " ".join(bits)
    console.print(f"[dim]{ts}[/dim] [bold]{event}[/bold] {extras}")


def _cmd_lock(repl, args):
    """Mark agents as quarantined. Optional trailing tokens become the reason."""
    if not args:
        print("usage: lock SEL [REASON ...]")
        return
    selector = args[0]
    reason = " ".join(args[1:]).strip()
    targets = select_agents(repl.server, selector, repl.last_listing)
    if not targets:
        print("no match")
        return
    for _, state in targets:
        if not state.agent_id:
            print(f"skip {state.hostname}: no agent_id")
            continue
        entry = repl.server.locks.lock(state.agent_id, reason=reason)
        repl.server.audit.record(
            "lock",
            agent_id=state.agent_id, hostname=state.hostname,
            reason=entry.get("reason", ""),
        )
        label = state.hostname or state.agent_id
        msg = f"locked {label}"
        if reason:
            msg += f" ({reason})"
        print(msg)


def _cmd_unlock(repl, args):
    if not args:
        print("usage: unlock SEL")
        return
    targets = select_agents(repl.server, args[0], repl.last_listing)
    if not targets:
        print("no match")
        return
    for _, state in targets:
        if not state.agent_id:
            continue
        if repl.server.locks.unlock(state.agent_id):
            repl.server.audit.record(
                "unlock", agent_id=state.agent_id, hostname=state.hostname,
            )
            print(f"unlocked {state.hostname or state.agent_id}")
        else:
            print(f"{state.hostname or state.agent_id} was not locked")


def _cmd_locks(repl, args):
    as_json = _pop_json_flag(args)
    snapshot = repl.server.locks.all()
    if as_json:
        rows = []
        for agent_id in sorted(snapshot):
            entry = snapshot[agent_id]
            rows.append({
                "agent_id": agent_id,
                "reason": entry.get("reason", ""),
                "locked_at": entry.get("locked_at", 0),
            })
        print(json.dumps(rows, sort_keys=True))
        return
    if not snapshot:
        print("(no quarantined agents)")
        return
    table = Table(title="Quarantined agents")
    table.add_column("Agent ID", style="green")
    table.add_column("Locked at", style="dim")
    table.add_column("Reason", style="yellow")
    for agent_id in sorted(snapshot):
        entry = snapshot[agent_id]
        table.add_row(
            agent_id,
            _format_ts(entry.get("locked_at", 0)),
            entry.get("reason", "") or "—",
        )
    console.print(table)


def _cmd_note(repl, args):
    """Set a free-form note on one agent. Trailing tokens become the body."""
    if len(args) < 2:
        print("usage: note SEL TEXT ...")
        return
    targets = select_agents(repl.server, args[0], repl.last_listing)
    if not targets:
        print("no match")
        return
    text = " ".join(args[1:]).strip()
    for _, state in targets:
        if not state.agent_id:
            print(f"skip {state.hostname}: no agent_id")
            continue
        try:
            repl.server.notes.set(state.agent_id, text)
        except ValueError as exc:
            print(f"note: {exc}")
            return
        repl.server.audit.record(
            "note_set", agent_id=state.agent_id, hostname=state.hostname,
            bytes=len(text.encode("utf-8")),
        )
        print(f"noted {state.hostname or state.agent_id}")


def _cmd_unnote(repl, args):
    if not args:
        print("usage: unnote SEL")
        return
    targets = select_agents(repl.server, args[0], repl.last_listing)
    if not targets:
        print("no match")
        return
    for _, state in targets:
        if not state.agent_id:
            continue
        if repl.server.notes.clear(state.agent_id):
            repl.server.audit.record(
                "note_clear", agent_id=state.agent_id, hostname=state.hostname,
            )
            print(f"cleared note on {state.hostname or state.agent_id}")
        else:
            print(f"{state.hostname or state.agent_id} had no note")


def _cmd_notes(repl, args):
    as_json = _pop_json_flag(args)
    snapshot = repl.server.notes.all()
    if as_json:
        rows = []
        for agent_id in sorted(snapshot):
            entry = snapshot[agent_id]
            rows.append({
                "agent_id": agent_id,
                "text": entry.get("text", ""),
                "updated_at": entry.get("updated_at", 0),
            })
        print(json.dumps(rows, sort_keys=True))
        return
    if not snapshot:
        print("(no notes)")
        return
    table = Table(title="Operator notes")
    table.add_column("Agent ID", style="green")
    table.add_column("Updated", style="dim")
    table.add_column("Note", style="white")
    for agent_id in sorted(snapshot):
        entry = snapshot[agent_id]
        table.add_row(
            agent_id, _format_ts(entry.get("updated_at", 0)),
            entry.get("text", ""),
        )
    console.print(table)


def _cmd_lookup(repl, args):
    """Reverse-lookup: show every agent matching ``TEXT`` and how it matched.

    Useful when the operator types ``a3f1`` or ``web`` and wants to know
    which selectors would resolve to that host before running a verb.
    """
    if not args:
        print("usage: lookup TEXT")
        return
    needle = args[0]
    low = needle.lower()
    with repl.server.ping_lock:
        snapshot = list(repl.server.ping_threads.items())
    rows = []
    for addy, state in snapshot:
        why = []
        if state.agent_id and state.agent_id.startswith(needle):
            why.append("id-prefix")
        if state.hostname and low in state.hostname.lower():
            why.append("hostname")
        tag_hits = [t for t in repl.server.tags.get(state.agent_id) if low in t.lower()]
        if tag_hits:
            why.append("tags:" + ",".join(tag_hits))
        if low in (addy[0] or "").lower():
            why.append("address")
        if not why:
            continue
        rows.append((addy, state, why))
    if not rows:
        print(f"no agents match {needle!r}")
        return
    table = Table(title=f"lookup {needle!r}")
    table.add_column("Agent ID", style="green")
    table.add_column("Hostname", style="white")
    table.add_column("Address", style="dim")
    table.add_column("Matched on", style="cyan")
    table.add_column("Status", style="dim")
    for addy, state, why in rows:
        if state.is_stale:
            status = "stale"
        elif _is_locked(repl.server, state.agent_id):
            status = "locked"
        else:
            status = "ok"
        table.add_row(
            (state.agent_id[:12] + "...") if state.agent_id else "?",
            state.hostname or "?",
            f"{addy[0]}:{addy[1]}",
            ", ".join(why),
            status,
        )
    console.print(table)


def _cmd_forget_pin(repl, args):
    """Drop a TOFU pin by id-prefix, even if the agent is not connected.

    The live ``forget`` verb is constrained to currently-connected
    agents because it resolves through the same selector machinery as
    everything else. After a reimage / known-down host, the operator
    needs to clear the pin while the agent is still offline so it can
    re-key on next check-in.
    """
    if not args:
        print("usage: forget-pin ID_PREFIX [ID_PREFIX ...]")
        return
    snapshot = repl.server.known_agents.all()
    forgot = 0
    for prefix in args:
        matches = [aid for aid in snapshot if aid.startswith(prefix)]
        if not matches:
            print(f"no pin matches {prefix!r}")
            continue
        for agent_id in matches:
            entry = snapshot[agent_id]
            repl.server.known_agents.forget(agent_id)
            repl.server.audit.record(
                "tofu_forget",
                agent_id=agent_id,
                hostname=entry.get("hostname", ""),
                offline=True,
            )
            print(f"forgot pin for {entry.get('hostname') or agent_id}")
            forgot += 1
    if not forgot:
        print("(no pins removed)")


# ---------------------------------------------------------------------------
# Fanout machinery
# ---------------------------------------------------------------------------


def _label_for(addy, state):
    return state.hostname or f"{addy[0]}:{addy[1]}"


def _fanout(targets, fn, max_workers):
    """Run fn(addy, state) over targets in a thread pool, returning
    [(label, result_or_exception), ...] in completion order."""
    results = []
    with ThreadPoolExecutor(max_workers=max_workers or 1) as pool:
        futures = {
            pool.submit(fn, addy, state): _label_for(addy, state)
            for addy, state in targets
        }
        for fut in as_completed(futures):
            label = futures[fut]
            try:
                results.append((label, fut.result()))
            except Exception as exc:
                results.append((label, exc))
    return results


def _exec_one(server, addy, state, cmd):
    return server.session(
        addy, mode=ch.MODE_EXEC, agent_id=state.agent_id,
        cmd=cmd, timeout_s=60.0,
    )


def _upload_one(server, addy, state, local, remote):
    return server.session(
        addy, mode=ch.MODE_UPLOAD, agent_id=state.agent_id,
        local_path=local, remote_path=remote,
    )


def _download_one(server, addy, state, remote, local):
    return server.session(
        addy, mode=ch.MODE_DOWNLOAD, agent_id=state.agent_id,
        remote_path=remote, local_path=local,
    )


_DISPATCH = {
    "help": _cmd_help,
    "?": _cmd_help,
    "list": _cmd_list,
    "ls": _cmd_list,
    "info": _cmd_info,
    "tag": _cmd_tag,
    "untag": _cmd_untag,
    "tags": _cmd_tags,
    "shell": _cmd_shell,
    "run": _cmd_run,
    "upload": _cmd_upload,
    "download": _cmd_download,
    "forget": _cmd_forget,
    "forget-pin": _cmd_forget_pin,
    "lock": _cmd_lock,
    "unlock": _cmd_unlock,
    "locks": _cmd_locks,
    "note": _cmd_note,
    "unnote": _cmd_unnote,
    "notes": _cmd_notes,
    "lookup": _cmd_lookup,
    "prune": _cmd_prune,
    "ping": _cmd_ping,
    "health": _cmd_health,
    "status": _cmd_status,
    "watch": _cmd_watch,
    "history": _cmd_history,
    "audit": _cmd_audit,
    "replay": _cmd_replay,
    "sessions": _cmd_sessions,
    "snapshot": _cmd_snapshot,
    "snapshot-diff": _cmd_snapshot_diff,
    "snapshots": _cmd_snapshots,
    "playbook": _cmd_playbook,
    "playbooks": _cmd_playbooks,
    "alias": _cmd_alias,
    "unalias": _cmd_unalias,
}
