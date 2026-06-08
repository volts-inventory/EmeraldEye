# Contributing

Thanks for taking the time to read the source. EmeraldEye is small on
purpose; please help keep it that way.

## Local setup

```bash
git clone https://github.com/volts-inventory/EmeraldEye
cd EmeraldEye
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
pytest
```

The test suite is fast (~1 s) and self-contained — no real network
sockets except in the integration test, which uses loopback.

## Code layout

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for a per-module tour.
The short version:

* Pure codec modules (`protocol.py`, `channel.py`) take and return bytes;
  no I/O, no logging.
* State modules (`pinning.py`, `tags.py`, `audit.py`) own their own lock
  and write JSON atomically.
* I/O modules (`server.py`, `agent.py`) wire those together. They do as
  little parsing as possible; that's what the codec modules are for.
* `repl.py` is operator UI only — it never touches the wire format
  directly.

## Style

* Python 3.9+. Type hints where they help, not everywhere.
* No dependencies beyond `pyOpenSSL` and `rich` unless you have a strong
  reason. Ask before adding one.
* Default to writing no comments; add one when the *why* is non-obvious.
  Don't paraphrase the code.
* Errors at boundaries are surfaced as exceptions; internal code trusts
  internal code. We do not add belt-and-braces validation between modules
  in the same package.
* No emojis in code or commit messages.

## Tests

* Every new wire-format helper gets a round-trip test plus at least one
  malformed-input test.
* Every new persistent file gets a thread-safety test (we use a small
  burst of threads — see `test_pinning.py::test_known_agents_concurrent_first_seen`
  for the pattern).
* End-to-end behaviour goes in `tests/test_exec_loopback.py` style:
  `socket.socketpair` + threads, no TLS, no real network.
* The full integration test
  (`tests/test_integration_handshake.py`) spins up real `emeraldeye-server`
  and `emeraldeye-agent` subprocesses against loopback. Keep it short
  (≤ 5 s) — it gates CI elsewhere.

## Commits

* One logical change per commit.
* Imperative mood: "Add X", not "Added X".
* If the change is operator-visible, mention how to verify it in the
  body.

## Pull requests

* Write a real description: what changed, why, what risk you assessed.
  Tests pass is the floor, not the ceiling.
* If you touched the wire format, call out compatibility explicitly.
* If you added a new on-disk file, update `.gitignore` and the *State on
  disk* section of `README.md`.

## Releasing

We don't have a CI pipeline, by policy. To cut a release:

1. Bump `__version__` in `src/emeraldeye/__init__.py` and `version` in
   `pyproject.toml`. The two should stay in sync.
2. Update `CHANGELOG.md`.
3. `pytest` from a clean checkout.
4. `git tag vN.M.K -a -m 'release'` and push.

## Reporting security issues

See [`docs/SECURITY.md`](docs/SECURITY.md). Don't post working exploits
to public issue threads.
