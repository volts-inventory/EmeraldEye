"""Parameterized REPL recipes ("playbooks").

A playbook is just a small text file of REPL verbs, with optional
``{{var}}`` placeholders that the operator fills in at invocation
time. It lives at ``<cert_dir>/playbooks/<name>.eye`` and is run from
inside the REPL with ``playbook NAME [--var k=v ...]``.

Why a separate concept from ``--script``: scripts are non-interactive
boots ("run this list of verbs and exit"); playbooks are *reusable*
recipes the operator pulls in mid-session, sometimes against
different selectors or with different version strings. Substitution
is intentionally dumb -- one regex, no expressions -- because
"templated remote-shell" is a category that becomes a security
liability fast when it grows expression evaluation.
"""

from __future__ import annotations

import os
import re
from typing import Optional

_PLACEHOLDER = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
_DESC_PREFIX = "# desc:"


class PlaybookError(Exception):
    """Raised on missing files, unknown variables, etc."""


class Playbook:
    def __init__(self, name: str, path: str, body: str, description: str = "") -> None:
        self.name = name
        self.path = path
        self.body = body
        self.description = description

    @property
    def variables(self) -> list[str]:
        return sorted(set(_PLACEHOLDER.findall(self.body)))

    def render(self, variables: dict[str, str]) -> str:
        """Substitute ``{{var}}`` placeholders. Missing variables raise.

        A variable fills one slot in one line; a value containing a newline
        would silently become an extra dispatched REPL verb, so such values
        are rejected here as well as at parse time.
        """
        missing: set = set()

        def sub(match):
            key = match.group(1)
            if key in variables:
                value = str(variables[key])
                if "\n" in value or "\r" in value:
                    raise PlaybookError(
                        f"playbook {self.name!r}: value for {key!r} may not "
                        f"contain newlines"
                    )
                return value
            missing.add(key)
            return ""

        rendered = _PLACEHOLDER.sub(sub, self.body)
        if missing:
            raise PlaybookError(
                f"playbook {self.name!r} requires variables: {', '.join(sorted(missing))}"
            )
        return rendered

    def lines(self, variables: Optional[dict[str, str]] = None):
        rendered = self.render(variables or {})
        return [line for line in rendered.splitlines() if line.strip()]


class PlaybookStore:
    """Filesystem-backed library of named playbooks."""

    SUFFIX = ".eye"

    def __init__(self, root: str) -> None:
        self.root = root
        os.makedirs(self.root, exist_ok=True)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass

    def path(self, name: str) -> str:
        if not name or "/" in name or "\\" in name or name.startswith("."):
            raise PlaybookError(f"bad playbook name: {name!r}")
        return os.path.join(self.root, name + self.SUFFIX)

    def load(self, name: str) -> Playbook:
        try:
            with open(self.path(name), "r") as f:
                body = f.read()
        except FileNotFoundError as exc:
            raise PlaybookError(f"no playbook named {name!r}") from exc
        description = ""
        for line in body.splitlines():
            stripped = line.strip()
            if stripped.startswith(_DESC_PREFIX):
                description = stripped[len(_DESC_PREFIX):].strip()
                break
            if stripped and not stripped.startswith("#"):
                break
        return Playbook(name=name, path=self.path(name), body=body,
                        description=description)

    def list(self) -> list[Playbook]:
        try:
            names = os.listdir(self.root)
        except FileNotFoundError:
            return []
        out = []
        for name in sorted(names):
            if not name.endswith(self.SUFFIX):
                continue
            try:
                out.append(self.load(name[:-len(self.SUFFIX)]))
            except PlaybookError:
                continue
        return out


def parse_var_assignments(tokens):
    """Parse ``key=value`` tokens into a dict; raise on malformed entries."""
    out: dict[str, str] = {}
    for tok in tokens:
        if "=" not in tok:
            raise PlaybookError(f"--var expects key=value, got {tok!r}")
        key, _, value = tok.partition("=")
        key = key.strip()
        if not key or not (key[0].isalpha() or key[0] == "_") or \
                not all(c.isalnum() or c == "_" for c in key):
            raise PlaybookError(f"bad variable name: {key!r}")
        if "\n" in value or "\r" in value:
            raise PlaybookError(f"variable {key!r} value may not contain newlines")
        out[key] = value
    return out
