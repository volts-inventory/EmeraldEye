"""Heuristic danger detector for fanout commands.

The intent is small: catch the classic fanout footguns where running the
same command across an entire fleet causes immediate, irreversible damage
on every host. This is not — and cannot be — a sandbox or a sound policy
engine; sufficiently motivated commands will always slip through. It is a
seatbelt: ``run --confirm`` shows the operator which pattern matched and
forces a `--yes` before fanning out.

Patterns are intentionally narrow. False positives are worse than false
negatives here, because an operator who learns to ignore the prompt is
worse off than one who never had it.
"""

from __future__ import annotations

import re

# Tuples of (label, compiled regex). Each regex is matched against the
# whole command string case-insensitively (re.IGNORECASE), so `RM -RF /`
# is caught as well as `rm -rf /`. Add patterns sparingly.
_PATTERNS = [
    ("rm -rf at filesystem root", re.compile(
        r"\brm\s+(?:-[a-z]*[rf][a-z]*\s+|--recursive\s+|--force\s+)+"
        # Match a *bare* root target only: "/", "/*", "/" with optional
        # surrounding quotes, followed by whitespace/end — NOT "/etc",
        # "/var/log", etc. Flagging every absolute path would train
        # operators to ignore the prompt.
        r"(?:--no-preserve-root\s+)?[\"']?/\*?[\"']?(?:\s|$)",
        re.IGNORECASE,
    )),
    ("rm -rf $HOME or ~", re.compile(
        # Fire on the whole home dir (rm -rf $HOME, "$HOME", ${HOME}, ~, and
        # a trailing-slash form) but NOT on subpaths like $HOME/build, which
        # are ordinary deletes — false positives defeat the seatbelt.
        r"\brm\s+-[a-z]*[rf][a-z]*\s+[\"']?(?:~|\$\{?HOME\}?)/?[\"']?(?:\s|$)",
        re.IGNORECASE,
    )),
    ("dd writing to /dev/sd*, /dev/nvme*, or /dev/disk", re.compile(
        r"\bdd\s+.*\bof\s*=\s*/dev/(?:sd[a-z]|nvme\d|disk|hd[a-z])",
        re.IGNORECASE,
    )),
    ("mkfs on a block device", re.compile(
        r"\bmkfs(?:\.[a-z0-9]+)?\s+.*/dev/(?:sd[a-z]|nvme\d|disk|hd[a-z])",
        re.IGNORECASE,
    )),
    ("shutdown / poweroff / reboot / halt", re.compile(
        # Require a real token boundary (start/space/;) on both sides so we
        # don't fire on reboot-helper, schedule-reboot-job, halt-and-... etc.
        r"(?:^|\s|;)(?:shutdown|poweroff|reboot|halt|init\s+0|init\s+6)(?:\s|;|$)",
        re.IGNORECASE,
    )),
    ("fork bomb", re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:")),
    ("chmod / chown -R on filesystem root", re.compile(
        r"\b(?:chmod|chown)\s+-[a-z]*r[a-z]*\s+\S+\s+[\"']?/[\"']?(?:\s|$)",
        re.IGNORECASE,
    )),
    ("piped curl/wget to shell", re.compile(
        r"\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b",
        re.IGNORECASE,
    )),
]


def detect(cmd: str) -> list[str]:
    """Return labels for every dangerous pattern that matches ``cmd``.

    The empty list means no pattern fired; the caller should then proceed
    without prompting.
    """
    if not cmd:
        return []
    haystack = cmd
    out = []
    for label, regex in _PATTERNS:
        if regex.search(haystack):
            out.append(label)
    return out
