"""Atomic file writes for small JSON state files.

The pin and tag stores both need crash-safe writes: a partial write
must never replace a good file with junk. The implementation is the
same for both, so it lives here rather than being copy-pasted.

"Crash-safe" here means: the temp file's data is flushed to stable
storage (``fsync``) *before* the ``os.replace``, and the containing
directory is fsync'd *after*, so the rename itself survives a crash.
Without both fsyncs a power loss can leave the rename committed but the
new file's blocks unwritten — i.e. a zero-length or torn file, the very
corruption this helper exists to prevent.
"""

from __future__ import annotations

import os
import tempfile


def atomic_write_text(path: str, payload: str, mode: int = 0o600) -> None:
    """Write ``payload`` to ``path`` durably via ``mkstemp`` + ``os.replace``.

    The destination ends up with permission ``mode`` (default 0600 — these
    are operator state files, several of which are security-sensitive). The
    data is fsync'd before the rename and the parent directory is fsync'd
    after, so a crash leaves either the old file or the complete new one.
    """
    directory = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=directory)
    try:
        # Make the 0600 (or caller-chosen) permission intentional rather than
        # an accident of mkstemp's default, so it can't silently widen.
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        _fsync_dir(directory)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def fsync_parent(path: str) -> None:
    """fsync the directory containing ``path`` so a rename into it is durable."""
    _fsync_dir(os.path.dirname(os.path.abspath(path)) or ".")


def _fsync_dir(directory: str) -> None:
    """fsync a directory so a rename into it is durable. Best-effort."""
    try:
        dir_fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)
