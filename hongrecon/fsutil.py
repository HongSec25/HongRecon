"""Filesystem helpers: private permissions, symlink refusal, ownership hand-back."""
from __future__ import annotations

import os
from pathlib import Path

_owner = None  # (uid, gid) to hand results to when running via sudo


def set_owner(uid: int, gid: int) -> None:
    global _owner
    _owner = (uid, gid)


def chown(path) -> None:
    if _owner:
        try:
            os.chown(path, _owner[0], _owner[1], follow_symlinks=False)
        except OSError:
            pass


def mkdir(path: Path) -> None:
    """mkdir -p with mode 0700, refusing symlinked path components we would create into."""
    missing = []
    p = path
    while not p.exists():
        missing.append(p)
        p = p.parent
    if path.is_symlink():
        raise OSError(f"refusing to use symlinked directory: {path}")
    for d in reversed(missing):
        d.mkdir(mode=0o700)
        chown(d)
    if not missing and path.is_symlink():
        raise OSError(f"refusing to use symlinked directory: {path}")


def write_text(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    chown(path)


def chown_tree(root) -> None:
    if not _owner:
        return
    chown(root)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in dirnames + filenames:
            chown(os.path.join(dirpath, name))
