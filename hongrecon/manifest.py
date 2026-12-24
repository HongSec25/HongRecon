"""Evidence manifest: SHA-256 of every tool-generated file, written at the end of a run.

Useful as an audit trail for exams and client work: `--verify <target dir>` later shows
whether any scan output was modified, removed or added. Your own working files (notes.md,
loot/, exploit/, local.txt, proof.txt, screenshots/) are deliberately excluded.
"""
from __future__ import annotations

import datetime
import hashlib
import os
from pathlib import Path

from . import fsutil

MANIFEST = "manifest.sha256"
_USER_TOP = {"notes.md", "loot", "exploit"}
_USER_REPORT = {"local.txt", "proof.txt", "screenshots"}


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_user_file(rel: Path) -> bool:
    parts = rel.parts
    if parts[0] in _USER_TOP:
        return True
    return len(parts) > 1 and parts[0] == "report" and parts[1] in _USER_REPORT


def _tracked_files(target_dir: Path):
    for root, dirs, files in os.walk(target_dir, followlinks=False):
        dirs.sort()
        for name in sorted(files):
            p = Path(root) / name
            rel = p.relative_to(target_dir)
            if p.is_symlink() or _is_user_file(rel) or rel == Path("report") / MANIFEST:
                continue
            yield rel, p


def manifest_digest(target_dir):
    """SHA-256 of the manifest file itself, or None. Note it down (or print it into your report):
    the manifest cannot vouch for itself if someone edits it together with the files it lists."""
    path = Path(target_dir) / "report" / MANIFEST
    try:
        return _sha256(path) if path.is_file() else None
    except OSError:
        return None


def write_manifest(target_dir) -> Path:
    target_dir = Path(target_dir)
    out = target_dir / "report" / MANIFEST
    lines = ["# HongRecon evidence manifest",
             f"# generated {datetime.datetime.now().isoformat(timespec='seconds')}",
             "# check with: python3 -m hongrecon --verify <target dir>"]
    lines += [f"{_sha256(p)}  {rel.as_posix()}" for rel, p in _tracked_files(target_dir)]
    fsutil.write_text(out, "\n".join(lines) + "\n")
    return out


def verify(path, expected_hash=None) -> tuple:
    """Return (files_checked, problems). Problems are human-readable strings. With `expected_hash`
    (the digest noted when the scan finished) the manifest itself is checked too."""
    target_dir = Path(path).resolve()
    manifest = target_dir / "report" / MANIFEST
    if not manifest.is_file():
        return 0, [f"no {MANIFEST} in {target_dir}"]
    problems, listed = [], set()
    if expected_hash and manifest_digest(target_dir) != expected_hash.strip().lower():
        problems.append("the manifest itself does not match the expected hash")
    try:
        text = manifest.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return 0, problems + [f"manifest unreadable: {exc}"]
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        digest, _, rel = line.partition("  ")
        if len(digest) != 64 or not rel:
            problems.append(f"malformed manifest line: {line[:80]!r}")
            continue
        p = (target_dir / rel).resolve()
        if target_dir not in p.parents:
            problems.append(f"path escapes the target directory: {rel!r}")
            continue
        listed.add(Path(rel).as_posix())
        if not p.is_file():
            problems.append(f"missing: {rel}")
        elif _sha256(p) != digest:
            problems.append(f"modified: {rel}")
    for rel, _p in _tracked_files(target_dir):
        if rel.as_posix() not in listed:
            problems.append(f"added after the run: {rel.as_posix()}")
    return len(listed), problems
