"""Privilege handling.

Raw-socket nmap scans need root, but nothing else does. When started with
`sudo` from a normal user we run ONLY the port scans as root and drop every
enumeration tool to the invoking user, and hand result files back to them.
"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass

from . import compat


@dataclass
class Privs:
    is_root: bool
    uid: int = 0
    gid: int = 0
    home: str = ""
    can_drop: bool = False

    def popen_kwargs(self) -> dict:
        if not self.can_drop:
            return {}
        return {"user": self.uid, "group": self.gid, "extra_groups": []}


def detect() -> Privs:
    root = compat.geteuid() == 0
    if not root:
        return Privs(False, compat.getuid(), compat.getgid(), compat.user_home())
    raw_uid = os.environ.get("SUDO_UID", "")
    raw_gid = os.environ.get("SUDO_GID", "")
    if raw_uid.isdigit() and raw_gid.isdigit() and int(raw_uid) > 0:
        uid, gid = int(raw_uid), int(raw_gid)
        home = compat.home_of(uid)
        if home is None:
            return Privs(True, 0, 0, "/root", False)
        return Privs(True, uid, gid, home, can_drop=sys.version_info >= (3, 9))
    return Privs(True, 0, 0, os.environ.get("HOME", "/root"), False)
