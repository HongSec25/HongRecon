"""Per-target state."""
from __future__ import annotations

import datetime
import ipaddress

from . import fsutil

MAX_FINDINGS = 500


class Target:
    def __init__(self, address: str, base):
        self.address = address
        try:
            ipaddress.ip_address(address)
            self.is_ip = True
        except ValueError:
            self.is_ip = False
        self.dir = base / address
        self.scandir = self.dir / "scans"
        self.reportdir = self.dir / "report"
        self.loot = self.dir / "loot"
        for d in (self.scandir, self.reportdir, self.loot, self.dir / "exploit",
                  self.reportdir / "screenshots"):
            fsutil.mkdir(d)
        for fname in ("local.txt", "proof.txt"):
            f = self.reportdir / fname
            if not f.exists():
                fsutil.write_text(f, "")
        notes = self.dir / "notes.md"
        if not notes.exists():
            fsutil.write_text(notes, f"# Notes - {address}\n\n")
        self.seen = set()         # (proto, port) already given a detail scan
        self.dispatched = set()   # (proto, port) already given to plugins
        self.checked = set()      # (proto, port) whose detail scan has finished
        self.domains = []         # base domains from hostnames, for DNS / vhost plugins
        self.tasks = set()
        self.services = []
        self.findings = []        # (source, description, line)
        self.severities = {}      # finding description -> high | medium | info (set by the scanner)
        self.manual = []          # (plugin, port, command)
        self.results = []         # runner.Result
        self.vhosts = set()       # hostnames sent as Host header to web services
        self.web_services = []    # (service dict, normalised name) for http/https
        self.triggered = set()    # (plugin, proto, port) already launched by a finding
        self._find_keys = set()

    def confirmed(self) -> list:
        """Services that really answered."""
        return [s for s in self.services if not s.get("unconfirmed")]

    def no_reply(self) -> list:
        """UDP ports that stayed silent ('open|filtered'), as '161/udp' strings."""
        silent = sorted((s["proto"], s["port"]) for s in self.services if s.get("unconfirmed"))
        return [f"{port}/{proto}" for proto, port in silent]

    def unidentified(self) -> list:
        """Ports found open whose service scan never finished (the scan was stopped)."""
        return sorted(self.seen - self.dispatched - self.checked)

    def log_command(self, name: str, cmd: str) -> None:
        with open(self.dir / "commands.log", "a", encoding="utf-8") as fh:
            fh.write(f"[{datetime.datetime.now().isoformat(timespec='seconds')}] {name}: {cmd}\n")
        fsutil.chown(self.dir / "commands.log")

    def add_finding(self, source: str, description: str, text: str, once=None) -> bool:
        """`once` is the port for findings reported once per port, whatever the line says."""
        keys = [(description, text)]
        if once is not None:
            keys.append((description, once))
        if any(k in self._find_keys for k in keys) or len(self.findings) >= MAX_FINDINGS:
            return False
        self._find_keys.update(keys)
        self.findings.append((source, description, text))
        with open(self.reportdir / "findings.txt", "a", encoding="utf-8") as fh:
            fh.write(f"[{source}] {description}: {text}\n")
        fsutil.chown(self.reportdir / "findings.txt")
        return True
