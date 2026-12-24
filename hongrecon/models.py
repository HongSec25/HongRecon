"""Per-target state."""
from __future__ import annotations

import datetime
import ipaddress
import re

from . import fsutil

MAX_FINDINGS = 500
_SRC_RE = re.compile(r"^(tcp|udp)_(\d+)_")
MAX_LEADS = 200


class Finding(tuple):
    """A finding. Still the (source, description, text) triple that older code unpacks, with the
    structured fields beside it:

      severity    high | medium | info
      confidence  confirmed (the tool's output proves it) | likely | possible (check by hand)
      evidence    name of the scan whose output file (scans/<evidence>.txt) holds the line
      port        'tcp/445' when it belongs to one service, else ''
    """

    def __new__(cls, source, description, text, severity="info", confidence="likely"):
        self = super().__new__(cls, (source, description, text))
        scan, _at, where = source.partition("@")
        self.severity = severity
        self.confidence = confidence
        self.evidence = scan
        self.also = []                  # other scans that reported the same thing
        self._raised = False
        self.port = where
        if not where:
            m = _SRC_RE.match(source)
            if m:
                self.port = f"{m.group(1)}/{m.group(2)}"
        self._tools = {self.tool}
        return self

    @property
    def tool(self) -> str:
        """Tool family that produced it ('nmap-smb' and 'nmap-ftp' are both nmap), used to tell
        independent confirmations from one tool repeating itself."""
        name = _SRC_RE.sub("", self.evidence)
        if name == self.evidence or not name:          # a port scan: tcp_quick_detail, udp_top_detail
            return "nmap"
        return name.split("_vh-")[0].split("_dom-")[0].split("-")[0]

    def corroborate(self, other: "Finding") -> bool:
        """Another finding reports the same thing. Returns True if it added new information.
        Two different tools agreeing raises confidence one step; one tool repeating itself does not."""
        if other.evidence == self.evidence or other.evidence in self.also:
            return False
        self.also.append(other.evidence)
        self._tools.add(other.tool)
        if len(self._tools) >= 2 and not self._raised:
            self._raised = True
            self.confidence = {"possible": "likely", "likely": "confirmed"}.get(self.confidence, self.confidence)
        return True

    def as_dict(self) -> dict:
        return {"severity": self.severity, "confidence": self.confidence, "source": self[0],
                "description": self[1], "text": self[2], "evidence": self.evidence,
                "port": self.port, "also_seen_in": list(self.also),
                "tools": sorted(self._tools)}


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
        self.notes = []           # (port, note): advice for the product and version a service reported
        self.results = []         # runner.Result
        self.vhosts = set()       # hostnames sent as Host header to web services
        self.web_services = []    # (service dict, normalised name) for http/https
        self.triggered = set()    # (plugin, proto, port) already launched by a finding
        self.leads = {}           # hostname -> where it was seen (cross-tool discoveries)
        self._find_keys = {}      # dedupe key -> the Finding it belongs to
        self.communities = set()  # SNMP community strings already walked
        self.hostwide = set()     # (plugin, domain, vhost) of host-wide plugins already started
        self.lost = set()         # tcp ports found open, then silent in the detail scan: '21/tcp'
        self.quiet = set()        # run names where printing nothing is a normal result
        self.launched = set()     # plugin run names already started (duplicate guard)
        self.advice = {}          # finding description -> what to do next (set by the scanner)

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

    def add_lead(self, host: str, source: str) -> bool:
        """Remember a hostname some tool revealed. True only the first time it is seen."""
        if host in self.leads or len(self.leads) >= MAX_LEADS:
            return False
        self.leads[host] = source
        return True

    def add_finding(self, source: str, description: str, text: str, once=None,
                    severity=None, confidence="likely") -> bool:
        """`once` is the port for findings reported once per port, whatever the line says."""
        keys = [(description, text)]
        if once is not None:
            keys.append((description, once))
        new = Finding(source, description, text,
                      severity or self.severities.get(description, "info"), confidence)
        for k in keys:
            known = self._find_keys.get(k)
            if known is not None:               # same finding again: maybe from another tool
                known.corroborate(new)
                return False
        if len(self.findings) >= MAX_FINDINGS:
            return False
        for k in keys:
            self._find_keys[k] = new
        self.findings.append(new)
        with open(self.reportdir / "findings.txt", "a", encoding="utf-8") as fh:
            fh.write(f"[{source}] {description}: {text}\n")
        fsutil.chown(self.reportdir / "findings.txt")
        return True
