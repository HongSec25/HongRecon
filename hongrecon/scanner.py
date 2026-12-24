"""Orchestrator: discovery -> service detection -> enumeration plugins."""
from __future__ import annotations

import asyncio
import ipaddress
import os
import subprocess
import re
import shlex
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import AsyncExitStack
from urllib.parse import urlsplit

from . import compat, fsutil
from .config import Config, Plugin, validate_option_value
from .manifest import manifest_digest, write_manifest
from .models import Target
from .nmapxml import parse as parse_xml, shown as service_text
from .report import command_problems, next_steps, write_index, write_reports
from .runner import Runner, clean_output
from .targets import HOST_RE
from .topports import compress, top_tcp_ports
from .ui import ARROW, SEP, log, rule, sanitize, table, term_width

# UDP services that have enumeration plugins but are not all in nmap's top-20 UDP list (IPMI, for one).
# Scanned in addition to the top ports, with more retries: UDP replies are easily lost on a VPN.
KEY_UDP_PORTS = "53,69,123,137,161,500,623,1434"
MAX_COMMUNITIES = 3        # SNMP community strings found by onesixtyone that get their own walk
_COMMUNITY_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}) \[([A-Za-z0-9_.@!#%^&*+=:,-]{1,40})\]")
MAX_AUTO_VHOSTS = 6
MAX_AUTO_DOMAINS = 2     # each one starts heavy plugins, and redirects are attacker-controlled
_SECOND_LEVEL = {"ac", "co", "com", "edu", "gov", "net", "org"}
_SEV_ORDER = {"high": 0, "medium": 1, "info": 2}
_SEV_LABEL = {"high": "HIGH", "medium": "MED", "info": "INFO"}
_SEV_STYLE = {"high": "high", "medium": "med", "info": "low"}
_SRC_RE = re.compile(r"^(tcp|udp)_(\d+)_(.+)$")
_NEEDS_VERSION = {"ssh", "smb", "http", "https", "mysql", "mssql", "smtp", "imap", "pop3", "dns", "ldap",
                  "rdp", "vnc", "redis", "mongodb", "postgresql"}   # these normally announce a product
_SCRIPT_RE = re.compile(r"^\|[_ ]?([A-Za-z0-9][\w.-]*):(?:\s|$)")   # top-level nmap script line


def finding_where(source: str) -> str:
    """'tcp_8080_whatweb' -> '8080/tcp whatweb'; 'tcp_quick_detail@21/tcp' -> '21/tcp tcp_quick_detail'."""
    scan, at, port = source.partition("@")
    if at:
        if port.startswith("host:"):
            return f"host {port[5:]}"        # a host-level nmap script: name the script
        return f"{port} {scan}"
    m = _SRC_RE.match(source)
    return f"{m.group(2)}/{m.group(1)} {m.group(3)}" if m else source

# nmap flags that would break our own output handling / scan layout
_DENIED_NMAP = ("-oA", "-oN", "-oX", "-oG", "-oS", "-iL", "-iR", "--resume", "--datadir",
                "--interactive", "--top-ports", "-p", "-F", "--stylesheet", "--webxml")


def validate_nmap_extra(value: str) -> list:
    try:
        toks = shlex.split(value)
    except ValueError as exc:
        raise ValueError(f"--nmap-extra not parseable: {exc}")
    for tok in toks:
        base = tok.split("=", 1)[0]
        if base in _DENIED_NMAP or base.startswith("-p") \
                or base[:3] in ("-oA", "-oN", "-oX", "-oG", "-oS", "-iL", "-iR"):
            raise ValueError(f"--nmap-extra: {tok!r} conflicts with HongRecon's own nmap options")
    return toks


def tag_groups(values) -> list:
    """'--tags web+safe,smb' -> [{web,safe}, {smb}]; a plugin matches if it has ALL tags of ANY group."""
    return [frozenset(v.split("+")) for v in values]


def is_secure(s: dict, svc: str) -> bool:
    return s["tunnel"] == "ssl" or svc in ("https", "ldaps")


def host_from_location(value: str, own_address: str):
    """Hostname from a redirect Location header, or None. The value is attacker-controlled,
    so only clean DNS names are accepted (never IPs, never our own address)."""
    try:
        host = urlsplit(value.strip()).hostname
    except ValueError:
        return None
    if not host:
        return None
    host = host.lower()
    if len(host) > 100 or host in (own_address, "localhost") or not HOST_RE.fullmatch(host):
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        return host


def base_domain(host: str):
    """'portal.box.htb' -> 'box.htb'. None for IP addresses and single-label names."""
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    labels = host.lower().rstrip(".").split(".")
    if len(labels) < 2:
        return None
    keep = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL else 2
    return ".".join(labels[-keep:])


# Hostnames other tools reveal: TLS certificates, SMB/NTLM/LDAP domain info, nmap's redirect notice.
_LEAD_RES = (
    re.compile(r"commonname=([a-z0-9_.*-]+)"),                                   # ssl-cert Subject
    re.compile(r"\bdns:([a-z0-9_.*-]+)"),                                         # ssl-cert SAN
    re.compile(r"\b(?:fqdn|dns_computer_name|dns_domain_name|dns_tree_name|dnshostname)\s*[:=]\s*"
               r"([a-z0-9_.-]+)"),                                                # smb / ntlm / ldap
    re.compile(r"\bdomain name:\s*([a-z0-9_.-]+)"),                               # smb-os-discovery
    re.compile(r"did not follow redirect to (\S+)"),                              # http-title
)
_JUNK_NAMES = ("localhost", "localdomain", "example.com", "example.org", "example.net", "invalid")


def lead_names(line: str, own_address: str) -> list:
    """Hostnames named in one line of tool output, for follow-up checks. The line is
    attacker-controlled: only clean dotted DNS names come out, never IPs or our own address."""
    low = line.lower()
    if len(low) > 2000 or not any(k in low for k in
                                  ("commonname=", "dns:", "fqdn", "dns_", "dnshostname", "domain name:",
                                   "did not follow redirect")):
        return []
    found = []
    for rx in _LEAD_RES:
        for m in rx.finditer(low):
            value = m.group(1)
            if "redirect" in rx.pattern:
                host = host_from_location(value, own_address)
            else:
                host = value.removeprefix("*.").strip(".")
            if (host and "." in host and len(host) <= 100 and host != own_address
                    and HOST_RE.fullmatch(host) and not host.endswith(_JUNK_NAMES)
                    and not re.fullmatch(r"[0-9.]+", host) and host not in found):
                found.append(host)
    return found


_NAME = r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*"
_RECORD_RES = (re.compile(rf"^({_NAME})\.\s+\d+\s+in\s+(?:a|aaaa|cname)\s"),     # dig axfr
               re.compile(rf"^\s*\[[*+]\]\s+(?:a|aaaa|cname)\s+({_NAME})\s"))    # dnsrecon
_VHOST_RE = re.compile(rf"(?:^|\s)({_NAME})(?::\d+)?\s+\(?status:\s*(\d{{3}})\)?\s*\[size:\s*(\d+)\]")
# 404 counts: API-style hosts often have no front page (wildcard 404s share a size and are dropped).
# 400 does not: it is what servers answer for names that are not valid.
_LIVE_STATUS = {"200", "204", "301", "302", "307", "308", "401", "403", "404"}


def names_from_output(text: str, domain: str, kind: str) -> list:
    """Subdomains of `domain` listed in a zone transfer or vhost scan. The text is
    attacker-controlled: only clean names under that domain are returned.

    A server that answers for any name would "find" the whole wordlist, so identical
    vhost responses are dropped, and a very long list of hits is ignored entirely."""
    text = re.sub(r"\[\d*k", " ", text.lower())      # leftovers of "erase line" escapes
    if kind == "vhost-scan":
        hits = {}
        for line in text.splitlines():
            m = _VHOST_RE.search(line)
            if m and m.group(2) in _LIVE_STATUS:
                hits[m.group(1)] = (m.group(2), m.group(3))
        same = Counter(hits.values())
        found = [name for name, answer in hits.items() if same[answer] <= 3]
        if len(found) > 15:
            return []
    else:
        found = [m.group(1) for line in text.splitlines() for rx in _RECORD_RES
                 for m in [rx.match(line)] if m]
    return list(dict.fromkeys(
        n for n in found
        if n.endswith("." + domain) and len(n) <= 100 and HOST_RE.fullmatch(n)))


def searchsploit_command(product: str, version: str):
    """A lookup to suggest for a product and version (never run). Both come from the target's
    banner, so every word is reduced to a safe set, cannot start with '-' and is quoted."""
    def words(text):
        return [w for w in (x.lstrip("-") for x in re.findall(r"[A-Za-z0-9._+-]+", text)) if w]

    name, ver = words(product), words(version)
    if not name or not ver or not any(c.isdigit() for c in ver[0]):
        return None          # without a version the result list is too long to be useful
    # "Apache httpd" is listed as "Apache ..." / "Apache HTTP Server", so drop the daemon word
    name = [w for w in name if w.lower() not in ("httpd", "smbd", "ftpd", "smtpd")] or name
    return "searchsploit " + " ".join(shlex.quote(w) for w in [*name[:3], ver[0]])


_PORT_LINE_RE = re.compile(r"^(\d{1,5})/(tcp|udp)\s+open")
_OPEN_RE = re.compile(r"^Discovered open port (\d{1,5})/(tcp|udp) on ")


def exam_violations(plugins, banned_tools, banned_tags) -> list:
    """Reasons the selected plugins are not allowed in --exam mode (never silently skipped)."""
    out = []
    for p in plugins:
        if p.shell:
            out.append(f"{p.name}: shell plugins are not allowed in exam mode")
            continue
        binary = os.path.basename(p.tokens[0]) if p.tokens else ""
        if binary in banned_tools:
            out.append(f"{p.name}: '{binary}' is on the exam-mode banned tool list")
        bad = sorted(p.tags & banned_tags)
        if bad:
            out.append(f"{p.name}: tag(s) {', '.join(bad)} are banned in exam mode")
    return out


# program -> Kali/Debian package, where the two names differ
_APT_NAMES = {"dig": "dnsutils", "snmpwalk": "snmp", "snmpbulkwalk": "snmp", "ldapsearch": "ldap-utils", "showmount": "nfs-common",
              "rpcinfo": "rpcbind", "rpcclient": "smbclient", "redis-cli": "redis-tools"}


def apt_hint(binaries, need_wordlists: bool = False) -> str:
    """One `sudo apt install` line for missing programs ('' if nothing is missing)."""
    packages = {_APT_NAMES.get(b, b) for b in binaries if re.fullmatch(r"[a-z0-9][a-z0-9+._-]*", b)}
    if need_wordlists:
        packages.add("seclists")
    return "sudo apt install -y " + " ".join(sorted(packages)) if packages else ""


# how to ask a program for its version, where it is not `--version`
_VERSION_ARGS = {"dig": ["-v"], "ldapsearch": ["-VV"], "snmpbulkwalk": ["-V"], "whatweb": ["--version"],
                 "rpcclient": ["--version"], "smbclient": ["--version"], "sslscan": ["--version"],
                 "curl": ["--version"], "joomscan": ["--version"]}
_VERSION_RE = re.compile(r"\d+(?:\.\d+)+[\w.+~-]*")
_LOG_PREFIX = re.compile(r"^\d{4}-\d\d-\d\d[T ][\d:.+-]+\s+[A-Z]+\s+")     # "2026-12-24T08:10:30-0500 INFO "


def probe_version(path: str, binary: str, env: dict, timeout: float = 8.0) -> str:
    """First useful line of `<tool> --version`, or '' when the tool does not say. Runs without a
    shell and without input; only used by --check, never during a scan."""
    try:
        out = subprocess.run([path, *_VERSION_ARGS.get(binary, ["--version"])], env=env, timeout=timeout,
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             check=False).stdout.decode("utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        return "no answer"
    except (OSError, ValueError):
        return ""
    for line in clean_output(out).splitlines():       # some tools colour their output even when piped
        line = sanitize(_LOG_PREFIX.sub("", line.strip()), 90)
        if line and _VERSION_RE.search(line) and not line.lower().startswith(("usage", "error")):
            return line
    return ""


def host_header(host: str, port: int) -> str:
    return f"Host: {host}" if port in (80, 443) else f"Host: {host}:{port}"


class Recon:
    def __init__(self, opts, cfg: Config, privs):
        self.opts = opts
        self.cfg = cfg
        self.privs = privs
        self.runner = Runner(opts, privs)
        self.plugins = [p for p in cfg.plugins if self._selected(p)]
        self.substituted = self._apply_fallbacks()      # [(missing plugin, replacement)]
        self.syn = "-sT" if (opts.proxychains or not privs.is_root) else "-sS"
        self.creds = {"username": opts.username, "password": opts.password,
                      "domain": opts.domain or "WORKGROUP"}
        self.secrets = (opts.password,) if opts.password else ()
        self.targets: list = []
        self._signalled = False
        self._glimits = {}       # plugin -> global instance semaphore
        self._tlimits = {}       # (target, plugin) -> per-target instance semaphore
        self._hint_logged = set()
        # explicit top-N list: quick scan uses it, the full scan excludes exactly the same ports
        ports = None if opts.custom_ports else top_tcp_ports(opts.top_ports)
        self.quick_spec = compress(ports) if ports else None

    # ---- selection / preflight -------------------------------------------
    def _selected(self, p: Plugin) -> bool:
        o = self.opts
        if o.only:
            return p.name in o.only
        enabled = p.enabled
        if getattr(o, "deep", False):          # swap the quick directory scan for the thorough one
            if p.name == "feroxbuster":
                return False
            enabled = enabled or p.name == "feroxbuster-deep"
        if not enabled:
            return False
        if o.tags and not any(g <= p.tags for g in tag_groups(o.tags)):
            return False
        if o.exclude_tags and any(g <= p.tags for g in tag_groups(o.exclude_tags)):
            return False
        return True

    def _apply_fallbacks(self) -> list:
        """Replace a selected plugin whose program is missing with its first installed fallback.
        Not with --only: what the user named is what the user gets."""
        if self.opts.only:
            return []
        by_name = {p.name: p for p in self.cfg.plugins}
        banned = tag_groups(self.opts.exclude_tags) if self.opts.exclude_tags else []
        swapped = []
        for p in list(self.plugins):
            if not p.fallback or p.shell or not p.tokens or self.runner.which(p.tokens[0]):
                continue
            for name in p.fallback:
                alt = by_name.get(name)
                if (alt is None or alt in self.plugins or not alt.tokens
                        or any(g <= alt.tags for g in banned) or not self.runner.which(alt.tokens[0])):
                    continue
                self.plugins[self.plugins.index(p)] = alt
                swapped.append((p, alt))
                break
        return swapped

    def _pointless(self, p: Plugin, s: dict) -> bool:
        """Brute forcing Windows' own HTTP listeners (WinRM and friends) finds nothing."""
        return (p.heavy and s["port"] in (5985, 5986, 47001) and "HTTPAPI" in s["product"]
                and p.name not in self.opts.only)

    def _triggered(self, p: Plugin) -> bool:
        """Finding-triggered plugins only run after a matching finding (unless named with --only)."""
        return bool(p.triggered_by) and p.name not in self.opts.only

    def preflight(self) -> int:
        """Warn about missing tools / wordlists before the scan, not mid-scan."""
        problems = 0
        if self.runner.which("nmap") is None:
            log("err", "preflight", "nmap is required but not installed")
            problems += 1
        if self.opts.proxychains and self.runner.which("proxychains4") is None:
            log("err", "preflight", "--proxychains needs proxychains4 (sudo apt install proxychains4)")
            problems += 1
        if self.opts.vhost_discovery and self.runner.which("curl") is None:
            log("warn", "preflight", "curl missing: redirect/vhost discovery disabled")
            problems += 1
        by_bin = {}
        for p in self.plugins:
            if p.command and not p.shell and p.tokens:
                if self.runner.which(p.tokens[0]) is None:
                    by_bin.setdefault(p.tokens[0], []).append(p.name)
            for wl in p.wordlists:
                if not self.cfg.wordlist_exists.get(wl, False):
                    log("warn", "preflight", f"plugin {p.name}: wordlist '{wl}' not found "
                                             f"({self.cfg.wordlists.get(wl)}); use --wordlist {wl}=PATH")
                    problems += 1
        for b, names in sorted(by_bin.items()):
            log("warn", "preflight", f"'{b}' not installed -> plugins skipped: {', '.join(names)}")
            problems += 1
        for old, new in self.substituted:
            log("warn", "preflight", f"'{old.tokens[0]}' not installed -> using {new.name} instead of {old.name}")
        wanted = set(by_bin) | {old.tokens[0] for old, _new in self.substituted}
        if self.runner.which("nmap") is None:
            wanted.add("nmap")
        no_wordlist = any(not self.cfg.wordlist_exists.get(wl, False) for p in self.plugins for wl in p.wordlists)
        hint = apt_hint(wanted, no_wordlist)
        if hint:
            log("info", "preflight", f"to install what is missing: {hint}")
        if not self.privs.is_root and not self.opts.proxychains:
            log("warn", "preflight", "not root: TCP connect scans only, UDP skipped (use sudo)")
        elif self.privs.is_root and not self.privs.can_drop:
            log("warn", "preflight", "running as real root with no SUDO_UID: ALL tools will run as "
                                     "root. Prefer `sudo` from a normal user.")
        if self.opts.proxychains:
            log("info", "preflight", "proxychains mode: TCP connect scans, UDP skipped, tools run via proxychains4")
        if self.secrets:
            log("info", "preflight", "credentials supplied: authenticated plugins enabled; "
                                     "note the password is visible in the process list while tools run")
        log("info", "preflight", f"{len(self.plugins)} plugin(s) active, {problems} issue(s)")
        return problems

    def tool_report(self, versions: bool = True) -> list:
        """One row per program the selected plugins use: (program, path or '', version, plugins).
        Missing programs are listed too, so --check shows the complete picture."""
        by_bin = {}
        for p in self.plugins:
            if p.command and not p.shell and p.tokens:
                by_bin.setdefault(os.path.basename(p.tokens[0]) if os.path.isabs(p.tokens[0]) else p.tokens[0],
                                  []).append(p.name)
        by_bin.setdefault("nmap", [])
        paths = {b: self.runner.which(b) for b in by_bin}
        found = [b for b, path in paths.items() if path]
        ver = {}
        if versions and found:
            with ThreadPoolExecutor(max_workers=8) as pool:
                for b, v in zip(found, pool.map(lambda b: probe_version(paths[b], b, self.runner.env), found)):
                    ver[b] = v
        return [(b, paths[b] or "", ver.get(b, ""), sorted(set(by_bin[b]))) for b in sorted(by_bin)]

    def exam_violations(self) -> list:
        return exam_violations(self.plugins, self.cfg.exam_banned_tools, self.cfg.exam_banned_tags)

    # ---- task plumbing ----------------------------------------------------
    def spawn(self, t: Target, coro) -> None:
        async def wrapper():
            try:
                await coro
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log("err", t.address, f"task failed: {exc!r}")

        task = asyncio.create_task(wrapper())
        t.tasks.add(task)
        task.add_done_callback(t.tasks.discard)

    async def wait_all(self, t: Target) -> None:
        try:
            while t.tasks:
                await asyncio.wait(set(t.tasks))
        except asyncio.CancelledError:
            for task in list(t.tasks):
                task.cancel()
            raise

    async def heartbeat(self) -> None:
        while True:
            await asyncio.sleep(self.opts.heartbeat)
            if self.runner.running and not log.live:      # on a terminal the status line does this
                now = time.monotonic()
                items = ", ".join(f"{a}:{n} ({int(now - s)}s)"
                                  for a, n, s in self.runner.running.values())
                log("info", "heartbeat", f"{len(self.runner.running)} running: {items}")

    async def live(self) -> None:
        """Pinned status line: spinner, elapsed time, counters and the longest-running tools."""
        while True:
            now = time.monotonic()
            running = sorted(self.runner.running.values(), key=lambda r: r[2])
            elapsed = int(now - getattr(self, "_t0", now))
            parts = [f"{elapsed // 60:02d}:{elapsed % 60:02d}",
                     f"{len(running)} running",
                     f"{sum(len(t.results) for t in self.targets)} done",
                     f"{sum(len(t.confirmed()) for t in self.targets)} services",
                     f"{sum(len(t.findings) for t in self.targets)} findings"]
            text = f" {SEP} ".join(parts)
            if running:
                names = "  ".join(f"{n} {int(now - s)}s" for _a, n, s in running[:3])
                more = f"  +{len(running) - 3}" if len(running) > 3 else ""
                text += f"  {ARROW} {names}{more}"
            log.status(text)
            await asyncio.sleep(0.1)

    def print_status(self) -> None:
        """Ctrl+\\ (SIGQUIT) or `kill -USR1 <pid>`: show a status table without stopping anything."""
        now = time.monotonic()
        log("info", "status", "=" * 44)
        for t in self.targets:
            running = [(n, int(now - st)) for a, n, st in self.runner.running.values() if a == t.address]
            log("info", t.address, f"{len(t.services)} service(s), {len(t.findings)} finding(s), "
                                   f"{len(t.vhosts)} vhost(s), {len(running)} running, {len(t.tasks)} task(s) open")
            for n, secs in running:
                log("info", t.address, f"   running {n} ({secs}s)")

    # ---- findings and triggers -------------------------------------------
    def matcher(self, t: Target, source: str, key=None):
        patterns = self.cfg.patterns
        port = [key]          # port scans cover many ports: follow nmap's own port lines
        host_section = [False]
        prev = [""]           # previous output line: the title above an nmap "State: VULNERABLE"
        script = [""]         # nmap script whose output we are reading

        def check(line: str) -> None:
            if key is None:
                m = _PORT_LINE_RE.match(line)
                if m:
                    port[0] = (m.group(2), int(m.group(1)))
                    host_section[0] = False
                elif line.startswith("Host script results"):
                    port[0] = None
                    host_section[0] = True
            if key is None:
                m = _SCRIPT_RE.match(line)
                if m:
                    script[0] = m.group(1)
            if getattr(self.opts, "vhost_discovery", False):
                for host in lead_names(line, t.address):
                    self.on_lead(t, host, source)
            if key is not None and source.endswith("_onesixtyone"):
                m = _COMMUNITY_RE.match(line.strip())
                if m:
                    self.on_community(t, key, m.group(2))
            for p in patterns:
                if p.regex.search(line):
                    body = line.strip().lstrip("|_ \t")        # drop nmap's "|_" script decoration
                    text = sanitize(body if body else line, 300)
                    title = prev[0].strip().lstrip("|_ \t")
                    if body.startswith("State:") and title and not title.endswith(":"):
                        text = sanitize(f"{title} - {body}", 300)       # which vulnerability, not just "State"
                    once = (port[0] or ()) if p.once else None
                    where = source      # a port scan's name says nothing about the port: add it
                    if key is None and port[0]:
                        where = f"{source}@{port[0][1]}/{port[0][0]}"
                    elif key is None and host_section[0]:
                        where = f"{source}@host" + (f":{script[0]}" if script[0] else "")   # not a port
                    if t.add_finding(where, p.description, text, once, p.severity, p.confidence):
                        tag = {"high": "HIGH ", "medium": "MED  "}.get(p.severity, "")
                        log("find", t.address, f"{tag}{p.description} ({finding_where(where)}): {text}")
                    if key is not None:
                        self.on_finding(t, p.description, key)
            if line.strip():
                prev[0] = line
        return check

    def on_lead(self, t: Target, host: str, source: str) -> None:
        """A tool revealed a hostname (certificate, SMB/LDAP domain info, redirect notice). Each
        name is acted on once; it starts the web checks and the DNS plugins like a redirect would."""
        if t.add_lead(host, source):
            log("info", t.address, f"hostname {host} (from {finding_where(source)})")
            self.add_vhost(t, host)

    def on_community(self, t: Target, key, community: str) -> None:
        """onesixtyone found a community string: walk the MIB with it (the default walk only tries
        'public'). At most MAX_COMMUNITIES per target, each once, and never one that looks like an option."""
        if community == "public" or community.startswith("-") or community in t.communities \
                or len(t.communities) >= MAX_COMMUNITIES:
            return
        plugin = next((p for p in self.plugins if p.name == "snmpwalk"), None)
        entry = next((x for x in t.services if (x["proto"], x["port"]) == key), None)
        if plugin is None or entry is None or validate_option_value(community):
            return
        t.communities.add(community)
        log("info", t.address, f"SNMP community string {community!r} found: walking the MIB with it")
        self.spawn(t, self.run_plugin(t, plugin, entry, entry["service"], overrides={"community": community}))

    def on_finding(self, t: Target, description: str, key) -> None:
        """Launch plugins that declared `triggered_by` this finding, for this service only."""
        if not self.opts.triggers:
            return
        for p in self.plugins:
            if description not in p.triggered_by or not self._triggered(p):
                continue
            tk = (p.name, key[0], key[1])
            if tk in t.triggered:
                continue
            entry = next((x for x in t.services if (x["proto"], x["port"]) == key), None)
            if entry is None or not self.matches(p, entry, entry["service"]):
                continue
            t.triggered.add(tk)
            log("info", t.address, f"trigger '{description}' -> {p.name} on {key[0]}/{key[1]}")
            self.spawn(t, self.run_plugin(t, p, entry, entry["service"]))

    # ---- nmap -------------------------------------------------------------
    def _nmap_common(self, t: Target) -> list:
        args = ["-Pn", f"-T{self.opts.timing}"]
        if t.is_ip:
            args.append("-n")           # no reverse DNS: faster
        return args + self.opts.nmap_extra

    def _stream_matcher(self, t: Target, parent: str, proto: str, base):
        """Start a detail scan for ports as nmap announces them (`-v`), instead of waiting for
        the whole `-p-` scan. Ports are batched for 3 seconds to avoid one scan per port."""
        pending, state = set(), {"armed": False, "n": 0}

        async def flush():
            await asyncio.sleep(3)
            ports = sorted(pending)
            pending.clear()
            state["armed"] = False
            if ports:
                state["n"] += 1
                await self.detail(t, proto, ports, f"{parent}_live{state['n']}")

        def check(line: str) -> None:
            base(line)
            m = _OPEN_RE.match(line)
            if not m or m.group(2) != proto:
                return
            port = int(m.group(1))
            if 1 <= port <= 65535 and (proto, port) not in t.seen:
                t.seen.add((proto, port))
                pending.add(port)
                if not state["armed"]:
                    state["armed"] = True
                    self.spawn(t, flush())
        return check

    async def discover(self, t, name, scan_args, proto, allow_filtered=False, prio=0, stream=False):
        xml = t.scandir / f"{name}.xml"
        argv = ["nmap", *scan_args, "-oX", str(xml), t.address]
        matcher = self.matcher(t, name)
        if stream:
            matcher = self._stream_matcher(t, name, proto, matcher)
        res = await self.runner.run(t, name, argv, priv=True, pool="port", prio=prio,
                                    matcher=matcher)
        t.results.append(res)
        ports = parse_xml(xml, proto, allow_filtered)
        new = sorted({p["port"] for p in ports if (proto, p["port"]) not in t.seen})
        for p in new:
            t.seen.add((proto, p))
        if new:
            log("ok", t.address, f"{name}: open {proto} ports: {','.join(map(str, new))}")
            self.spawn(t, self.detail(t, proto, new, name))
        else:
            log("info", t.address, f"{name}: no new open {proto} ports")

    async def detail(self, t, proto, ports, parent):
        name = f"{parent}_detail"
        xml = t.scandir / f"{name}.xml"
        scan = "-sU" if proto == "udp" else self.syn
        argv = ["nmap", scan, *self._nmap_common(t), "-sV", "-sC",
                "-p", ",".join(map(str, ports)), "-oX", str(xml), t.address]
        res = await self.runner.run(t, name, argv, priv=True, prio=0,
                                    matcher=self.matcher(t, name))
        t.results.append(res)
        services = parse_xml(xml, proto)
        if proto == "udp":
            # no reply means "open|filtered": still probe it, but never report it as open
            confirmed = {s["port"] for s in services}
            services += [{**s, "unconfirmed": True} for s in parse_xml(xml, proto, True)
                         if s["port"] not in confirmed]
        if proto == "tcp" and not parent.endswith("_versions"):
            services = await self.retry_versions(t, ports, services, parent)
        if proto == "tcp" and services:
            # found open, then not answering the detail scan: keep it for port-based plugins
            gone = [p for p in ports if p not in {s["port"] for s in services}]
            if gone:
                t.lost.update(f"{p}/tcp" for p in gone)
                services += [{"proto": proto, "port": p, "name": "", "tunnel": "", "product": "",
                              "version": ""} for p in gone]
        if not services:   # detail scan failed: still run port-based plugins
            services = [{"proto": proto, "port": p, "name": "", "tunnel": "", "product": "",
                         "version": "", **({"unconfirmed": True} if proto == "udp" else {})}
                        for p in ports]
        self.dispatch(t, services)
        t.checked.update((proto, p) for p in ports)

    async def retry_versions(self, t, ports, services, parent):
        """Open ports that answered without a product or version (a slow banner under load):
        probe just those once more with nmap's most thorough version detection."""
        blank = sorted(s["port"] for s in services
                       if not s["product"] and not s["version"] and s["name"] != "tcpwrapped"
                       and not s.get("unrecognized"))[:10]     # nmap saw it and has no match: no retry helps
        if not blank:
            return services
        name = f"{parent}_versions"
        xml = t.scandir / f"{name}.xml"
        argv = ["nmap", self.syn, *self._nmap_common(t), "-sV", "--version-intensity", "9",
                "-p", ",".join(map(str, blank)), "-oX", str(xml), t.address]
        res = await self.runner.run(t, name, argv, priv=True, prio=0, matcher=self.matcher(t, name))
        t.results.append(res)
        better = {s["port"]: s for s in parse_xml(xml, "tcp") if s["product"] or s["version"]}
        return [{**s, **{k: better[s["port"]][k] for k in ("name", "tunnel", "product", "version")}}
                if s["port"] in better else s for s in services]

    # ---- enumeration ------------------------------------------------------
    def normalize(self, s: dict) -> str:
        name = self.cfg.aliases.get(s["name"], s["name"])
        if not name or name in ("unknown", "tcpwrapped"):
            name = self.cfg.port_hints.get(f"{s['proto']}/{s['port']}", name or "unknown")
        if name == "http" and s["tunnel"] == "ssl":
            name = "https"
        return name or "unknown"

    @staticmethod
    def matches(p: Plugin, s: dict, svc: str) -> bool:
        if p.proto and p.proto != s["proto"]:
            return False
        if p.ports and s["port"] not in p.ports:
            return False
        secure = is_secure(s, svc)
        if p.require_ssl is True and not secure:
            return False
        if p.require_ssl is False and secure:
            return False
        if p.negative_services and any(re.search(rx, svc) for rx in p.negative_services):
            return False
        if p.services and not any(re.search(rx, svc) for rx in p.services):
            return False
        return True

    def dispatch(self, t: Target, services: list) -> None:
        for s in services:
            key = (s["proto"], s["port"])
            if key in t.dispatched:
                continue
            t.dispatched.add(key)
            svc = self.normalize(s)
            t.services.append({**s, "service": svc})
            if s.get("unconfirmed"):
                log("info", t.address, f"{s['proto']}/{s['port']} -> {svc} (no reply: open or filtered)")
            else:
                log("ok", t.address, f"{s['proto']}/{s['port']} -> {svc} {s['product']} {s['version']}".rstrip())
            lookup = searchsploit_command(s["product"], s["version"])
            if lookup:
                t.manual.append(("searchsploit", f"{s['proto']}/{s['port']}", lookup))
            for vn in getattr(self.cfg, "version_notes", ()):
                if s["product"] and vn.product.search(s["product"]) \
                        and (vn.version is None or vn.version.search(s["version"])):
                    note = (f"{s['port']}/{s['proto']}", vn.note)
                    if note not in t.notes:
                        t.notes.append(note)
            web = svc in ("http", "https")
            if web:
                t.web_services.append((s, svc))
                if self.opts.vhost_discovery:
                    self.spawn(t, self.probe_redirect(t, s, svc))
            for p in self.plugins:
                if self._triggered(p) or not self.matches(p, s, svc):
                    continue
                # a silent port only gets checks written for UDP (SNMP, TFTP), not TCP tools
                if s.get("unconfirmed") and p.proto != "udp":
                    continue
                if self._pointless(p, s):
                    self._hint_once(f"mgmt:{s['port']}", f"{s['proto']}/{s['port']} is a Windows system "
                                                         f"listener: skipping brute-force plugins")
                    continue
                auto = self._auto_option(p)
                if auto:        # runs once per discovered domain; add_vhost covers later ones
                    if not t.domains:
                        self._hint_once(f"dom:{p.name}", f"{p.name}: starts when a hostname is "
                                                         f"found (or set --{p.name}.{auto})")
                    for domain in t.domains:
                        self.spawn(t, self.run_plugin(t, p, s, svc, domain=domain))
                    continue
                self.spawn(t, self.run_plugin(t, p, s, svc))
                if web and p.vhosts:
                    for host in sorted(t.vhosts):
                        self.spawn(t, self.run_plugin(t, p, s, svc, host=host))

    # ---- virtual hosts ----------------------------------------------------
    def _auto_option(self, p: Plugin):
        """Name of a required option that a discovered domain fills, unless the user set it."""
        if not self.opts.vhost_discovery:
            return None
        # the command line lists every option, with "" for the ones the user did not set
        given = self.opts.plugin_options.get(p.name, {})
        return next((o.name for o in p.options
                     if o.auto == "domain" and o.name in p.requires and not given.get(o.name)), None)

    def add_domain(self, t: Target, host: str, user: bool = False) -> None:
        """Start the DNS / vhost plugins for a new domain. They still only talk to the target
        address; the name is used in the query or Host header."""
        domain = base_domain(host)
        if not domain or domain in t.domains or (not user and len(t.domains) >= MAX_AUTO_DOMAINS):
            return
        t.domains.append(domain)
        for s in list(t.services):
            for p in self.plugins:
                if self._auto_option(p) and not self._triggered(p) and self.matches(p, s, s["service"]):
                    self.spawn(t, self.run_plugin(t, p, s, s["service"], domain=domain))

    def add_vhost(self, t: Target, host: str, user: bool = False) -> None:
        if host in t.vhosts or (not user and len(t.vhosts) >= MAX_AUTO_VHOSTS):
            return
        t.vhosts.add(host)
        log("ok", t.address, f"virtual host: {host} (sent as Host header, no DNS or /etc/hosts change)")
        for s, svc in t.web_services:
            for p in self.plugins:
                if (p.vhosts and not self._triggered(p) and not self._pointless(p, s)
                        and self.matches(p, s, svc)):
                    self.spawn(t, self.run_plugin(t, p, s, svc, host=host))
        self.add_domain(t, host, user)

    def follow_names(self, t: Target, source: str, domain: str, kind: str) -> None:
        """Run the web checks for hostnames a DNS or vhost plugin found. Connections still
        go only to the target address, whatever the name resolves to elsewhere."""
        text = ""
        for filename in (f"{source}.txt", f"{source}_results.log"):    # stdout and the tool's -o file
            try:
                text += (t.scandir / filename).read_text(encoding="utf-8", errors="replace") + "\n"
            except OSError:
                pass
        for host in names_from_output(text, domain, kind):
            t.add_lead(host, source)
            self.add_vhost(t, host)
            if host not in t.vhosts:
                self._hint_once(f"cap:{t.address}", f"{t.address}: more hostnames in {source}.txt than "
                                                    f"are scanned automatically (add them with --hostname)")

    async def probe_redirect(self, t: Target, s: dict, svc: str) -> None:
        """One request per web service; a redirect to a hostname reveals the virtual host name."""
        name = f"{s['proto']}_{s['port']}_redirect-probe"
        scheme = "https" if is_secure(s, svc) else "http"
        argv = ["curl", "-sk", "-m", "15", "-o", compat.NULL_DEVICE, "-D", "-",
                f"{scheme}://{t.address}:{s['port']}/"]
        res = await self.runner.run(t, name, argv, prio=1, timeout=60)
        t.results.append(res)
        try:
            text = (t.scandir / f"{name}.txt").read_text(encoding="utf-8", errors="replace")
        except OSError:
            return
        for m in re.finditer(r"(?im)^location:[ \t]*(\S+)", text):
            host = host_from_location(m.group(1), t.address)
            if host:
                t.add_lead(host, name)
                self.add_vhost(t, host)

    # ---- plugin execution -------------------------------------------------
    def _limits(self, t: Target, p: Plugin) -> list:
        sems = []
        if p.max_global_instances:
            sems.append(self._glimits.setdefault(p.name, asyncio.Semaphore(p.max_global_instances)))
        if p.max_target_instances:
            sems.append(self._tlimits.setdefault((t.address, p.name),
                                                 asyncio.Semaphore(p.max_target_instances)))
        return sems

    def _hint_once(self, key: str, message: str) -> None:
        if key not in self._hint_logged:
            self._hint_logged.add(key)
            log("info", "plugins", message)

    async def run_plugin(self, t: Target, p: Plugin, s: dict, svc: str, host=None, domain=None,
                         overrides=None) -> None:
        proto, port = s["proto"], s["port"]
        vhost = host is not None
        host = host or t.address
        name = f"{proto}_{port}_{p.name}"
        if vhost:
            name += "_vh-" + re.sub(r"[^a-z0-9.-]", "_", host)
        if domain:
            name += "_dom-" + re.sub(r"[^a-z0-9.-]", "_", domain)
        if overrides:         # e.g. a community string found by another tool: its own run name
            name += "_" + "_".join(f"{k}-{re.sub(r'[^A-Za-z0-9.-]', '_', v)}" for k, v in sorted(overrides.items()))

        if name in t.launched:         # one choke point for every path that can start a plugin
            return
        given = self.opts.plugin_options.get(p.name, {})
        values = {o.name: o.default for o in p.options}
        values.update(given)
        values.update(overrides or {})
        if domain:
            values.update({o.name: domain for o in p.options
                           if o.auto == "domain" and not given.get(o.name)})
        missing = [n for n in p.requires if not values.get(n)]
        if missing:
            self._hint_once(f"req:{p.name}", f"{p.name}: skipped (set "
                            + ", ".join(f"--{p.name}.{m}" for m in missing) + " to enable)")
            return
        if p.needs_creds and not (self.creds["username"] and self.creds["password"]):
            self._hint_once(f"cred:{p.name}", f"{p.name}: skipped (needs --username and --password-file)")
            return

        if p.host_wide:
            hw = (p.name, domain or "", host if vhost else "")
            if hw in t.hostwide:
                self._hint_once(f"hw:{t.address}", f"{t.address}: host-wide checks (commands that do not use "
                                                   f"the port, e.g. smbmap, enum4linux-ng) run once per host, "
                                                   f"not once per port")
                return
            t.hostwide.add(hw)
        t.launched.add(name)
        ctx = {
            "address": t.address, "port": str(port), "proto": proto, "service": svc,
            "scheme": "https" if is_secure(s, svc) else "http",
            "scandir": str(t.scandir), "outdir": str(t.dir), "loot": str(t.loot),
            "prefix": str(t.scandir / name), "name": name,
            "product": s["product"], "version": s["version"],
            "threads": str(self.opts.threads),
            "host": host, "hosthdr": host_header(host, port),
            "username": self.creds["username"] or "", "password": self.creds["password"] or "",
            "domain": self.creds["domain"],
        }
        ctx.update({f"wl_{k}": v for k, v in self.cfg.wordlists.items()})
        ctx.update({f"opt_{k}": v for k, v in values.items()})

        if not vhost:   # manual suggestions (display only); never contain the real password
            shown = {**ctx, "password": "<password>"}
            quoted = {k: (v if k == "password" else shlex.quote(v)) for k, v in shown.items()}
            for m in p.manual:
                t.manual.append((p.name, f"{proto}/{port}", m.format_map(quoted)))
        if not p.command:
            return
        if vhost and is_secure(s, svc) and "--connect-to" not in p.tokens:
            self._hint_once("sni", "HTTPS virtual hosts: only the curl checks put the name in the TLS "
                                   "handshake (SNI). For full coverage add it to /etc/hosts and scan the name")

        matcher = self.matcher(t, name, (proto, port)) if p.scan_output else None
        common = dict(timeout=p.timeout, heavy=p.heavy, priv=p.root, matcher=matcher,
                      prio=p.priority, secrets=self.secrets)
        async with AsyncExitStack() as stack:
            for sem in self._limits(t, p):
                await stack.enter_async_context(sem)
            if p.shell:
                quoted_all = {k: shlex.quote(v) for k, v in ctx.items()}
                res = await self.runner.run(t, name, [], shell_cmd=p.command.format_map(quoted_all), **common)
            else:
                # each template token is formatted separately: a value can never
                # become more than one argv element (no word splitting / injection)
                argv = [tok.format_map(ctx) for tok in p.tokens]
                res = await self.runner.run(t, name, argv, **common)
        t.results.append(res)
        if p.quiet_ok:
            t.quiet.add(name)
        if p.finds_names and self.opts.vhost_discovery:
            base = next((values[o.name] for o in p.options if o.auto == "domain"), "")
            if base:
                self.follow_names(t, name, base.lower(), p.finds_names)

    # ---- per-target -------------------------------------------------------
    async def scan_target(self, t: Target) -> None:
        o = self.opts
        log("info", t.address, f"starting (output: {t.dir})")

        for h in sorted(set(o.hostnames.get("*", ())) | set(o.hostnames.get(t.address, ()))):
            t.add_lead(h, "--hostname")
            self.add_vhost(t, h, user=True)       # user-supplied names: registered before services appear

        if o.force_services:
            log("info", t.address, "--force-services: skipping port scans")
            self.dispatch(t, [dict(s) for s in o.force_services])
            await self.wait_all(t)
            log("ok", t.address, "scan complete")
            return

        common = self._nmap_common(t)
        udp_allowed = not o.no_udp and not o.proxychains and (self.privs.is_root or o.dry_run)
        if o.custom_ports:
            if o.tcp_ports:
                self.spawn(t, self.discover(
                    t, "tcp_ports", [self.syn, *common, "-p", o.tcp_ports, "--open"], "tcp", prio=0))
            if o.udp_ports_list and udp_allowed:
                self.spawn(t, self.discover(
                    t, "udp_ports", ["-sU", *common, "-p", o.udp_ports_list, "--open",
                                     "--max-retries", "2"], "udp", allow_filtered=True, prio=1))
            elif o.udp_ports_list:
                log("warn", t.address, "UDP ports requested but UDP needs root (and no proxychains) - skipped")
        else:
            if self.quick_spec:
                quick = [self.syn, *common, "-p", self.quick_spec, "--open"]
            else:   # nmap-services not found: fall back to nmap's own top-N, no exclusion possible
                quick = [self.syn, *common, "--top-ports", str(o.top_ports), "--open"]
            self.spawn(t, self.discover(t, "tcp_quick", quick, "tcp", prio=0))
            if not o.no_full:
                full = [self.syn, *common, "-p-", "--open", "-v", "--max-retries", "2"]
                # The full scan also re-checks the quick scan's ports: a lost packet there must not
                # hide a port for good. It costs about 1.5% more probes; found ports are not redone.
                if o.min_rate:
                    full += ["--min-rate", str(o.min_rate)]
                self.spawn(t, self.discover(t, "tcp_full", full, "tcp", prio=1, stream=True))
            if udp_allowed:
                self.spawn(t, self.discover(
                    t, "udp_key", ["-sU", *common, "-p", KEY_UDP_PORTS, "--open", "--max-retries", "3"],
                    "udp", allow_filtered=True, prio=1))
                self.spawn(t, self.discover(
                    t, "udp_top",
                    ["-sU", *common, "--top-ports", str(o.udp_ports), "--open", "--max-retries", "2"],
                    "udp", allow_filtered=True, prio=2))
            elif not o.no_udp:
                log("warn", t.address, "UDP scan needs root and no proxychains - skipped (or use --no-udp)")
        await self.wait_all(t)
        log("ok", t.address, "scan complete")

    # ---- everything -------------------------------------------------------
    def _on_signal(self, task) -> None:
        if not self._signalled:
            self._signalled = True
            log("warn", "main", "interrupt received - stopping tools and writing partial reports")
            task.cancel()

    async def run(self, targets: list, base) -> int:
        self.targets = targets
        self._t0 = time.monotonic()
        severities = {p.description: p.severity for p in self.cfg.patterns}
        advice = {p.description: p.advice for p in self.cfg.patterns if p.advice}
        for t in targets:
            t.severities = severities
            t.advice = advice
        loop = asyncio.get_running_loop()
        main = asyncio.current_task()
        handlers = compat.install_signal_handlers(
            loop, lambda: self._on_signal(main), self.print_status)
        hb = asyncio.create_task(self.heartbeat())
        lv = asyncio.create_task(self.live()) if log.live and not self.opts.dry_run else None
        tsem = asyncio.Semaphore(self.opts.max_targets)
        target_limit = self.opts.target_timeout * 60 if self.opts.target_timeout else None
        global_limit = self.opts.global_timeout * 60 if self.opts.global_timeout else None

        async def worker(t):
            async with tsem:
                try:
                    await asyncio.wait_for(self.scan_target(t), target_limit)
                except asyncio.TimeoutError:
                    log("warn", t.address, f"--target-timeout ({self.opts.target_timeout} min) "
                                           f"reached - stopped this target, partial results kept")

        rc = 0
        try:
            results = await asyncio.wait_for(
                asyncio.gather(*(worker(t) for t in targets), return_exceptions=True), global_limit)
            for t, r in zip(targets, results):
                if isinstance(r, Exception) and not isinstance(r, asyncio.CancelledError):
                    log("err", t.address, f"scan failed: {r!r}")
        except asyncio.TimeoutError:
            log("warn", "main", f"--global-timeout ({self.opts.global_timeout} min) reached - stopping")
            rc = 124
        except asyncio.CancelledError:
            rc = 130
        finally:
            hb.cancel()
            if lv:
                lv.cancel()
            log.status("")
            self.runner.kill_all()
            compat.remove_signal_handlers(loop, handlers)
            for t in targets:
                write_reports(t, cherrytree=self.opts.cherrytree)
            write_index(base, targets)
            for t in targets:
                write_manifest(t.dir)
            fsutil.chown_tree(base)
        self.print_summary(targets)
        return rc

    def print_summary(self, targets: list) -> None:
        elapsed = int(time.monotonic() - getattr(self, "_t0", time.monotonic()))
        width = min(term_width(), 110)
        sev_of = {p.description: p.severity for p in self.cfg.patterns}
        partial = False
        log.raw("")
        log.raw(rule(f"HongRecon summary {SEP} {elapsed // 60}m{elapsed % 60:02d}s", min(width, 78)), "title")

        for t in targets:
            silent = tuple(f"udp_{p.split('/')[0]}_" for p in t.no_reply())   # no reply is expected there
            c = Counter(r.status for r in t.results)
            quiet_bad = Counter(r.status for r in t.results if not r.name.startswith(silent))
            bad = quiet_bad["failed"] + quiet_bad["timeout"] + quiet_bad["truncated"] + quiet_bad["interrupted"]
            partial = partial or bool(c["interrupted"] or c["timeout"])
            svcs = sorted(t.confirmed(), key=lambda x: (x["proto"], x["port"]))
            by_sev = Counter(sev_of.get(d, "info") for _s, d, _x in t.findings)

            log.raw("")
            log.raw(t.address, "bold")
            pending = t.unidentified()
            log.raw(f"  {len(svcs)} open service(s) {SEP} {len(t.findings)} finding(s) {SEP} "
                    f"{c['ok']} command(s) ok" + (f", {bad} not completed" if bad else ""), "dim")

            if svcs:
                log.raw("")
                rows = [[f"{s['port']}/{s['proto']}", s["service"], service_text(s)] for s in svcs[:25]]
                for line in table(["PORT", "SERVICE", "VERSION"], rows):
                    log.raw("  " + line)
                if len(svcs) > 25:
                    log.raw(f"  ... and {len(svcs) - 25} more (see the report)", "dim")
            elif not pending:
                stopped = c["interrupted"] or c["timeout"]
                log.raw("  no open ports found" + (" before the scan stopped" if stopped else ""), "warn")
                if not stopped:
                    log.raw("  if you expected some: is the target still running, and the VPN connected?", "dim")

            blank = [s for s in svcs if s["proto"] == "tcp" and not s["product"] and not s["version"]
                     and not s.get("unrecognized") and s["name"] not in ("", "unknown", "tcpwrapped")
                     and self.normalize(s) in _NEEDS_VERSION]
            if (t.lost or blank) and getattr(self.opts, "timing", 3) >= 4:
                log.raw("")
                log.raw("  some open ports gave no version: the target may be dropping probes under load "
                        "(VPN labs often do). Rerun with --profile vpn", "warn")
            if t.lost:
                log.raw("")
                log.raw("  open in discovery but silent in the detail scan: " + ", ".join(sorted(t.lost)), "warn")
                log.raw("  versions are missing for these: the host may have dropped off or be rate-limiting; "
                        "rescan them (nmap -sV -p <ports>)", "dim")

            if t.no_reply():
                log.raw("")
                log.raw("  no reply (open or filtered): " + ", ".join(t.no_reply()[:20]), "dim")
                log.raw("  UDP often gets no answer when it is filtered, so this is not a tool failure"
                        + ("; for 161/udp try by hand: snmpwalk -v2c -c public " + t.address
                           if "161/udp" in t.no_reply() else ""), "dim")

            if pending:
                partial = True
                shown_ports = ", ".join(f"{port}/{proto}" for proto, port in pending[:20])
                more = f" (+{len(pending) - 20} more)" if len(pending) > 20 else ""
                log.raw("")
                log.raw(f"  open but not identified: {shown_ports}{more}", "warn")

            if t.vhosts or t.leads:
                log.raw("")
                log.raw("  hostnames: " + ", ".join(sorted(t.vhosts | set(t.leads))[:6]), "dim")

            # ---- sensitive findings, most serious first -----------------------
            if t.findings:
                important = [f for f in t.findings if sev_of.get(f[1], "info") != "info"]
                shown = important if not log.verbose else list(t.findings)
                shown.sort(key=lambda f: _SEV_ORDER.get(sev_of.get(f[1], "info"), 2))
                log.raw("")
                head = (f"  SENSITIVE FINDINGS  {by_sev['high']} high {SEP} {by_sev['medium']} medium "
                        f"{SEP} {by_sev['info']} info")
                log.raw(head, "high" if by_sev["high"] else ("med" if by_sev["medium"] else "dim"))
                if not important:
                    log.raw("  nothing high or medium; informational items are in the report", "dim")
                dw = min(40, max((len(d) for _s, d, _x in shown), default=0))
                for f in shown[:20]:
                    s, d, x = f
                    sev = sev_of.get(d, "info")
                    where = finding_where(s)
                    prefix = f"  {_SEV_LABEL[sev]:<5} {d[:dw]:<{dw}}  {where:<24} {f.confidence:<9} "
                    room = max(10, width - len(prefix))
                    evidence = x if len(x) <= room else x[: room - 1].rstrip() + "…"
                    log.raw(prefix + evidence, _SEV_STYLE[sev])
                if len(shown) > 20:
                    log.raw(f"  ... and {len(shown) - 20} more (see the report)", "dim")
                elif important and by_sev["info"] and not log.verbose:
                    log.raw(f"  + {by_sev['info']} informational item(s) in the report (-v shows them here)", "dim")
            steps = [(sv, d, a) for sv, d, a, _n in next_steps(t) if sv != "info"]
            if steps:
                log.raw("")
                log.raw("  NEXT STEPS (by hand)", "bold")
                for sv, d, a in steps[:6]:
                    line = f"  {ARROW} {d}: {a}"
                    log.raw(line if len(line) <= width else line[: width - 1] + "…", "dim")
            if t.notes:
                log.raw("")
                log.raw("  NOTES FROM PRODUCT AND VERSION (confirm by hand)", "bold")
                for port, note in t.notes[:6]:
                    line = f"  {ARROW} {port}: {note}"
                    log.raw(line if len(line) <= width else line[: width - 1] + "…", "dim")
            problems = command_problems(t)
            if problems:
                log.raw("")
                log.raw(f"  CHECK THESE  {len(problems)} command(s) failed or returned nothing", "med")
                limit = len(problems) if log.verbose else 12
                for name, reason, detail in problems[:limit]:
                    line = f"  {name:<34} {reason}" + (f": {detail}" if detail else "")
                    log.raw(line if len(line) <= width else line[: width - 1] + "…", "dim")
                if len(problems) > limit:
                    log.raw(f"  ... and {len(problems) - limit} more (see the report, or use -v)", "dim")
            log.raw("")
            log.raw(f"  report  {t.reportdir / 'index.html'}", "dim")
            digest = manifest_digest(t.dir)
            if digest:
                log.raw(f"  evidence manifest sha256  {digest}", "dim")

        if partial:
            log.raw("")
            log.raw("! Some commands were interrupted or timed out, so results are partial. "
                    "Re-run with --resume to skip the ones that finished.", "warn")
        if self.runner.missing:
            log.raw("")
            log.raw("! Missing tools (plugins skipped): " + ", ".join(sorted(self.runner.missing)), "warn")
        log.raw("")
