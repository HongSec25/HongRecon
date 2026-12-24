"""Command line interface."""
from __future__ import annotations

import argparse
import asyncio
import os
import re
import shutil
import sys
from pathlib import Path

from . import __version__, compat, fsutil, privs as privmod
from .config import ConfigError, load as load_config, validate_option_value
from .manifest import manifest_digest, verify as verify_manifest
from .models import Target
from .scanner import Recon, validate_nmap_extra
from .targets import HOST_RE, TargetError, parse_nets, prepare
from .ui import SEP, log, startup_banner, table

DEFAULT_CONFIG = Path(__file__).resolve().parent / "data" / "plugins.json"
_PORT_TOKEN = re.compile(r"^(\d{1,5})(?:-(\d{1,5}))?$")
_FORCE = re.compile(r"^(tcp|udp)/(\d{1,5})/([a-z0-9_.+-]{1,40})(?:/(secure|insecure))?$")


# ---- argument types ----------------------------------------------------------
def ranged(lo: int, hi: int):
    def conv(text):
        try:
            v = int(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"{text!r} is not an integer")
        if not lo <= v <= hi:
            raise argparse.ArgumentTypeError(f"must be between {lo} and {hi}")
        return v
    return conv


def csv(text):
    return [x.strip() for x in text.split(",") if x.strip()]


def parse_ports(text):
    """'T:21,80,8000-8100,U:53,161' -> ('21,80,8000-8100', '53,161'). Bare list = TCP."""
    cur, tcp, udp = "T", [], []
    for raw in text.split(","):
        tok = raw.strip()
        if not tok:
            continue
        m = re.match(r"^([TUBtub]):(.*)$", tok)
        if m:
            cur, tok = m.group(1).upper(), m.group(2).strip()
        mm = _PORT_TOKEN.match(tok)
        if not mm:
            raise argparse.ArgumentTypeError(f"bad port or range {tok!r}")
        a = int(mm.group(1))
        b = int(mm.group(2) or a)
        if not (1 <= a <= 65535 and 1 <= b <= 65535 and a <= b):
            raise argparse.ArgumentTypeError(f"port out of range: {tok!r}")
        item = str(a) if a == b else f"{a}-{b}"
        if cur in "TB":
            tcp.append(item)
        if cur in "UB":
            udp.append(item)
    if not tcp and not udp:
        raise argparse.ArgumentTypeError("no ports given")
    return (",".join(tcp) or None, ",".join(udp) or None)


def parse_force(values):
    out = []
    for raw in values:
        for spec in csv(raw):
            m = _FORCE.match(spec.lower())
            port = int(m.group(2)) if m else 0
            if not m or not 1 <= port <= 65535:
                raise argparse.ArgumentTypeError(
                    f"bad --force-services {spec!r}; use tcp/80/http, tcp/443/https or tcp/8443/http/secure")
            out.append({"proto": m.group(1), "port": port, "name": m.group(3),
                        "tunnel": "ssl" if m.group(4) == "secure" else "",
                        "product": "", "version": ""})
    return out


def parse_hostnames(values) -> dict:
    """'--hostname box.htb' (all targets) or '--hostname 10.0.0.5=box.htb' (one target)."""
    out = {}
    for raw in values:
        for item in csv(raw):
            addr, sep, name = item.rpartition("=")
            key = addr.lower() if sep else "*"
            name = name.lower()
            for label, val in (("hostname", name), ("target", key if sep else "x")):
                if not HOST_RE.fullmatch(val):
                    raise argparse.ArgumentTypeError(f"--hostname: bad {label} in {item!r}")
            if re.fullmatch(r"[0-9.]+", name):
                raise argparse.ArgumentTypeError(f"--hostname: {name!r} is an IP, not a hostname")
            out.setdefault(key, set()).add(name)
    return out


def read_password(path: str) -> str:
    p = Path(path)
    try:
        mode = p.stat().st_mode
        text = p.read_text(encoding="utf-8").rstrip("\r\n")
    except OSError as exc:
        raise argparse.ArgumentTypeError(f"--password-file: {exc}")
    if mode & 0o077 and not compat.IS_WINDOWS:     # Windows reports no meaningful group/other bits
        print(f"warning: {path} is readable by other users (chmod 600 it)", file=sys.stderr)
    if not text or len(text) > 200 or re.search(r"[\x00-\x1f\x7f]", text) or text.startswith("-"):
        raise argparse.ArgumentTypeError(
            "--password-file: password must be 1-200 printable characters and not start with '-'")
    return text


def _opt_type(o):
    def conv(text):
        if o.type == "int":
            try:
                v = int(text)
            except ValueError:
                raise argparse.ArgumentTypeError(f"{text!r} is not an integer")
            if not o.lo <= v <= o.hi:
                raise argparse.ArgumentTypeError(f"must be between {o.lo} and {o.hi}")
            return str(v)
        if o.type == "choice":
            if text not in o.choices:
                raise argparse.ArgumentTypeError(f"must be one of: {', '.join(o.choices)}")
            return text
        bad = validate_option_value(text)
        if bad:
            raise argparse.ArgumentTypeError(bad)
        return text
    return conv


# ---- parsers -----------------------------------------------------------------
def build_pre_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    p.add_argument("-c", "--config", default=str(DEFAULT_CONFIG))
    p.add_argument("--add-plugins-dir", action="append", default=[])
    p.add_argument("--allow-shell", action="store_true")
    p.add_argument("--profile")
    p.add_argument("--verify")
    p.add_argument("--manifest-hash")
    return p


def build_parser(cfg) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hongrecon", allow_abbrev=False, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="HongRecon - automated service enumeration. No exploitation by default. "
                    "Only use against systems you are authorised to test.",
        epilog="examples:\n"
               "  sudo hongrecon 10.10.10.5                    full scan (root is needed for SYN and UDP scans)\n"
               "  hongrecon 10.10.10.5 --no-udp --no-full      quick scan as a normal user\n"
               "  hongrecon 10.10.10.5 --hostname box.htb      also enumerate a virtual host\n"
               "  hongrecon 10.10.10.5 --dry-run               print the commands, run nothing\n"
               "  hongrecon --check                            tools, versions and config problems\n"
               "  hongrecon --verify results/10.10.10.5        check the evidence manifest\n"
               "  hongrecon                                    interactive console")
    p.add_argument("targets", nargs="*", help="IPv4, hostname or CIDR")
    p.add_argument("-t", "--target-file", help="file with one target per line (# comments ok)")
    p.add_argument("-o", "--output", default="results", help="output directory (default: results)")
    p.add_argument("-c", "--config", default=str(DEFAULT_CONFIG), help="base plugin config JSON")
    p.add_argument("--add-plugins-dir", action="append", default=[], metavar="DIR",
                   help="extra directory of *.json plugin files (repeatable); same-name plugins override")

    g = p.add_argument_group("ports")
    g.add_argument("-p", "--ports", type=parse_ports, metavar="LIST",
                   help="custom ports, e.g. 'T:21,80,8000-8100,U:53,161' (bare list = TCP); "
                        "replaces the default scans")
    g.add_argument("--force-services", action="append", default=[], metavar="SPEC",
                   help="skip port scanning: tcp/80/http, tcp/443/https, tcp/8443/http/secure, "
                        "udp/161/snmp (repeatable or comma separated)")

    g = p.add_argument_group("scope safety")
    g.add_argument("--scope", type=csv, default=[], help="allowlist of CIDRs; targets outside are refused")
    g.add_argument("--exclude", type=csv, default=[], help="CIDRs/IPs to skip")
    g.add_argument("--allow-public", action="store_true", help="permit public IP targets")
    g.add_argument("--max-hosts", type=ranged(1, 65536), default=256, help="max targets (default 256)")
    g.add_argument("--allow-shell", action="store_true", help="permit plugins that use shell=true")

    g = p.add_argument_group("performance and limits")
    g.add_argument("-m", "--max-scans", type=ranged(1, 100), default=10,
                   help="concurrent enumeration/detail commands (10)")
    g.add_argument("-mp", "--max-port-scans", type=ranged(1, 50), default=5,
                   help="concurrent port scans, a separate pool so they never starve plugins (5)")
    g.add_argument("-mt", "--max-targets", type=ranged(1, 50), default=5, help="concurrent targets (5)")
    g.add_argument("--max-heavy", type=ranged(1, 20), default=3, help="concurrent 'heavy' tools (3)")
    g.add_argument("--min-rate", type=ranged(0, 100000), default=0, help="nmap --min-rate for -p- (0=off)")
    g.add_argument("--timeout", type=ranged(10, 86400), default=1800, help="per-command timeout, seconds")
    g.add_argument("--target-timeout", type=ranged(0, 100000), default=0,
                   help="stop scanning one target after N minutes (0=off)")
    g.add_argument("--global-timeout", type=ranged(0, 100000), default=0,
                   help="stop the whole run after N minutes (0=off)")
    g.add_argument("--max-output-mb", type=ranged(1, 4096), default=64, help="per-command output cap (64)")
    g.add_argument("--threads", type=ranged(1, 200), default=30, help="value of {threads}")
    g.add_argument("--resume", action="store_true", help="skip commands completed in a previous run")
    g.add_argument("--max-per-target", type=ranged(1, 50), default=6,
                   help="concurrent commands against ONE target, protects fragile boxes (6)")
    g.add_argument("--timing", type=ranged(0, 5), default=4, help="nmap timing template -T0..-T5 (4)")
    g.add_argument("--max-file-mb", type=ranged(0, 1000000), default=512,
                   help="size limit for files a tool writes itself, via prlimit (512, 0=off)")
    g.add_argument("--min-free-mb", type=ranged(0, 10000000), default=500,
                   help="refuse to start commands when free disk is below this (500)")

    g = p.add_argument_group("scan selection")
    g.add_argument("--top-ports", type=ranged(1, 65535), default=1000)
    g.add_argument("--udp-ports", type=ranged(1, 1000), default=20)
    g.add_argument("--deep", action="store_true",
                   help="thorough directory brute force (feroxbuster-deep) instead of the quick one")
    g.add_argument("--no-full", action="store_true", help="skip -p- scan")
    g.add_argument("--no-udp", action="store_true", help="skip UDP scan")
    g.add_argument("--nmap-extra", default="", help="extra nmap flags (validated)")
    g.add_argument("--tags", type=csv, default=[],
                   help="plugins with ALL tags of ANY group: 'web+safe,smb'")
    g.add_argument("--exclude-tags", type=csv, default=[], help="same syntax; matching plugins are skipped")
    g.add_argument("--only", type=csv, default=[], help="run only these plugins (even if disabled)")
    g.add_argument("--wordlist", action="append", default=[], metavar="KEY=PATH",
                   help="override a wordlist, e.g. dirs=/path/list.txt (repeatable)")

    g = p.add_argument_group("web hosts and triggers")
    g.add_argument("--hostname", action="append", default=[], metavar="NAME",
                   help="virtual host name sent as Host header to web services; 'IP=NAME' for one "
                        "target (repeatable). No DNS or /etc/hosts changes are made")
    g.add_argument("--no-vhost-discovery", dest="vhost_discovery", action="store_false",
                   help="do not probe web services for redirects to hostnames")
    g.add_argument("--no-triggers", dest="triggers", action="store_false",
                   help="do not run finding-triggered plugins (wpscan, joomscan, ...)")

    g = p.add_argument_group("credentials (enable authenticated plugins; never brute-forced)")
    g.add_argument("--username", help="username for authenticated plugins")
    g.add_argument("--password-file", metavar="FILE", help="file holding the password (keeps it out of shell history)")
    g.add_argument("--domain", help="domain / workgroup (default WORKGROUP)")

    g = p.add_argument_group("network and export")
    g.add_argument("--proxychains", action="store_true",
                   help="run every tool via proxychains4 (TCP connect scans only, UDP skipped)")
    g.add_argument("--cherrytree", action="store_true", help="also write report/cherrytree.ctd")

    g = p.add_argument_group("misc")
    g.add_argument("-v", "--verbose", action="store_true",
                   help="show every command as it starts (and informational findings in the summary)")
    g.add_argument("--heartbeat", type=ranged(5, 3600), default=60)
    g.add_argument("--profile", metavar="NAME",
                   help="named bundle of defaults from the config (explicit flags still win), "
                        + (", ".join(sorted(cfg.profiles)) or "none defined"))
    g.add_argument("--exam", action="store_true",
                   help="exam mode: refuse banned tools/tags and shell plugins, require --scope")
    g.add_argument("--verify", metavar="TARGET_DIR",
                   help="verify a finished run against its evidence manifest, then exit")
    g.add_argument("--manifest-hash", metavar="SHA256",
                   help="with --verify: the manifest hash printed at the end of the scan (also checks the manifest itself)")
    g.add_argument("--interactive", "--console", dest="console", action="store_true",
                   help="interactive console (set / search / run / findings); also: run with no arguments")
    g.add_argument("--check", action="store_true", help="validate config + tool availability, then exit")
    g.add_argument("--list-plugins", action="store_true")
    g.add_argument("--dry-run", action="store_true", help="print commands, execute nothing")
    g.add_argument("--version", action="version", version=f"HongRecon {__version__}")

    pg = p.add_argument_group("plugin options (--<plugin>.<option>, from the config)")
    for pl in cfg.plugins:
        for o in pl.options:
            extra = f" [{', '.join(o.choices)}]" if o.choices else ""
            pg.add_argument(f"--{pl.name}.{o.name}", dest=f"po::{pl.name}::{o.name}",
                            type=_opt_type(o), default=o.default, metavar="VALUE",
                            help=f"{o.help}{extra} (default: {o.default!r})".replace("%", "%%"))
    return p


def collect_extra_files(add_dirs, home: str) -> list:
    files = []
    user = Path(home) / ".config" / "hongrecon" / "user.json"
    if user.is_file():
        files.append(user)
    for d in add_dirs:
        dp = Path(d)
        if not dp.is_dir():
            raise ConfigError(f"--add-plugins-dir: {d} is not a directory")
        files.extend(sorted(dp.glob("*.json")))
    return files


# ---- run ---------------------------------------------------------------------
async def _amain(args, cfg) -> int:
    privs = privmod.detect()
    recon = Recon(args, cfg, privs)      # created inside the loop (semaphores)

    if args.exam:
        problems = recon.exam_violations()
        if not args.scope:
            problems.append("--exam requires --scope (an allowlist of the exam network)")
        if args.allow_shell:
            problems.append("--allow-shell is not permitted in exam mode")
        if problems:
            print("exam mode refused to start:\n  - " + "\n  - ".join(problems), file=sys.stderr)
            return 2
        print("exam mode: banned tools/tags and shell plugins excluded, scope enforced.")

    if args.check:
        problems = recon.preflight()
        rows = recon.tool_report()
        print("\ntools:")
        for line in table(["TOOL", "STATE", "VERSION", "USED BY"],
                          [[b, "ok" if path else "MISSING", (ver or ("-" if path else ""))[:60],
                            ", ".join(names[:3]) + (f" +{len(names) - 3}" if len(names) > 3 else "")]
                           for b, path, ver, names in rows]):
            print("  " + line)
        rooted = sorted(p.name for p in recon.plugins if p.root)
        if rooted:
            note = "" if privs.is_root else "  (not root: these will not run; use sudo)"
            print(f"\nplugins that need root: {', '.join(rooted)}{note}")
        print("\nconfig layers:\n  " + "\n  ".join(cfg.sources))
        print(f"{len(cfg.plugins)} plugin(s) defined, {len(recon.plugins)} selected, "
              f"{problems} issue(s).")
        return 0

    specs = list(args.targets)
    if args.target_file:
        try:
            specs += Path(args.target_file).read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            print(f"cannot read target file: {exc}", file=sys.stderr)
            return 2
    if not specs:
        print("no targets given. Examples:\n"
              "  hongrecon 10.10.10.5                 scan one host\n"
              "  hongrecon 10.10.10.0/24 --scope 10.10.10.0/24\n"
              "  hongrecon                            open the interactive console\n"
              "  hongrecon --help                     every option", file=sys.stderr)
        return 2
    try:
        scope = parse_nets(args.scope, "--scope")
        exclude = parse_nets(args.exclude, "--exclude")
        addrs = await prepare(specs, max_hosts=args.max_hosts, allow_public=args.allow_public,
                              scope=scope, exclude=exclude)
    except TargetError as exc:
        print(f"target error:\n{exc}", file=sys.stderr)
        return 2

    if not args.dry_run and recon.runner.which("nmap") is None:
        print("error: nmap is not installed, so nothing can be scanned.\n"
              "  install it:  sudo apt install -y nmap   (or run scripts/install_kali.sh)\n"
              "  to see what would run without it:  --dry-run", file=sys.stderr)
        return 2

    base = Path(args.output).resolve()
    if base.is_symlink() or (base.exists() and not base.is_dir()):
        print(f"bad output directory: {base}", file=sys.stderr)
        return 2
    if privs.is_root and privs.can_drop:
        fsutil.set_owner(privs.uid, privs.gid)
    fsutil.mkdir(base)
    log.open(base / "hongrecon.log")
    fsutil.chown(base / "hongrecon.log")

    log.verbose = args.verbose
    if not compat.IS_LINUX and not args.dry_run:
        print(f"warning: running on {sys.platform}. HongRecon is validated on Kali/Linux only; most "
              f"enumeration tools are Linux programs. --dry-run, --check, --list-plugins, --verify and "
              f"reports work everywhere.", file=sys.stderr)
    status_hint = "Ctrl+\\ status table" if compat.status_signals() else "no status signal on this platform"
    if log.console:                       # the console already showed its banner
        log.tag("info", f"Starting scan (pid {os.getpid()}). {status_hint} {SEP} Ctrl+C stop")
    elif log.tty:
        for line in startup_banner("CLI", __version__, len(cfg.plugins), len(recon.plugins),
                                   privs.is_root):
            log.raw(line, "title")
        log.raw("")
        status = "Ctrl+\\ status  |  " if compat.status_signals() else ""
        log.raw(f"PID {os.getpid()}  |  {status}Ctrl+C stop  |  -v show commands", "dim")
    else:
        print(f"HongRecon {__version__} - only scan systems you are authorised to test.")
        extra = (f"press Ctrl+\\ (or `kill -USR1 {os.getpid()}`) for a status table, "
                 if compat.status_signals() else "")
        print(f"pid {os.getpid()}: {extra}Ctrl+C to stop.")
    log.raw("")
    recon.preflight()
    targets = [Target(a, base) for a in addrs]
    log("info", "main", f"{len(targets)} target(s), {len(recon.plugins)} plugin(s), output: {base}")
    try:
        return await recon.run(targets, base)
    finally:
        log.close()


def _fail(msg: str) -> int:
    print(msg, file=sys.stderr)
    return 2


def main(argv=None) -> int:
    if sys.version_info < (3, 9):
        return _fail("Python 3.9+ required.")
    os.umask(0o077)          # results contain sensitive data: owner-only
    argv = sys.argv[1:] if argv is None else list(argv)
    head = argv[: argv.index("--")] if "--" in argv else argv    # nothing after '--' is a flag
    if "--version" in head:              # must work even if the config cannot be loaded
        print(f"HongRecon {__version__}")
        return 0
    flag = next((f for f in ("--console", "--interactive") if f in head), None)
    if flag or (not argv and sys.stdin.isatty() and sys.stdout.isatty()):
        from .console import run_console    # `hongrecon` alone on a terminal opens the console
        rest = list(argv)
        if flag:
            rest.remove(flag)
        return run_console(rest)

    # stage 1: find config layers (plugin options depend on them)
    pre, _ = build_pre_parser().parse_known_args(argv)
    if pre.verify:                       # needs no config
        count, problems = verify_manifest(pre.verify, pre.manifest_hash)
        if problems:
            print("\n".join(problems), file=sys.stderr)
            print(f"VERIFY FAILED: {len(problems)} problem(s)", file=sys.stderr)
            return 1
        digest = manifest_digest(Path(pre.verify).resolve())
        print(f"OK: {count} file(s) match the evidence manifest")
        print(f"manifest sha256: {digest}" + ("" if pre.manifest_hash else
              "  (pass --manifest-hash with the value noted at scan time to also check the manifest itself)"))
        return 0
    try:
        extra = collect_extra_files(pre.add_plugins_dir, privmod.detect().home)
        cfg = load_config(pre.config, pre.allow_shell, extra)
    except ConfigError as exc:
        return _fail(f"config error:\n{exc}")

    # stage 2: full parse with plugin options
    parser = build_parser(cfg)
    if pre.profile:
        if pre.profile not in cfg.profiles:
            return _fail(f"--profile: unknown {pre.profile!r}. Known: {', '.join(sorted(cfg.profiles)) or 'none'}")
        parser.set_defaults(**cfg.profiles[pre.profile])   # explicit flags still override
    args = parser.parse_args(argv)

    try:
        args.nmap_extra = validate_nmap_extra(args.nmap_extra)
        args.force_services = parse_force(args.force_services)
    except (ValueError, argparse.ArgumentTypeError) as exc:
        return _fail(str(exc))

    args.custom_ports = args.ports is not None
    args.tcp_ports, args.udp_ports_list = args.ports if args.ports else (None, None)
    if args.force_services and args.custom_ports:
        return _fail("--ports and --force-services cannot be combined")

    try:
        args.hostnames = parse_hostnames(args.hostname)
        args.password = read_password(args.password_file) if args.password_file else None
        for label, val in (("--username", args.username), ("--domain", args.domain)):
            bad = validate_option_value(val) if val else None
            if bad:
                return _fail(f"{label}: {bad}")
    except argparse.ArgumentTypeError as exc:
        return _fail(str(exc))
    if bool(args.username) != bool(args.password):
        return _fail("--username and --password-file must be given together")
    if args.proxychains:
        args.no_udp = True

    args.plugin_options = {}
    for pl in cfg.plugins:
        for o in pl.options:
            args.plugin_options.setdefault(pl.name, {})[o.name] = getattr(args, f"po::{pl.name}::{o.name}")

    for item in args.wordlist:
        key, _, path = item.partition("=")
        if key not in cfg.wordlists or not path:
            return _fail(f"--wordlist {item!r}: use KEY=PATH with KEY one of {sorted(cfg.wordlists)}")
        if not os.path.isfile(path):
            return _fail(f"--wordlist {key}: file not found: {path}")
        cfg.wordlists[key] = os.path.abspath(path)
        cfg.wordlist_exists[key] = True

    known_names = {p.name for p in cfg.plugins}
    known_tags = {t for p in cfg.plugins for t in p.tags}
    for label, values, known in (("--only", args.only, known_names),
                                 ("--tags", [t for v in args.tags for t in v.split("+")], known_tags),
                                 ("--exclude-tags", [t for v in args.exclude_tags for t in v.split("+")], known_tags)):
        unknown = [v for v in values if v not in known]
        if unknown:
            return _fail(f"{label}: unknown {', '.join(unknown)}. Known: {', '.join(sorted(known))}")

    if args.list_plugins:
        for p in cfg.plugins:
            opts = " options=" + ",".join(o.name for o in p.options) if p.options else ""
            tool = p.tokens[0] if p.command and not p.shell and p.tokens else ""
            have = "" if not tool else (" tool=ok" if shutil.which(tool) else " tool=MISSING")
            about = f"  # {p.description}" if p.description else ""
            print(f"[{'on ' if p.enabled else 'off'}] {p.name:<20} prio={p.priority} "
                  f"services={list(p.services)} ports={list(p.ports)} proto={p.proto or 'any'} "
                  f"tags={sorted(p.tags)}{' heavy' if p.heavy else ''}{opts}{have}{about}")
        return 0

    if args.max_scans > 30:
        print("note: --max-scans > 30 can overwhelm small VMs and the target", file=sys.stderr)
    try:
        return asyncio.run(_amain(args, cfg))
    except KeyboardInterrupt:
        return 130
