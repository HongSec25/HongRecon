"""Interactive console in the style of msfconsole: set options, search plugins, run, browse results.

    $ hongrecon                      # no arguments on a terminal, or:  hongrecon --console
    hong > set targets 10.10.10.5
    hong (10.10.10.5) > search smb
    hong (10.10.10.5) > run
    hong (10.10.10.5) > findings high

Safety: a scan is started through the normal command line parser (`cli.main`), so the console can
do nothing the command line cannot. Every value is validated by the same code at `set` time and
again at `run` time, and is passed as a separate argv item (`--flag=value`, targets after `--`):
nothing goes through a shell and a value can never turn into a different flag.
"""
from __future__ import annotations

import cmd
import contextlib
import inspect
import io
import json
import os
import random
import re
import shlex
import signal
import sys
from pathlib import Path

from . import __version__, privs as privmod
from .config import ConfigError, load as load_config
from .scanner import finding_where
from .ui import log, startup_banner, table, term_width

try:
    import readline
except ImportError:                       # pragma: no cover - not available everywhere
    readline = None

# name -> (command line flag, kind, description). kinds: list, csv, multi, str, int, bool
OPTIONS = {
    "targets":       ("",                "list",  "IPs, hostnames or CIDRs to scan (required)"),
    "target_file":   ("--target-file",   "str",   "file with one target per line"),
    "output":        ("--output",        "str",   "workspace: where results are written (default results)"),
    "profile":       ("--profile",       "str",   "bundle of defaults, see 'show profiles'"),
    "scope":         ("--scope",         "csv",   "allowlist of CIDRs; targets outside are refused"),
    "exclude":       ("--exclude",       "csv",   "CIDRs or IPs to skip"),
    "ports":         ("--ports",         "csv",   "custom ports, e.g. T:21,80,U:53 (replaces the default scans)"),
    "tags":          ("--tags",          "csv",   "only plugins with these tags, e.g. web+safe,smb"),
    "exclude_tags":  ("--exclude-tags",  "csv",   "skip plugins with these tags"),
    "only":          ("--only",          "csv",   "run only these plugins (even if disabled)"),
    "hostname":      ("--hostname",      "multi", "virtual host name(s) sent as Host header to web services"),
    "username":      ("--username",      "str",   "user name for authenticated plugins"),
    "password_file": ("--password-file", "str",   "file holding the password (chmod 600)"),
    "domain":        ("--domain",        "str",   "domain name for DNS and AD plugins"),
    "timing":        ("--timing",        "int",   "nmap timing template 0-5 (default 4)"),
    "threads":       ("--threads",       "int",   "value of {threads} for tools (default 30)"),
    "timeout":       ("--timeout",       "int",   "per-command timeout in seconds (default 1800)"),
    "max_scans":     ("--max-scans",     "int",   "concurrent enumeration commands (default 10)"),
    "min_rate":      ("--min-rate",      "int",   "nmap --min-rate for the full port scan (0 = off)"),
    "top_ports":     ("--top-ports",     "int",   "ports in the quick TCP scan (default 1000)"),
    "udp_ports":     ("--udp-ports",     "int",   "ports in the UDP scan (default 20)"),
    "deep":          ("--deep",          "bool",  "thorough (slow) directory brute force instead of the quick one"),
    "no_full":       ("--no-full",       "bool",  "skip the all-ports TCP scan"),
    "no_udp":        ("--no-udp",        "bool",  "skip the UDP scan"),
    "resume":        ("--resume",        "bool",  "skip commands that finished in a previous run"),
    "dry_run":       ("--dry-run",       "bool",  "print commands, execute nothing"),
    "proxychains":   ("--proxychains",   "bool",  "run every tool through proxychains4"),
    "cherrytree":    ("--cherrytree",    "bool",  "also write a CherryTree export"),
    "verbose":       ("--verbose",       "bool",  "show every command as it starts"),
    "allow_public":  ("--allow-public",  "bool",  "permit public IP targets"),
    "exam":          ("--exam",          "bool",  "exam mode: banned tools refused, scope required"),
}
_ALIASES = {"target": "targets", "rhost": "targets", "rhosts": "targets", "host": "targets",
            "workspace": "output"}
_TRUE = {"1", "true", "yes", "on", "y"}
_FALSE = {"0", "false", "no", "off", "n"}
_SEV_ORDER = {"high": 0, "medium": 1, "info": 2}
_SEV_STYLE = {"high": "high", "medium": "med", "info": "low"}
_MAX_JSON = 8 * 1024 * 1024

COMMANDS = [
    ("Core Commands", [
        ("help", "Show this help, or details for one command (help set)"),
        ("banner", "Show the banner"),
        ("version", "Show the version"),
        ("history", "Show the commands you typed"),
        ("clear", "Clear the screen"),
        ("exit", "Leave the console (also: quit, Ctrl+D)")]),
    ("Scan Commands", [
        ("show", "show options | plugins | profiles | tags"),
        ("set", "Set an option (set targets 10.10.10.5)"),
        ("unset", "Reset one option, or all of them (unset all)"),
        ("use", "Load a profile (use gentle); 'back' unloads it"),
        ("search", "Search plugins by name, tag, service or description"),
        ("info", "Show everything about one plugin"),
        ("check", "Validate the config and look for missing tools"),
        ("dryrun", "Show what would run, execute nothing"),
        ("run", "Start the scan with the current options (alias: scan)")]),
    ("Results Commands", [
        ("workspace", "Show or change the results directory"),
        ("hosts", "Targets that have results in the workspace"),
        ("services", "Open services found (services [host])"),
        ("findings", "Findings ranked by severity (findings [host] [high|medium|info])"),
        ("report", "Where the report files of a host are"),
        ("verify", "Check a host's evidence files against its manifest")]),
]

TIPS = [
    "Use 'search web' to find plugins by name, tag or service",
    "'show options' lists everything you can set",
    "'use gentle' loads a profile for fragile targets",
    "'findings high' lists only the most serious findings",
    "'set dry_run true' then 'run' shows the commands without executing them",
    "Press Ctrl+\\ during a scan for a status table, Ctrl+C to stop cleanly",
    "'info feroxbuster' shows a plugin's command, options and requirements",
    "Tab completes commands, options, plugin names and profiles",
    "Run with sudo to enable SYN and UDP scans",
]


def _truthy(word: str):
    w = word.lower()
    if w in _TRUE:
        return True
    if w in _FALSE:
        return False
    raise ValueError(f"{word!r} is not true or false")


class Console(cmd.Cmd):
    prompt = "hong > "
    ruler = ""
    doc_header = ""

    def __init__(self, base_args=None, stdin=None):
        super().__init__(stdin=stdin)
        from . import cli                  # lazy: cli imports this module lazily as well
        self.cli = cli
        self.base = list(base_args or [])
        pre, _ = cli.build_pre_parser().parse_known_args(self.base)
        extra = cli.collect_extra_files(pre.add_plugins_dir, privmod.detect().home)
        self.cfg = load_config(pre.config, pre.allow_shell, extra)
        self.parser = cli.build_parser(self.cfg)
        self.plugins = {p.name: p for p in self.cfg.plugins}
        self.known_tags = {t for p in self.cfg.plugins for t in p.tags}
        self.v = {}                        # only what the user has set
        self.po = {}                       # plugin options set: 'plugin.option' -> value
        self.plugin_opts = {f"{p.name}.{o.name}": o for p in self.cfg.plugins for o in p.options}
        self.prompt = self._prompt()

    # ---- small helpers ---------------------------------------------------------
    def _say(self, level: str, msg) -> None:
        log.tag(level, msg)

    def _out(self, text: str = "", style: str = "") -> None:
        log.raw(text, style)

    def _table(self, headers, rows, styles=None, indent="   ") -> None:
        for i, line in enumerate(table(headers, rows)):
            style = styles[i - 2] if styles and i >= 2 else ""
            self._out(indent + line, style)

    def _heading(self, text: str) -> None:
        self._out("")
        self._out(text)
        self._out("=" * len(text))
        self._out("")

    def _split(self, arg: str):
        try:
            return shlex.split(arg)
        except ValueError as exc:
            self._say("err", f"cannot parse that: {exc}")
            return None

    @staticmethod
    def _norm(name: str) -> str:
        name = name.lower().replace("-", "_")
        return _ALIASES.get(name, name)

    def _prompt(self) -> str:
        targets = self.v.get("targets") or []
        bits = []
        if targets:
            bits.append(targets[0] if len(targets) == 1 else f"{targets[0]} +{len(targets) - 1}")
        if self.v.get("profile"):
            bits.append(self.v["profile"])
        label = "hong" + (f" ({' | '.join(bits)})" if bits else "")
        if log.color and readline:         # \001 \002 tell readline the escapes take no width
            return f"\001\033[1m\033[4m\002{label}\001\033[0m\002 > "
        return f"{label} > "

    def postcmd(self, stop, line):
        self.prompt = self._prompt()
        return stop

    def emptyline(self):                   # Enter on an empty line must not repeat the last command
        return False

    def default(self, line):
        word = line.split()[0] if line.split() else line
        self._say("err", f"Unknown command: {word}. Run the \"help\" command for more information.")

    @staticmethod
    def _show(value) -> str:
        if isinstance(value, bool):
            return "true" if value else "false"
        if isinstance(value, (list, tuple)):
            return " ".join(value)
        return str(value)

    # ---- options -----------------------------------------------------------------
    def _parse_value(self, name: str, vals: list):
        kind = OPTIONS[name][1]
        if kind == "bool":
            return _truthy(vals[0] if vals else "true")
        if not vals:
            raise ValueError(f"usage: set {name} <value>")
        if name == "targets":
            items = [t for t in re.split(r"[,\s]+", " ".join(vals)) if t]
            for t in items:
                if t.startswith("-") or len(t) > 255 or not re.fullmatch(r"[A-Za-z0-9._:/\[\]%-]+", t):
                    raise ValueError(f"bad target {t!r}")
            return items
        if kind in ("csv", "multi"):
            items = [x for x in re.split(r"[,\s]+", " ".join(vals)) if x]
            return ",".join(items) if kind == "csv" else items
        return " ".join(vals)

    def _validate(self, name: str, value):
        """Return a problem description or None, using the same rules the command line uses."""
        flag, kind, _ = OPTIONS[name]
        if name == "targets" or kind == "bool":
            return None
        if name == "profile" and value not in self.cfg.profiles:
            return f"unknown profile {value!r}. Known: {', '.join(sorted(self.cfg.profiles)) or 'none'}"
        known = {"only": set(self.plugins), "tags": self.known_tags, "exclude_tags": self.known_tags}
        if name in known:
            names = value.split(",")
            if name != "only":
                names = [t for v in names for t in v.split("+")]
            unknown = [n for n in names if n not in known[name]]
            if unknown:
                return f"unknown {', '.join(unknown)}. Known: {', '.join(sorted(known[name]))}"
        if name == "output" and Path(value).is_symlink():
            return "the output directory must not be a symlink"
        if name in ("password_file", "target_file") and not Path(value).is_file():
            return f"file not found: {value}"
        if name == "hostname":
            try:
                self.cli.parse_hostnames(value)
            except Exception as exc:       # argparse.ArgumentTypeError
                return str(exc)
            return None
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                self.parser.parse_args([f"{flag}={value}"])
        except SystemExit:
            lines = [ln for ln in err.getvalue().splitlines() if ln.strip()]
            return re.sub(r"^.*?error:\s*", "", lines[-1]) if lines else "invalid value"
        return None

    def build_argv(self, extra=(), with_targets: bool = True) -> list:
        """The exact command line this console would run. `--flag=value` keeps a value from ever
        being read as a flag, and targets come after `--` for the same reason."""
        out = list(self.base)
        for name, value in self.v.items():
            flag, kind, _ = OPTIONS[name]
            if name == "targets":
                continue
            if kind == "bool":
                if value:
                    out.append(flag)
            elif kind == "multi":
                out += [f"{flag}={x}" for x in value]
            else:
                out.append(f"{flag}={value}")
        out += [f"--{key}={value}" for key, value in self.po.items()]
        out += list(extra)
        if with_targets:
            out += ["--", *self.v.get("targets", [])]
        return out

    def do_set(self, arg):
        """set <option> <value>

        Set an option for the next scan. 'show options' lists them all.
          set targets 10.10.10.5 10.10.10.6
          set tags web+safe,smb
          set no_udp true
          set dns-zone-transfer.domain box.htb     (a plugin's own option)"""
        parts = self._split(arg)
        if parts is None:
            return
        if not parts:
            return self.do_show("options")
        if "." in parts[0]:
            return self._set_plugin_option(parts[0].lower(), parts[1:])
        name = self._norm(parts[0])
        if name not in OPTIONS:
            return self._say("err", f"Unknown option {parts[0]!r}. 'show options' lists them.")
        try:
            value = self._parse_value(name, parts[1:])
        except ValueError as exc:
            return self._say("err", str(exc))
        problem = self._validate(name, value)
        if problem:
            return self._say("err", f"{name}: {problem}")
        self.v[name] = value
        self._out(f"{name} => {self._show(value)}")

    def _set_plugin_option(self, key: str, vals: list) -> None:
        if key not in self.plugin_opts:
            return self._say("err", f"Unknown plugin option {key!r}. 'show options' lists them.")
        if not vals:
            return self._say("err", f"usage: set {key} <value>")
        value = " ".join(vals)
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                self.parser.parse_args([f"--{key}={value}"])
        except SystemExit:
            lines = [ln for ln in err.getvalue().splitlines() if ln.strip()]
            problem = re.sub(r"^.*?error:\s*", "", lines[-1]) if lines else "invalid value"
            return self._say("err", f"{key}: {problem}")
        self.po[key] = value
        self._out(f"{key} => {value}")

    def do_unset(self, arg):
        """unset <option> | all

        Put one option back to its default, or clear everything."""
        name = arg.strip()
        if name == "all":
            self.v.clear()
            self.po.clear()
            return self._out("all options cleared")
        if name.lower() in self.plugin_opts:
            self.po.pop(name.lower(), None)
            return self._out(f"{name.lower()} => default")
        name = self._norm(name)
        if name not in OPTIONS:
            return self._say("err", f"Unknown option {arg.strip()!r}. 'show options' lists them.")
        self.v.pop(name, None)
        self._out(f"{name} => default")

    def do_use(self, arg):
        """use <profile>

        Load a named profile from the config, a bundle of defaults (for example 'gentle' for
        fragile targets). Explicit options still win. 'back' unloads it."""
        name = arg.strip()
        if not name:
            return self.do_show("profiles")
        self.do_set(f"profile {shlex.quote(name)}")

    def do_back(self, arg):
        """back - unload the current profile"""
        self.v.pop("profile", None)
        self._out("profile => none")

    def do_show(self, arg):
        """show options | plugins | profiles | tags"""
        what = arg.strip().lower()
        if what == "options":
            rows = []
            for name, (_flag, kind, desc) in OPTIONS.items():
                cur = self.v.get(name)
                if cur is None:
                    cur = "false" if kind == "bool" else ("results" if name == "output" else "")
                req = "yes" if name == "targets" else ""
                rows.append([name, self._show(cur), req, desc])
            self._heading("Scan options")
            self._table(["Name", "Current Setting", "Required", "Description"], rows)
            self._out("")
            self._out("   'targets' is required unless 'target_file' is set.", "dim")
            self._heading("Plugin options")
            self._table(["Name", "Current Setting", "Description"],
                        [[key, self.po.get(key, str(o.default)), o.help]
                         for key, o in sorted(self.plugin_opts.items())])
            self._out("")
        elif what == "plugins":
            self.do_search("")
        elif what == "profiles":
            self._heading("Profiles")
            rows = [[n, ", ".join(f"{k}={self._show(v)}" for k, v in sorted(p.items())) or "-"]
                    for n, p in sorted(self.cfg.profiles.items())]
            if rows:
                self._table(["Name", "Sets"], rows)
                self._out("")
                self._out("   Load one with: use <name>", "dim")
            else:
                self._out("   no profiles defined in the config")
        elif what == "tags":
            self._heading("Plugin tags")
            counts = {}
            for p in self.cfg.plugins:
                for t in p.tags:
                    counts[t] = counts.get(t, 0) + 1
            self._table(["Tag", "Plugins"], [[t, c] for t, c in sorted(counts.items())])
        else:
            self._say("err", "Usage: show options | plugins | profiles | tags")

    def complete_show(self, text, line, begidx, endidx):
        return [w for w in ("options", "plugins", "profiles", "tags") if w.startswith(text)]

    def complete_set(self, text, line, begidx, endidx):
        parts = line[:begidx].split()
        if len(parts) <= 1:
            return [n for n in sorted(OPTIONS) + sorted(self.plugin_opts) if n.startswith(text)]
        if "." in parts[1]:
            option = self.plugin_opts.get(parts[1])
            return [c for c in (option.choices if option else ()) if c.startswith(text)]
        name = self._norm(parts[1])
        if name not in OPTIONS:
            return []
        pool = []
        if OPTIONS[name][1] == "bool":
            pool = ["true", "false"]
        elif name == "profile":
            pool = sorted(self.cfg.profiles)
        elif name == "only":
            pool = sorted(self.plugins)
        elif name in ("tags", "exclude_tags"):
            pool = sorted(self.known_tags)
        return [w for w in pool if w.startswith(text)]

    def complete_unset(self, text, line, begidx, endidx):
        return [n for n in sorted(OPTIONS) + sorted(self.po) + ["all"] if n.startswith(text)]

    def complete_use(self, text, line, begidx, endidx):
        return [n for n in sorted(self.cfg.profiles) if n.startswith(text)]

    # ---- plugins -----------------------------------------------------------------
    def do_search(self, arg):
        """search <term> [term ...]

        Plugins whose name, description, tags, services or ports contain every term.
          search smb
          search web safe"""
        terms = arg.lower().split()
        rows = []
        for p in self.cfg.plugins:
            hay = " ".join([p.name, p.description or "", " ".join(p.tags), " ".join(p.services),
                            " ".join(map(str, p.ports)), p.proto or ""]).lower()
            if all(t in hay for t in terms):
                where = ", ".join(s.strip("^$") for s in p.services) or \
                    ("port " + ",".join(map(str, p.ports)) if p.ports else "-")
                rows.append([p.name, "enabled" if p.enabled else "disabled", p.priority,
                             ", ".join(sorted(p.tags)), where])
        self._heading("Matching Plugins")
        if not rows:
            return self._out("   nothing matches")
        self._table(["Name", "Status", "Prio", "Tags", "Services"], rows)
        self._out("")
        self._out("   Details: info <name>     Run only some: set only <name>[,<name>]", "dim")

    def do_info(self, arg):
        """info <plugin>

        Everything about one plugin: what it matches, its command line, options and requirements."""
        name = arg.strip()
        p = self.plugins.get(name)
        if p is None:
            return self._say("err", f"Unknown plugin {name!r}. Try: search <term>")
        flags = [label for label, on in (("heavy", p.heavy), ("root", p.root), ("shell", p.shell),
                                         ("per-vhost", p.vhosts), ("needs credentials", p.needs_creds)) if on]
        rows = [("Name", p.name),
                ("Status", "enabled" if p.enabled else "disabled (set only " + p.name + " to run it)"),
                ("Description", p.description or "-"),
                ("Services", ", ".join(p.services) or "-"),
                ("Not for", ", ".join(p.negative_services) or "-"),
                ("Ports", ", ".join(map(str, p.ports)) or "-"),
                ("Protocol", p.proto or "any"),
                ("Priority", f"{p.priority} (0 first, 9 last)"),
                ("Tags", ", ".join(sorted(p.tags)) or "-"),
                ("Flags", ", ".join(flags) or "-"),
                ("Timeout", f"{p.timeout}s" if p.timeout else "default"),
                ("Requires", ", ".join(p.requires) or "-"),
                ("Triggered by", ", ".join(p.triggered_by) or "-"),
                ("Command", p.command or "(none, manual commands only)")]
        self._out("")
        for label, value in rows:
            self._out(f"{label:>13}: {value}")
        if p.options:
            self._out("")
            self._out(f"{'Options':>13}:")
            for o in p.options:
                extra = f" [{', '.join(o.choices)}]" if o.choices else ""
                self._out(f"{'':>15}--{p.name}.{o.name}  ({o.type}, default {o.default!r}){extra}  {o.help}")
        self._out("")

    def complete_info(self, text, line, begidx, endidx):
        return [n for n in sorted(self.plugins) if n.startswith(text)]

    complete_search = complete_info

    # ---- running -----------------------------------------------------------------
    @staticmethod
    def _ignore_signals() -> None:
        """A finished scan removes its Ctrl+\\ / USR1 handlers; the default action would kill us."""
        for name in ("SIGQUIT", "SIGUSR1"):
            with contextlib.suppress(ValueError, OSError, AttributeError):
                signal.signal(getattr(signal, name), signal.SIG_IGN)

    def _invoke(self, argv: list) -> int:
        log.console = True
        try:
            return self.cli.main(argv)
        except SystemExit as exc:          # argparse errors end here, not in the shell
            return exc.code if isinstance(exc.code, int) else 2
        except KeyboardInterrupt:
            return 130
        finally:
            self._ignore_signals()

    def do_run(self, arg):
        """run

        Start the scan with the current options (alias: scan). Ctrl+C stops it cleanly, keeps what
        it found and returns to this prompt."""
        if not (self.v.get("targets") or self.v.get("target_file")):
            return self._say("err", "No targets. Use: set targets <ip|host|cidr> [...]")
        rc = self._invoke(self.build_argv())
        if rc == 0:
            self._say("ok", "Scan finished. See: hosts, services, findings, report <host>")
        elif rc == 130:
            self._say("warn", "Scan interrupted; partial results were kept ('set resume true' continues later)")
        elif rc == 124:
            self._say("warn", "Scan stopped by --global-timeout; partial results were kept")
        else:
            self._say("err", f"The scan did not run (exit code {rc}); the message above says why")

    do_scan = do_run

    def do_dryrun(self, arg):
        """dryrun - show the commands a run would execute, without executing anything"""
        if not (self.v.get("targets") or self.v.get("target_file")):
            return self._say("err", "No targets. Use: set targets <ip|host|cidr> [...]")
        self._invoke(self.build_argv(extra=["--dry-run"]))

    def do_check(self, arg):
        """check - validate the config and look for missing tools and wordlists"""
        self._invoke(self.build_argv(extra=["--check"], with_targets=False))

    # ---- results -----------------------------------------------------------------
    def _workspace(self) -> Path:
        return Path(self.v.get("output", "results")).resolve()

    def _load(self) -> list:
        """summary.json of every host in the workspace (untrusted text: printed through log.raw)."""
        out = []
        try:
            dirs = sorted(d for d in self._workspace().iterdir() if d.is_dir() and not d.is_symlink())
        except OSError:
            return out
        for d in dirs:
            f = d / "report" / "summary.json"
            try:
                if f.is_symlink() or f.stat().st_size > _MAX_JSON:
                    continue
                data = json.loads(f.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(data, dict) and isinstance(data.get("target"), str):
                data["_dir"] = d
                out.append(data)
        return out

    def _select(self, host: str) -> list:
        data = self._load()
        if not data:
            self._say("warn", f"No results in {self._workspace()} yet. Run a scan first.")
            return []
        if host:
            data = [d for d in data if d["target"] == host]
            if not data:
                self._say("err", f"No results for {host!r}. 'hosts' lists them.")
        return data

    def do_workspace(self, arg):
        """workspace [directory]

        Show the results directory, or point the console at another one (same as 'set output')."""
        if arg.strip():
            return self.do_set(f"output {shlex.quote(arg.strip())}")
        self._out(f"workspace: {self._workspace()}  ({len(self._load())} host(s) with results)")

    def do_hosts(self, arg):
        """hosts - targets that have results in the workspace"""
        data = self._load()
        if not data:
            return self._say("warn", f"No results in {self._workspace()} yet. Run a scan first.")
        rows = []
        for d in data:
            finds = d.get("findings") if isinstance(d.get("findings"), list) else []
            high = sum(1 for f in finds if isinstance(f, dict) and f.get("severity") == "high")
            rows.append([d["target"], len(d.get("services") or []), len(finds), high,
                         "yes" if d.get("complete", True) else "partial", str(d.get("generated", ""))])
        self._heading("Hosts")
        self._table(["Address", "Services", "Findings", "High", "Complete", "Updated"], rows)
        self._out("")

    def do_services(self, arg):
        """services [host]

        Open services found, for every host or one."""
        rows = []
        for d in self._select(arg.strip()):
            for s in d.get("services") or []:
                if isinstance(s, dict):
                    rows.append([d["target"], f"{s.get('port', '?')}/{s.get('proto', '?')}",
                                 s.get("service", ""),
                                 f"{s.get('product', '')} {s.get('version', '')}".strip()])
        if not rows:
            return
        self._heading("Services")
        self._table(["Host", "Port", "Service", "Info"], rows)
        self._out("")

    def do_findings(self, arg):
        """findings [host] [high|medium|info]

        Pattern matches, most serious first. They are leads to verify, not proof.
          findings high
          findings 10.10.10.5 medium"""
        host, only = "", None
        for word in arg.split():
            if word.lower() in _SEV_ORDER:
                only = word.lower()
            else:
                host = word
        rows = []
        for d in self._select(host):
            for f in d.get("findings") or []:
                if isinstance(f, dict):
                    rows.append((str(f.get("severity", "info")), d["target"], f))
        rows = [r for r in rows if only is None or r[0] == only]
        rows.sort(key=lambda r: _SEV_ORDER.get(r[0], 2))
        if not rows:
            return self._say("info", "No findings" + (f" with severity {only}" if only else "") + ".")
        room = max(20, term_width() - 78)
        body = []
        for sev, target, f in rows:
            ev = str(f.get("text", ""))
            body.append([sev.upper(), target, str(f.get("description", "")),
                         finding_where(str(f.get("source", ""))),
                         ev if len(ev) <= room else ev[: room - 1] + "…"])
        self._heading(f"Findings ({len(rows)})")
        self._table(["Severity", "Host", "Finding", "Where", "Evidence"], body,
                    styles=[_SEV_STYLE.get(r[0], "low") for r in rows])
        self._out("")

    def complete_findings(self, text, line, begidx, endidx):
        pool = [d["target"] for d in self._load()] + list(_SEV_ORDER)
        return [w for w in pool if w.startswith(text)]

    def do_report(self, arg):
        """report <host> - where the report files of a host are"""
        for d in self._select(arg.strip()):
            rep = d["_dir"] / "report"
            self._say("info", d["target"])
            for label, name in (("html", "index.html"), ("summary", "summary.md"),
                                ("findings", "findings.txt"), ("manual", "manual_commands.md")):
                if (rep / name).exists():
                    self._out(f"    {label:<9} {rep / name}")
            self._out(f"    {'open':<9} file://{rep / 'index.html'}", "dim")

    def do_verify(self, arg):
        """verify <host> - check a host's evidence files against its manifest.sha256"""
        for d in self._select(arg.strip()):
            self._invoke(["--verify", str(d["_dir"])])

    def complete_hosts(self, text, line, begidx, endidx):
        return [d["target"] for d in self._load() if d["target"].startswith(text)]

    complete_services = complete_report = complete_verify = complete_hosts

    # ---- core --------------------------------------------------------------------
    def do_help(self, arg):
        """help [command] - this list, or details for one command"""
        word = arg.strip()
        if word:
            fn = getattr(self, "do_" + word, None)
            if fn is None or not fn.__doc__:
                return self._say("err", f"No help for {word!r}")
            self._out("")
            for line in inspect.cleandoc(fn.__doc__).splitlines():
                self._out("  " + line)
            self._out("")
            return
        for title, items in COMMANDS:
            self._heading(title)
            self._table(["Command", "Description"], [list(i) for i in items])
        self._out("")
        self._out("   For a command's details: help <command>", "dim")
        self._out("")

    def do_banner(self, arg):
        """banner - show the banner"""
        privileged = getattr(os, "geteuid", lambda: 1)() == 0
        self._out("")
        for line in startup_banner("INTERACTIVE", __version__, len(self.cfg.plugins),
                                   sum(1 for p in self.cfg.plugins if p.enabled), privileged):
            self._out(line, "title")
        self._out("")
        self._out("Tip: " + random.choice(TIPS), "dim")
        self._out("Only scan systems you are authorised to test.", "warn")
        self._out("")

    def do_version(self, arg):
        """version - show the version"""
        self._out(f"HongRecon {__version__}")

    def do_history(self, arg):
        """history - the commands you typed in this and earlier sessions"""
        if readline is None:
            return self._say("warn", "No history: the readline module is not available")
        for i in range(1, readline.get_current_history_length() + 1):
            self._out(f"{i:>5}  {readline.get_history_item(i)}")

    def do_clear(self, arg):
        """clear - clear the screen"""
        if log.tty:
            sys.stdout.write("\033[2J\033[H")
            sys.stdout.flush()

    def do_exit(self, arg):
        """exit - leave the console (also: quit, Ctrl+D)"""
        return True

    do_quit = do_exit

    def do_EOF(self, arg):
        self._out("")
        return True

    # ---- session -----------------------------------------------------------------
    @staticmethod
    def _history_path():
        return Path(privmod.detect().home) / ".config" / "hongrecon" / "history"

    def _readline_start(self) -> None:
        if readline is None:
            return
        readline.set_completer_delims(" \t\n")      # keep '-' and '/' inside words
        readline.parse_and_bind("tab: complete")
        readline.set_history_length(500)
        if os.geteuid() != 0:                        # never leave root-owned files in a user's home
            with contextlib.suppress(OSError):
                readline.read_history_file(self._history_path())

    def _readline_stop(self) -> None:
        if readline is None or os.geteuid() == 0:
            return
        path = self._history_path()
        with contextlib.suppress(OSError):
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            readline.write_history_file(path)
            os.chmod(path, 0o600)

    def run(self) -> int:
        log.console = True
        self._ignore_signals()
        self._readline_start()
        self.do_banner("")
        while True:
            try:
                self.cmdloop(intro=None)
                break
            except KeyboardInterrupt:
                self._out("")
                self._say("info", "Interrupted. Type 'exit' to leave the console.")
        self._readline_stop()
        return 0


def run_console(base_args=None) -> int:
    try:
        con = Console(base_args)
    except ConfigError as exc:
        print(f"config error:\n{exc}", file=sys.stderr)
        return 2
    except SystemExit as exc:                  # bad arguments given with --console
        return exc.code if isinstance(exc.code, int) else 2
    return con.run()
