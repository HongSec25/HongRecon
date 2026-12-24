"""Load and *strictly validate* plugin configuration.

Config files decide which programs get executed, so they are treated as code:
every field is type/range checked, unknown keys and unknown {placeholders}
are rejected, regexes must compile, and files must not be world-writable.
All problems are collected and reported together.

Layering (later overrides earlier, plugins are replaced by name):
  1. plugins.json                         (shipped)
  2. ~/.config/hongrecon/user.json        (optional, per user)
  3. every *.json in each --add-plugins-dir
"""
from __future__ import annotations

import json
import os
import re
import shlex
import stat
import string
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from . import compat

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
TAG_RE = re.compile(r"^[a-z0-9_-]{1,24}$")
FIELD_RE = re.compile(r"^[a-z_][a-z0-9_]*$")
WL_RE = re.compile(r"^[a-z0-9_]{1,24}$")
HINT_RE = re.compile(r"^(tcp|udp)/\d{1,5}$")
BIN_RE = re.compile(r"^(/[\w./+-]+|[A-Za-z0-9][\w.+-]*)$")
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")

BASE_PLACEHOLDERS = frozenset({
    "address", "port", "proto", "service", "scheme", "scandir", "outdir",
    "loot", "prefix", "name", "product", "version", "threads",
    "host", "hosthdr", "username", "password", "domain",
})
CONFIDENCES = ("confirmed", "likely", "possible")
TOP_KEYS = {"wordlists", "aliases", "port_hints", "patterns", "plugins", "exam", "profiles", "version_notes"}

# conservative defaults for --exam; override under "exam" in the config and check your exam guide
DEFAULT_BANNED_TOOLS = frozenset({"msfconsole", "msfvenom", "msfdb", "sqlmap", "nessus", "nessuscli",
                                  "openvas", "gvm-cli", "beef-xss"})
DEFAULT_BANNED_TAGS = frozenset({"exploit", "bruteforce"})

# options a profile may set (CLI dest names) and their allowed ranges
PROFILE_INT = {"max_scans": (1, 100), "max_port_scans": (1, 50), "max_targets": (1, 50),
               "max_per_target": (1, 50), "max_heavy": (1, 20), "min_rate": (0, 100000),
               "timeout": (10, 86400), "top_ports": (1, 65535), "udp_ports": (1, 1000),
               "timing": (0, 5), "threads": (1, 200)}
PROFILE_BOOL = {"no_udp", "no_full"}
PROFILE_LISTS = {"tags", "exclude_tags"}
PLUGIN_KEYS = {"name", "description", "services", "negative_services", "ports", "proto",
               "require_ssl", "tags", "enabled", "command", "timeout", "manual", "shell",
               "heavy", "root", "scan_output", "priority", "max_target_instances",
               "max_global_instances", "options", "requires", "vhosts", "needs_creds",
               "triggered_by", "fallback", "finds_names", "quiet_ok", "per_port"}
FINDS_NAMES = {"dns-records", "vhost-scan"}     # output formats hostnames are read from
OPTION_KEYS = {"type", "default", "help", "choices", "min", "max", "auto"}


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Pattern:
    description: str
    regex: "re.Pattern"
    severity: str = "info"     # high | medium | info - ranks the end-of-scan summary
    once: bool = False         # a state of the service: report once per port, not per line
    confidence: str = "likely"  # confirmed (tool output proves it) | likely | possible (needs a manual look)
    advice: str = ""           # what to do next by hand; shown in the reports


@dataclass(frozen=True)
class VersionNote:
    """Advice for a product/version nmap reported (a banner-guided hint; nothing is run)."""
    product: "re.Pattern"
    version: object          # compiled regex, or None for any version
    note: str


@dataclass(frozen=True)
class Option:
    name: str
    type: str          # str | int | choice
    default: str
    help: str
    choices: tuple
    lo: int
    hi: int
    auto: str = ""     # "domain": filled from a discovered hostname unless the user sets it


@dataclass(frozen=True)
class Plugin:
    name: str
    description: str
    services: tuple
    negative_services: tuple
    ports: tuple
    proto: Optional[str]
    require_ssl: Optional[bool]
    tags: frozenset
    enabled: bool
    command: Optional[str]
    tokens: tuple            # pre-split argv template (non-shell plugins)
    timeout: Optional[int]
    manual: tuple
    shell: bool
    heavy: bool
    root: bool               # needs raw sockets (runs as root when started via sudo)
    scan_output: bool
    priority: int            # 0 runs first ... 9 last
    max_target_instances: Optional[int]
    max_global_instances: Optional[int]
    options: tuple           # of Option
    requires: tuple          # option names that must be non-empty or the plugin is skipped
    vhosts: bool             # re-run once per discovered/given virtual host (Host header)
    needs_creds: bool        # only runs when --username/--password-file are given
    triggered_by: tuple      # pattern descriptions; plugin runs only after such a finding
    wordlists: tuple         # wordlist keys referenced by the command
    fallback: tuple = ()     # plugin names to use instead when this program is not installed
    finds_names: str = ""    # output lists hostnames to follow up (see FINDS_NAMES)
    quiet_ok: bool = False   # printing nothing is a normal result (not listed under "check these")
    per_port: bool = False   # run once per port even though the command does not use {port}

    @property
    def host_wide(self) -> bool:
        """The command never mentions the port, so a second port of the same service would run the
        identical command again (smbmap on 139 and 445, enum4linux-ng, showmount...). Such
        plugins run once per host (per domain / virtual host) unless `per_port` is set."""
        return bool(self.command) and not self.shell and not self.per_port and "{port}" not in self.command


@dataclass
class Config:
    path: str
    sources: list
    wordlists: dict          # key -> resolved path
    wordlist_exists: dict    # key -> bool
    aliases: dict
    port_hints: dict
    patterns: list
    plugins: list
    exam_banned_tools: frozenset = field(default_factory=lambda: DEFAULT_BANNED_TOOLS)
    exam_banned_tags: frozenset = field(default_factory=lambda: DEFAULT_BANNED_TAGS)
    profiles: dict = field(default_factory=dict)
    version_notes: list = field(default_factory=list)


def validate_option_value(value: str) -> Optional[str]:
    """Return a problem description, or None. Used for config defaults and CLI values."""
    if len(value) > 500:
        return "longer than 500 characters"
    if _CTRL.search(value):
        return "contains control characters"
    if value.startswith("-"):
        return "must not start with '-' (would be read as a tool option)"
    return None


def _sudo_uid() -> int:
    v = os.environ.get("SUDO_UID", "")
    return int(v) if v.isdigit() else -1


def check_file_safe(path: Path, base: bool = False) -> None:
    st = os.stat(path)
    # The base config lives in the install directory, whose permissions depend on how
    # Python was installed (e.g. CI runners, umask 000). For a non-root user who owns the
    # file that is acceptable; as root, or for any extra/user config, it is still refused.
    euid = compat.geteuid()
    lenient = base and euid != 0 and st.st_uid == euid
    # Windows has no meaningful 'other' permission bits (st_mode reports 0o666 for normal files)
    if st.st_mode & stat.S_IWOTH and not lenient and not compat.IS_WINDOWS:
        raise ConfigError(f"{path} is world-writable; refusing to load "
                          f"(it controls which programs are executed). chmod o-w it.")
    if euid == 0 and st.st_uid not in (0, _sudo_uid()):
        raise ConfigError(f"{path} is owned by uid {st.st_uid}, not root/the sudo user; refusing.")


def check_template(tpl, allowed, where, errors) -> set:
    """Only plain {name} fields from an allowlist - no attribute access, indexing, format specs."""
    used = set()
    try:
        parsed = list(string.Formatter().parse(tpl))
    except ValueError as exc:
        errors.append(f"{where}: invalid template ({exc})")
        return used
    for _lit, fname, spec, conv in parsed:
        if fname is None:
            continue
        if not FIELD_RE.match(fname) or spec or conv:
            errors.append(f"{where}: only plain {{placeholder}} fields are allowed (got {fname!r})")
        elif fname not in allowed:
            errors.append(f"{where}: unknown placeholder {{{fname}}}")
        else:
            used.add(fname)
    return used


def _is_list_of(v, typ) -> bool:
    return isinstance(v, list) and all(isinstance(x, typ) and not isinstance(x, bool) for x in v)


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _read(path, errors, base: bool = False):
    path = Path(path)
    try:
        check_file_safe(path, base)
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ConfigError) as exc:
        errors.append(f"{path}: {exc}")
        return None
    if not isinstance(data, dict):
        errors.append(f"{path}: top level must be a JSON object")
        return None
    for k in data:
        if k not in TOP_KEYS:
            errors.append(f"{path.name}: unknown top-level key {k!r}")
    return data


def _parse_options(raw, where, errors) -> list:
    opts = []
    if not isinstance(raw, dict):
        errors.append(f"{where}: options must be an object")
        return opts
    for oname, od in raw.items():
        w = f"{where}.options.{oname}"
        if not WL_RE.match(oname):
            errors.append(f"{w}: bad option name")
            continue
        if not isinstance(od, dict) or set(od) - OPTION_KEYS:
            errors.append(f"{w}: must be an object with keys {sorted(OPTION_KEYS)}")
            continue
        typ = od.get("type", "str")
        helptxt = od.get("help", "")
        if typ not in ("str", "int", "choice") or not isinstance(helptxt, str):
            errors.append(f"{w}: type must be str|int|choice and help a string")
            continue
        default, choices, lo, hi = od.get("default", ""), (), 0, 100000
        if typ == "int":
            lo, hi = od.get("min", 0), od.get("max", 100000)
            if not (_is_int(lo) and _is_int(hi) and lo <= hi and _is_int(default) and lo <= default <= hi):
                errors.append(f"{w}: int option needs integer default within min..max")
                continue
            default = str(default)
        elif typ == "choice":
            choices = od.get("choices")
            if not (_is_list_of(choices, str) and choices) or default not in choices:
                errors.append(f"{w}: choice option needs 'choices' list containing the default")
                continue
            choices = tuple(choices)
        else:
            if not isinstance(default, str):
                errors.append(f"{w}: default must be a string")
                continue
            bad = validate_option_value(default)
            if bad:
                errors.append(f"{w}: default {bad}")
                continue
        auto = od.get("auto", "")
        if auto not in ("", "domain") or (auto and typ != "str"):
            errors.append(f"{w}: auto must be \"domain\" on a str option")
            continue
        opts.append(Option(oname, typ, default, helptxt[:200], choices, lo, hi, auto))
    return opts


def load(path, allow_shell: bool = False, extra_files=()) -> Config:
    errors: list = []
    sources = []
    for i, pth in enumerate([path, *extra_files]):
        data = _read(pth, errors, base=(i == 0))
        if data is not None:
            sources.append((Path(pth), data))

    wl_raw, aliases, hints = {}, {}, {}
    exam_raw, profiles_raw = {}, {}
    raw_pats, plugin_raw, raw_notes = [], {}, []
    for src, data in sources:
        tag = src.name
        for key, store, label in (("wordlists", wl_raw, "wordlists"),
                                  ("aliases", aliases, "aliases"),
                                  ("port_hints", hints, "port_hints")):
            val = data.get(key, {})
            if not isinstance(val, dict):
                errors.append(f"{tag}: {label} must be an object")
            else:
                store.update(val)
        for key, store in (("exam", exam_raw), ("profiles", profiles_raw)):
            val = data.get(key, {})
            if not isinstance(val, dict):
                errors.append(f"{tag}: {key} must be an object")
            else:
                store.update(val)
        notes = data.get("version_notes", [])
        if isinstance(notes, list):
            raw_notes += [(tag, i, n) for i, n in enumerate(notes)]
        else:
            errors.append(f"{tag}: version_notes must be a list")
        pats = data.get("patterns", [])
        if isinstance(pats, list):
            raw_pats += [(tag, i, p) for i, p in enumerate(pats)]
        else:
            errors.append(f"{tag}: patterns must be a list")
        plist = data.get("plugins", [])
        if not isinstance(plist, list):
            errors.append(f"{tag}: plugins must be a list")
            continue
        seen_here = set()
        for i, p in enumerate(plist):
            name = p.get("name") if isinstance(p, dict) else None
            if isinstance(name, str):
                if name in seen_here:
                    errors.append(f"{tag}: duplicate plugin name {name!r}")
                seen_here.add(name)
            plugin_raw[name if isinstance(name, str) else f"{tag}#{i}"] = (tag, p)

    # wordlists
    wordlists, wl_exists = {}, {}
    for key, cands in wl_raw.items():
        if not WL_RE.match(key):
            errors.append(f"wordlists: bad key {key!r}")
            continue
        if isinstance(cands, str):
            cands = [cands]
        if not (_is_list_of(cands, str) and cands):
            errors.append(f"wordlists.{key}: must be a non-empty string or list of strings")
            continue
        pick = next((c for c in cands if os.path.isfile(c)), None)
        wordlists[key] = pick or cands[-1]
        wl_exists[key] = pick is not None

    if not all(isinstance(k, str) and isinstance(v, str) for k, v in aliases.items()):
        errors.append("aliases must map strings to strings")
        aliases = {}
    if not all(HINT_RE.match(str(k)) and isinstance(v, str) for k, v in hints.items()):
        errors.append("port_hints must map 'tcp/80'-style keys to strings")
        hints = {}

    # output patterns
    patterns = []
    for tag, i, p in raw_pats:
        where = f"{tag}.patterns[{i}]"
        if not (isinstance(p, dict) and isinstance(p.get("description"), str)
                and isinstance(p.get("regex"), str)
                and set(p) <= {"description", "regex", "severity", "once", "confidence", "advice"}
                and isinstance(p.get("advice", ""), str) and len(p.get("advice", "")) <= 400
                and isinstance(p.get("once", False), bool)):
            errors.append(f"{where}: needs string 'description' and 'regex' (optional 'severity', 'once', 'confidence', 'advice')")
            continue
        severity = p.get("severity", "info")
        if severity not in ("high", "medium", "info"):
            errors.append(f"{where}: severity must be high, medium or info")
            continue
        confidence = p.get("confidence", "likely")
        if confidence not in CONFIDENCES:
            errors.append(f"{where}: confidence must be one of {', '.join(CONFIDENCES)}")
            continue
        if len(p["regex"]) > 300:
            errors.append(f"{where}: regex longer than 300 chars")
            continue
        try:
            patterns.append(Pattern(p["description"], re.compile(p["regex"]), severity,
                                    p.get("once", False), confidence, p.get("advice", "")))
        except re.error as exc:
            errors.append(f"{where}: bad regex ({exc})")

    # banner-guided notes
    version_notes = []
    for tag, i, n in raw_notes:
        where = f"{tag}.version_notes[{i}]"
        if not (isinstance(n, dict) and set(n) <= {"product", "version", "note"}
                and isinstance(n.get("product"), str) and isinstance(n.get("note"), str)
                and isinstance(n.get("version", ""), str)):
            errors.append(f"{where}: needs string 'product' and 'note' (optional 'version' regex)")
            continue
        if len(n["note"]) > 300 or len(n["product"]) > 100 or len(n.get("version", "")) > 100:
            errors.append(f"{where}: note longer than 300 or a regex longer than 100 characters")
            continue
        try:
            version_notes.append(VersionNote(re.compile(n["product"], re.I),
                                             re.compile(n["version"]) if n.get("version") else None,
                                             n["note"]))
        except re.error as exc:
            errors.append(f"{where}: bad regex ({exc})")

    # plugins
    base_allowed = BASE_PLACEHOLDERS | {f"wl_{k}" for k in wordlists}
    pattern_descriptions = {p.description for p in patterns}
    plugins = []
    for key, (tag, p) in plugin_raw.items():
        name = p.get("name") if isinstance(p, dict) else None
        where = f"plugin[{name or key}]({tag})"
        if not isinstance(p, dict):
            errors.append(f"{where}: must be an object")
            continue
        for k in p:
            if k not in PLUGIN_KEYS:
                errors.append(f"{where}: unknown key {k!r}")
        if not (isinstance(name, str) and NAME_RE.match(name)):
            errors.append(f"{where}: 'name' must match {NAME_RE.pattern}")
            continue

        services = p.get("services", [])
        negative = p.get("negative_services", [])
        for label, lst in (("services", services), ("negative_services", negative)):
            if not _is_list_of(lst, str):
                errors.append(f"{where}: {label} must be a list of regex strings")
                if label == "services":
                    services = []
                else:
                    negative = []
                continue
            for rx in lst:
                try:
                    re.compile(rx)
                except re.error as exc:
                    errors.append(f"{where}: bad {label} regex {rx!r} ({exc})")
        ports = p.get("ports", [])
        if not (_is_list_of(ports, int) and all(1 <= x <= 65535 for x in ports)):
            errors.append(f"{where}: ports must be a list of ints 1-65535")
            ports = []
        if not services and not ports:
            errors.append(f"{where}: needs 'services' and/or 'ports' (it would never match)")
        proto = p.get("proto")
        if proto is not None and proto not in ("tcp", "udp"):
            errors.append(f"{where}: proto must be 'tcp' or 'udp'")
        req_ssl = p.get("require_ssl")
        if req_ssl is not None and not isinstance(req_ssl, bool):
            errors.append(f"{where}: require_ssl must be true/false")
            req_ssl = None
        tags = p.get("tags", [])
        if not (_is_list_of(tags, str) and all(TAG_RE.match(t) for t in tags)):
            errors.append(f"{where}: tags must be short lowercase strings")
            tags = []
        for flag in ("enabled", "shell", "heavy", "root", "scan_output", "vhosts", "needs_creds", "quiet_ok", "per_port"):
            if flag in p and not isinstance(p[flag], bool):
                errors.append(f"{where}: {flag} must be true/false")
        desc = p.get("description", "")
        if not isinstance(desc, str):
            errors.append(f"{where}: description must be a string")
            desc = ""
        timeout = p.get("timeout")
        if timeout is not None and not (_is_int(timeout) and 5 <= timeout <= 86400):
            errors.append(f"{where}: timeout must be an int 5-86400")
            timeout = None
        priority = p.get("priority", 5)
        if not (_is_int(priority) and 0 <= priority <= 9):
            errors.append(f"{where}: priority must be an int 0-9 (0 runs first)")
            priority = 5
        limits = []
        for lk in ("max_target_instances", "max_global_instances"):
            lv = p.get(lk)
            if lv is not None and not (_is_int(lv) and 1 <= lv <= 100):
                errors.append(f"{where}: {lk} must be an int 1-100")
                lv = None
            limits.append(lv)

        options = _parse_options(p.get("options", {}), where, errors)
        opt_names = {o.name for o in options}
        requires = p.get("requires", [])
        if not _is_list_of(requires, str) or any(r not in opt_names for r in requires):
            errors.append(f"{where}: requires must list this plugin's own option names")
            requires = []

        triggered = p.get("triggered_by", [])
        if not (_is_list_of(triggered, str) and all(d in pattern_descriptions for d in triggered)):
            errors.append(f"{where}: triggered_by must list descriptions of defined patterns")
            triggered = []

        fallback = p.get("fallback", [])
        if not (_is_list_of(fallback, str) and all(NAME_RE.match(f) for f in fallback)):
            errors.append(f"{where}: fallback must be a list of plugin names")
            fallback = []

        finds_names = p.get("finds_names", "")
        if finds_names != "" and (not isinstance(finds_names, str) or finds_names not in FINDS_NAMES):
            errors.append(f"{where}: finds_names must be one of {sorted(FINDS_NAMES)}")
            finds_names = ""

        allowed = base_allowed | {f"opt_{n}" for n in opt_names}
        manual = p.get("manual", [])
        if not _is_list_of(manual, str):
            errors.append(f"{where}: manual must be a list of strings")
            manual = []
        used = set()
        for m in manual:
            used |= check_template(m, allowed, f"{where}.manual", errors)

        command = p.get("command")
        tokens: tuple = ()
        shell = bool(p.get("shell", False))
        if command is None:
            if not manual:
                errors.append(f"{where}: needs 'command' and/or 'manual'")
        elif not (isinstance(command, str) and command.strip()):
            errors.append(f"{where}: command must be a non-empty string")
            command = None
        else:
            used |= check_template(command, allowed, f"{where}.command", errors)
            if shell:
                if not allow_shell:
                    errors.append(f"{where}: uses shell=true; start with --allow-shell to permit it")
            else:
                try:
                    tokens = tuple(shlex.split(command))
                except ValueError as exc:
                    errors.append(f"{where}: command not parseable ({exc})")
                if tokens and (not BIN_RE.match(tokens[0]) or "{" in tokens[0]):
                    errors.append(f"{where}: first word must be a plain program name or absolute path")

        plugins.append(Plugin(
            name=name, description=desc, services=tuple(services), negative_services=tuple(negative),
            ports=tuple(ports), proto=proto, require_ssl=req_ssl, tags=frozenset(tags),
            enabled=bool(p.get("enabled", True)), command=command, tokens=tokens, timeout=timeout,
            manual=tuple(manual), shell=shell, heavy=bool(p.get("heavy", False)),
            root=bool(p.get("root", False)), scan_output=bool(p.get("scan_output", True)),
            priority=priority, max_target_instances=limits[0], max_global_instances=limits[1],
            options=tuple(options), requires=tuple(requires),
            vhosts=bool(p.get("vhosts", False)), needs_creds=bool(p.get("needs_creds", False)),
            triggered_by=tuple(triggered),
            wordlists=tuple(sorted(u[3:] for u in used if u.startswith("wl_"))),
            fallback=tuple(fallback), finds_names=finds_names,
            quiet_ok=bool(p.get("quiet_ok", False)), per_port=bool(p.get("per_port", False)),
        ))

    defined = {pl.name for pl in plugins}
    for pl in plugins:
        unknown = [f for f in pl.fallback if f not in defined]
        if unknown:
            errors.append(f"plugin[{pl.name}]: fallback names unknown plugin(s): {', '.join(unknown)}")

    # exam mode rules
    banned_tools, banned_tags = set(DEFAULT_BANNED_TOOLS), set(DEFAULT_BANNED_TAGS)
    for k in set(exam_raw) - {"banned_tools", "banned_tags"}:
        errors.append(f"exam: unknown key {k!r}")
    if "banned_tools" in exam_raw:
        v = exam_raw["banned_tools"]
        if _is_list_of(v, str) and all(BIN_RE.match(x) for x in v):
            banned_tools = set(v)
        else:
            errors.append("exam.banned_tools must be a list of program names")
    if "banned_tags" in exam_raw:
        v = exam_raw["banned_tags"]
        if _is_list_of(v, str) and all(TAG_RE.match(x) for x in v):
            banned_tags = set(v)
        else:
            errors.append("exam.banned_tags must be a list of tags")

    # profiles: named bundles of CLI defaults
    profiles = {}
    for pname, pdata in profiles_raw.items():
        where = f"profiles.{pname}"
        if not (NAME_RE.match(pname) and isinstance(pdata, dict)):
            errors.append(f"{where}: needs a short lowercase name and an object value")
            continue
        clean = {}
        for k, v in pdata.items():
            if k in PROFILE_INT:
                lo, hi = PROFILE_INT[k]
                if _is_int(v) and lo <= v <= hi:
                    clean[k] = v
                else:
                    errors.append(f"{where}.{k}: must be an int {lo}-{hi}")
            elif k in PROFILE_BOOL:
                if isinstance(v, bool):
                    clean[k] = v
                else:
                    errors.append(f"{where}.{k}: must be true/false")
            elif k in PROFILE_LISTS:
                if _is_list_of(v, str) and all(re.fullmatch(r"[a-z0-9_+-]{1,60}", x) for x in v):
                    clean[k] = list(v)
                else:
                    errors.append(f"{where}.{k}: must be a list of tag expressions")
            else:
                errors.append(f"{where}: unknown setting {k!r}")
        profiles[pname] = clean

    if errors:
        raise ConfigError("\n".join(f"  - {e}" for e in errors))
    return Config(str(path), [str(s) for s, _ in sources], wordlists, wl_exists,
                  dict(aliases), dict(hints), patterns, plugins,
                  frozenset(banned_tools), frozenset(banned_tags), profiles, version_notes)
