"""Report generation: Markdown, JSON, a self-contained HTML page, an optional
CherryTree export, and a diff against the previous run.

Everything scan-derived is attacker-controlled text. It is sanitised for the
terminal, neutralised for Markdown, HTML-escaped for the web page (which also
carries a CSP that forbids network access) and stripped of XML-invalid
characters for CherryTree.
"""
from __future__ import annotations

import csv
import datetime
import html
import io
import json
import re
import time
import xml.etree.ElementTree as ET
from collections import Counter
from urllib.parse import quote

from . import fsutil
from .nmapxml import shown
from .ui import sanitize

_XML_BAD = re.compile("[^\x09\x0a\x0d\x20-퟿-�\U00010000-\U0010ffff]")
MAX_NODE_CHARS = 20000


def _md(text, limit: int = 300) -> str:
    return sanitize(text, limit).replace("`", "'").replace("|", "/")


def _e(text, limit: int = 2000) -> str:
    return html.escape(sanitize(text, limit), quote=True)


def _stats(t):
    """(status counts, names of commands that never finished)."""
    counts = Counter(r.status for r in t.results)
    unfinished = [r.name for r in t.results if r.status in ("interrupted", "timeout")]
    return counts, unfinished


_SEV_ORDER = {"high": 0, "medium": 1, "info": 2}
_SEV_PILL = {"high": "bad", "medium": "warn", "info": "mut"}


_CONF_ORDER = {"confirmed": 0, "likely": 1, "possible": 2}


def _fields(t, f) -> dict:
    """Structured form of a finding (older plain triples get defaults)."""
    if hasattr(f, "as_dict"):
        return f.as_dict()
    src, desc, text = f
    return {"severity": t.severities.get(desc, "info"), "confidence": "likely", "source": src,
            "description": desc, "text": text, "evidence": src.partition("@")[0], "port": "",
            "also_seen_in": [], "tools": []}


_MANUAL_NOTES = {
    "hydra": "Optional password guessing. Only with written authorization; not for exams that ban brute forcing.",
    "medusa": "Optional password guessing. Only with written authorization.",
    "ncrack": "Optional password guessing. Only with written authorization.",
    "crackmapexec": "Tries an empty username and password only (share listing). Needs authorization.",
    "netexec": "Tries an empty username and password only (share listing). Needs authorization.",
    "searchsploit": "Looks up public exploits for this version; read before using anything.",
    "ipmitool": "Tries an empty login to list users. Needs authorization.",
}


def manual_note(cmd: str) -> str:
    """Why a suggested command needs care (display only; HongRecon never runs these)."""
    words = cmd.split()
    return _MANUAL_NOTES.get(words[0], "") if words else ""


def _structured(t) -> list:
    """Findings as dicts, most serious (then most certain) first."""
    rows = [_fields(t, f) for f in t.findings]
    for r in rows:
        r["advice"] = t.advice.get(r["description"], "")
    return sorted(rows, key=lambda r: (_SEV_ORDER.get(r["severity"], 2),
                                       _CONF_ORDER.get(r["confidence"], 1)))


def _ranked(t) -> list:
    """Findings as (severity, source, description, text), most serious first."""
    return [(r["severity"], r["source"], r["description"], r["text"]) for r in _structured(t)]


_PEEK = 256 * 1024
_NOT_DONE = {"timeout": "timed out", "truncated": "output too large, stopped",
             "refused": "refused to start", "interrupted": "interrupted", "missing": "tool not installed"}


def _output_lines(t, name: str, tail: bool = False) -> list:
    """Non-blank lines of a command's output (from one end only: files can be huge)."""
    try:
        with open(t.scandir / f"{name}.txt", "rb") as fh:
            if tail:
                fh.seek(0, 2)
                fh.seek(max(0, fh.tell() - _PEEK))
            lines = fh.read(_PEEK).decode("utf-8", errors="replace").splitlines()
    except OSError:
        return []
    if lines and lines[0].startswith("# "):        # our own header: the command line
        lines = lines[1:]
    return [line for line in lines if line.strip()]


def command_problems(t) -> list:
    """(command, reason, last output line) for checks that did not really happen:
    commands that failed or never finished, and ones that "succeeded" with nothing to show."""
    rows = []
    # checks against a silent UDP port are expected to get nothing back
    silent = tuple(f"udp_{p.split('/')[0]}_" for p in t.no_reply())
    for r in t.results:
        if r.name.startswith(silent):
            continue
        detail = ""
        if r.status in ("ok", "resumed"):
            if r.name in t.quiet:              # the plugin says silence is a normal answer
                continue
            lines = _output_lines(t, r.name)
            if not lines and not any(f.stat().st_size for f in t.scandir.glob(f"{r.name}_results.*")):
                reason = "no output"
            elif ("--script" in r.cmd and re.match(r"(proxychains4 -q )?nmap ", r.cmd)
                  and not any(line.startswith("|") for line in lines)):
                reason = "no script results"
            else:
                continue
        elif r.status == "failed":
            reason = "failed to start" if r.rc is None else f"failed (exit {r.rc})"
            last = _output_lines(t, r.name, tail=True)
            detail = sanitize(last[-1], 120) if last else ""
        elif r.status in _NOT_DONE:
            reason = _NOT_DONE[r.status]
        else:
            continue
        rows.append((r.name, reason, detail))
    # real failures first, quiet commands (often normal) last
    return sorted(rows, key=lambda row: row[1].startswith("no "))


def _csv_cell(value) -> str:
    """Banners and versions come from the target: stop spreadsheets reading them as formulas."""
    text = sanitize(value, 300)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def inventory_rows(t) -> list:
    """One row per open service: the same data as the services table, ready for a spreadsheet."""
    return [[t.address, s["port"], s["proto"], s["service"], s["product"], s["version"],
             "open" if not s.get("unconfirmed") else "open|filtered"]
            for s in sorted(t.services, key=lambda s: (s["proto"], s["port"]))]


_INV_HEAD = ["target", "port", "proto", "service", "product", "version", "state"]


def _csv_text(rows) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(_INV_HEAD)
    for row in rows:
        w.writerow([row[0], row[1], row[2], *(_csv_cell(c) for c in row[3:])])
    return buf.getvalue()


def next_steps(t) -> list:
    """(severity, description, advice, count) - what to do by hand, one line per kind of finding."""
    seen = {}
    for r in _structured(t):
        if r["advice"]:
            seen.setdefault(r["description"], [r["severity"], r["advice"], 0])[2] += 1
    return [(sev, d, adv, n) for d, (sev, adv, n) in seen.items()]


def _load_previous(t):
    path = t.reportdir / "summary.json"
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def compute_changes(prev, svcs, findings) -> dict | None:
    """What changed since the previous run of this target."""
    if not prev:
        return None
    old_svc = {(s["proto"], s["port"], s["service"]) for s in prev.get("services", [])}
    new_svc = {(s["proto"], s["port"], s["service"]) for s in svcs}
    old_f = {(f["description"], f["text"]) for f in prev.get("findings", [])}
    new_f = {(d, x) for _s, d, x in findings}
    return {
        "new_services": sorted(new_svc - old_svc),
        "missing_services": sorted(old_svc - new_svc),
        "new_findings": sorted(new_f - old_f),
    }


def write_reports(t, cherrytree: bool = False) -> None:
    now = datetime.datetime.now().isoformat(timespec="seconds")
    svcs = sorted(t.confirmed(), key=lambda s: (s["proto"], s["port"]))
    silent = t.no_reply()
    prev = _load_previous(t)
    changes = compute_changes(prev, svcs, t.findings)
    pending = t.unidentified()
    if changes:     # a port that is open but was not identified this time is not "missing"
        changes["missing_services"] = [m for m in changes["missing_services"]
                                       if (m[0], m[1]) not in pending and f"{m[1]}/{m[0]}" not in silent]
    ports_text = ", ".join(f"{port}/{proto}" for proto, port in pending)

    # ---- summary.md ------------------------------------------------------
    counts, unfinished = _stats(t)
    lines = [f"# HongRecon summary - {t.address}", "", f"Generated: {now}", "",
             f"**Overview:** {len(svcs)} open service(s), {len(t.findings)} finding(s), "
             f"{len(t.results)} command(s) ({counts['ok']} ok, "
             f"{counts['failed'] + counts['truncated']} failed/truncated, "
             f"{counts['timeout'] + counts['interrupted']} not finished)", ""]
    if unfinished:
        lines += ["> **Partial results:** these commands did not finish: "
                  + ", ".join(f"`{_md(n)}`" for n in unfinished)
                  + ". Re-run with `--resume` to skip the ones that completed.", ""]
    lines += ["## Open services", "",
             "| Port | Service | Product / version |", "|------|---------|-------------------|"]
    for s in svcs:
        pv = _md(shown(s)) or "-"
        lines.append(f"| {s['port']}/{s['proto']} | {_md(s['service'])} | {pv} |")
    if not svcs:
        lines.append("| - | none identified | - |" if pending else "| - | none found | - |")
    if pending:
        lines += ["", f"> **Open but not identified** (the scan stopped first): {ports_text}"]
    if silent:
        lines += ["", f"No reply, so open or filtered: {', '.join(silent)}"]

    if t.vhosts or t.leads:
        tested = ("each was also sent as a Host header to the web services" if t.web_services and t.vhosts
                  else "no web service was found, so none was tested as a virtual host")
        lines += ["", f"## Hostnames ({tested})", ""]
        lines += [f"- {_md(v)}" + (f" (from {_md(t.leads[v])})" if v in t.leads else "")
                  for v in sorted(t.vhosts | set(t.leads))]

    lines += ["", "## Findings (pattern matches - verify manually)", "",
              "_Severity ranks what to look at first; it is not a risk score. Confidence says how sure the evidence is._", ""]
    lines += [f"- **{'[' + r['severity'].upper() + '] ' if r['severity'] != 'info' else ''}{_md(r['description'])}**"
              f" ({r['confidence']}; evidence `scans/{_md(r['evidence'])}.txt`"
              + (f"; also seen in {', '.join('`' + _md(x) + '`' for x in r['also_seen_in'])}" if r['also_seen_in'] else "")
              + f"): `{_md(r['text'])}`"
              for r in _structured(t)] or ["- none"]
    steps = next_steps(t)
    if steps:
        lines += ["", "## Next steps (by hand)", ""]
        lines += [f"- **{_md(d)}**" + (f" x{n}" if n > 1 else "") + f": {_md(adv, 400)}" for _s, d, adv, n in steps]
    if t.leads:
        lines += ["", "## Hostnames discovered", ""]
        lines += [f"- `{_md(h)}` (from `{_md(src)}`)" for h, src in sorted(t.leads.items())]

    if changes:
        lines += ["", "## Changes since previous run", ""]
        lines += [f"- new service: {p}/{pr} ({_md(n)})" for pr, p, n in changes["new_services"]]
        lines += [f"- not seen this run: {p}/{pr} ({_md(n)}) (may be a partial scan)"
                  for pr, p, n in changes["missing_services"]]
        lines += [f"- new finding: **{_md(d)}**: `{_md(x)}`" for d, x in changes["new_findings"]]
        if not any(changes.values()):
            lines.append("- no changes")

    problems = command_problems(t)
    if problems:
        lines += ["", "## Check these (failed or returned nothing)", "",
                  "These checks may not have happened. \"No output\" can also be normal.", ""]
        lines += [f"- `{_md(n)}`: {reason}" + (f" - `{_md(d)}`" if d else "") for n, reason, d in problems]

    lines += ["", "## Commands", "", "| Scan | Status | rc | Time |", "|------|--------|----|------|"]
    for r in t.results:
        lines.append(f"| {_md(r.name)} | {r.status} | {r.rc} | {r.secs:.0f}s |")
    missing = sorted({r.cmd.split()[0] for r in t.results if r.status == "missing"})
    if missing:
        lines += ["", "## Skipped: tool not installed", ""] + [f"- {_md(m)}" for m in missing]
    fsutil.write_text(t.reportdir / "summary.md", "\n".join(lines) + "\n")
    fsutil.write_text(t.reportdir / "inventory.csv", _csv_text(inventory_rows(t)))

    # ---- manual_commands.md ---------------------------------------------
    man = [f"# Suggested manual commands - {t.address}", "",
           "NOT run automatically. Review before use; only against systems you are authorised to test.", ""]
    for plugin, port, cmd in sorted(set(t.manual)):
        note = manual_note(cmd)
        man += [f"## {_md(plugin)} ({port})", "", "```", sanitize(cmd, 1000), "```", ""] + \
               ([f"_{_md(note)}_", ""] if note else [])
    if not t.manual:
        man.append("_none_")
    if t.notes:
        man += ["", "## Notes from product and version (advisory: confirm the version and exposure by hand)", ""]
        man += [f"- {_md(port)}: {_md(note)}" for port, note in t.notes]
    fsutil.write_text(t.reportdir / "manual_commands.md", "\n".join(man) + "\n")

    # ---- notes stubs (append-only; never touches your own notes) ---------
    notes = t.dir / "notes.md"
    try:
        text = notes.read_text(encoding="utf-8")
    except OSError:
        text = f"# Notes - {t.address}\n"
    add = "".join(f"## {s['port']}/{s['proto']} - {_md(s['service'])}\n\n" for s in svcs
                  if f"## {s['port']}/{s['proto']} " not in text)
    if add:
        fsutil.write_text(notes, text.rstrip("\n") + "\n\n" + add)

    # ---- summary.json (keep the previous one for diffing) -----------------
    if prev:
        fsutil.write_text(t.reportdir / "summary.prev.json", json.dumps(prev, indent=2))
    data = {
        "schema_version": 2, "target": t.address, "generated": now, "services": svcs, "vhosts": sorted(t.vhosts),
        "unidentified_ports": [f"{port}/{proto}" for proto, port in pending],
        "no_reply_ports": silent,
        "findings": _structured(t),
        "next_steps": [{"severity": s, "finding": d, "advice": a, "count": n} for s, d, a, n in next_steps(t)],
        "hostnames": [{"name": h, "source": src} for h, src in sorted(t.leads.items())],
        "version_notes": [{"port": port, "note": note} for port, note in t.notes],
        "commands": [{"name": r.name, "status": r.status, "rc": r.rc, "seconds": round(r.secs, 1)}
                     for r in t.results],
        "complete": not (unfinished or pending),
        "check_these": [{"name": n, "reason": reason, "detail": d} for n, reason, d in problems],
    }
    fsutil.write_text(t.reportdir / "summary.json", json.dumps(data, indent=2))

    fsutil.write_text(t.reportdir / "index.html", _html_target(t, svcs, now, changes))
    if cherrytree:
        _write_cherrytree(t, svcs)


# --------------------------------------------------------------------------- #
# HTML
# --------------------------------------------------------------------------- #
_CSS = """
:root{color-scheme:light dark;--bg:#fff;--fg:#1b1f24;--mut:#667;--bd:#d0d7de;--ac:#0b6bcb;--ok:#1a7f37;--bad:#cf222e;--warn:#9a6700}
@media(prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--mut:#8b949e;--bd:#30363d;--ac:#58a6ff;--ok:#3fb950;--bad:#f85149;--warn:#d29922}}
body{font:14px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--fg);margin:0;padding:24px;max-width:1100px;margin:auto}
h1{font-size:22px}h2{font-size:17px;margin-top:28px;border-bottom:1px solid var(--bd);padding-bottom:4px}
table{border-collapse:collapse;width:100%;margin:8px 0}th,td{border:1px solid var(--bd);padding:5px 9px;text-align:left;vertical-align:top}
th{background:rgba(127,127,127,.12)}a{color:var(--ac)}code{font-family:ui-monospace,monospace;font-size:12.5px;word-break:break-all}
.ok{color:var(--ok)}.bad{color:var(--bad)}.warn{color:var(--warn)}.mut{color:var(--mut)}
input{padding:6px 9px;border:1px solid var(--bd);border-radius:6px;background:var(--bg);color:var(--fg);width:260px}
.cards{display:flex;flex-wrap:wrap;gap:10px;margin:14px 0}
.card{border:1px solid var(--bd);border-radius:8px;padding:8px 16px;min-width:96px}
.card b{display:block;font-size:22px;line-height:1.2}.card span{color:var(--mut);font-size:12px}
.pill{display:inline-block;padding:0 8px;border-radius:10px;font-size:12px;border:1px solid currentColor}
.banner{border:1px solid var(--warn);color:var(--warn);border-radius:6px;padding:8px 12px;margin:12px 0}
nav a{margin-right:14px}
tbody tr:hover{background:rgba(127,127,127,.08)}
"""
_JS = """
document.querySelectorAll('input[data-filter]').forEach(function(box){
  box.addEventListener('input',function(){
    var q=box.value.toLowerCase();
    document.querySelectorAll(box.dataset.filter+' tbody tr').forEach(function(tr){
      tr.style.display=tr.textContent.toLowerCase().indexOf(q)>-1?'':'none';});});});
"""
_CSP = ("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; "
        "style-src 'unsafe-inline'; script-src 'unsafe-inline'\">")
_STATUS_CLASS = {"ok": "ok", "resumed": "ok", "failed": "bad", "timeout": "warn",
                 "truncated": "warn", "missing": "mut", "dry-run": "mut", "refused": "bad",
                 "interrupted": "warn"}


def _cards(items) -> str:
    return "<div class=\"cards\">" + "".join(
        f"<div class=\"card\"><b class=\"{cls}\">{_e(val)}</b><span>{_e(label)}</span></div>"
        for val, label, cls in items) + "</div>"


def _page(title: str, body: str) -> str:
    return (f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">{_CSP}"
            f"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<title>{_e(title)}</title><style>{_CSS}</style></head><body>{body}"
            f"<script>{_JS}</script></body></html>")


def _html_target(t, svcs, now, changes) -> str:
    counts, unfinished = _stats(t)
    out = [f"<h1>{_e(t.address)}</h1><p class=\"mut\">Generated {_e(now)} by HongRecon</p>",
           _cards([(len(svcs), "open services", "ok" if svcs else "mut"),
                   (len(t.findings), "findings", "warn" if t.findings else "mut"),
                   (len(t.vhosts | set(t.leads)), "hostnames", "mut"),
                   (counts["ok"], "commands ok", "ok"),
                   (counts["failed"] + counts["truncated"], "failed / truncated",
                    "bad" if counts["failed"] + counts["truncated"] else "mut"),
                   (counts["timeout"] + counts["interrupted"], "not finished",
                    "warn" if unfinished else "mut")]),
           "<nav><a href=\"#services\">Services</a><a href=\"#findings\">Findings</a>"
           "<a href=\"#steps\">Next steps</a>"
           "<a href=\"#changes\">Changes</a><a href=\"#commands\">Commands</a>"
           "<a href=\"#manual\">Manual</a>"
           "<a href=\"inventory.csv\">inventory.csv</a></nav>"]
    if unfinished:
        out.append("<div class=\"banner\"><b>Partial results.</b> These commands did not finish: "
                   + ", ".join(f"<code>{_e(n)}</code>" for n in unfinished)
                   + ". Re-run with <code>--resume</code> to skip the ones that completed.</div>")

    pending = t.unidentified()
    if pending:
        out.append("<div class=\"banner\"><b>Open but not identified</b> (the scan stopped first): "
                   + _e(", ".join(f"{port}/{proto}" for proto, port in pending)) + "</div>")

    rows = []
    for s in svcs:
        prefix = f"{s['proto']}_{s['port']}_"
        links = " ".join(
            f"<a href=\"../scans/{quote(r.name)}.txt\">{_e(r.name[len(prefix):])}</a>"
            for r in t.results if r.name.startswith(prefix) and r.status in ("ok", "failed", "timeout", "truncated"))
        pv = _e(shown(s)) or "-"
        rows.append(f"<tr><td>{s['port']}/{s['proto']}</td><td>{_e(s['service'])}</td><td>{pv}</td><td>{links}</td></tr>")
    out.append("<h2 id=\"services\">Open services</h2><input data-filter=\"#svc\" placeholder=\"filter...\">"
               "<table id=\"svc\"><thead><tr><th>Port</th><th>Service</th><th>Product</th><th>Outputs</th></tr></thead>"
               f"<tbody>{''.join(rows) or ('<tr><td colspan=4>none identified</td></tr>' if pending else '<tr><td colspan=4>none found</td></tr>')}</tbody></table>")

    if t.no_reply():
        out.append(f"<p class=\"mut\">No reply, so open or filtered: {_e(', '.join(t.no_reply()))}</p>")

    if t.vhosts or t.leads:
        items = "".join(f"<li>{_e(v)}" + (f" <span class=\"mut\">(from {_e(t.leads[v])})</span>" if v in t.leads else "")
                        + "</li>" for v in sorted(t.vhosts | set(t.leads)))
        tested = (f"Each name was also sent as a Host header to {len(t.web_services)} web service(s)."
                  if t.web_services and t.vhosts else
                  "No web service was found, so none of these was tested as a virtual host.")
        out.append(f"<h2>Hostnames</h2><p class=\"mut\">Names given with --hostname or revealed by a tool. "
                   f"{_e(tested)}</p><ul>{items}</ul>")

    frows = "".join(
        f"<tr><td><span class=\"pill {_SEV_PILL.get(r['severity'], 'mut')}\">{_e(r['severity'])}</span></td>"
        f"<td>{_e(r['confidence'])}</td><td>{_e(r['description'])}</td><td><code>{_e(r['text'])}</code></td>"
        f"<td><a href=\"../scans/{quote(r['evidence'])}.txt\">{_e(r['source'])}</a>"
        + "".join(f" <a class=\"mut\" href=\"../scans/{quote(x)}.txt\">+{_e(x)}</a>" for x in r["also_seen_in"])
        + "</td></tr>"
        for r in _structured(t))
    out.append("<h2 id=\"findings\">Findings</h2><p class=\"mut\">Pattern matches only; verify manually. "
               "Confidence: <b>confirmed</b> = the tool's output proves it, <b>likely</b>, "
               "<b>possible</b> = needs a manual look. Severity ranks what to look at first; it is not a risk score.</p>"
               "<input data-filter=\"#fnd\" placeholder=\"filter...\">"
               "<table id=\"fnd\"><thead><tr><th>Severity</th><th>Confidence</th><th>Finding</th><th>Line</th>"
               "<th>Evidence</th></tr></thead>"
               f"<tbody>{frows or '<tr><td colspan=5>none</td></tr>'}</tbody></table>")

    steps = next_steps(t)
    if steps:
        out.append("<h2 id=\"steps\">Next steps</h2><p class=\"mut\">Suggested by hand; nothing here was run.</p><ul>"
                   + "".join(f"<li><span class=\"pill {_SEV_PILL.get(s, 'mut')}\">{_e(s)}</span> <b>{_e(d)}</b>"
                             + (f" x{n}" if n > 1 else "") + f": {_e(a, 400)}</li>" for s, d, a, n in steps) + "</ul>")

    if changes:
        items = ([f"<li class=\"ok\">new service {p}/{pr} ({_e(n)})</li>" for pr, p, n in changes["new_services"]]
                 + [f"<li class=\"warn\">not seen this run {p}/{pr} ({_e(n)}), may be a partial scan</li>"
                    for pr, p, n in changes["missing_services"]]
                 + [f"<li class=\"ok\">new finding {_e(d)}: <code>{_e(x)}</code></li>"
                    for d, x in changes["new_findings"]])
        out.append("<h2 id=\"changes\">Changes since previous run</h2><ul>" + ("".join(items) or "<li>no changes</li>") + "</ul>")

    problems = command_problems(t)
    if problems:
        prow = "".join(f"<tr><td><a href=\"../scans/{quote(n)}.txt\">{_e(n)}</a></td><td>{_e(reason)}</td>"
                       f"<td><code>{_e(d)}</code></td></tr>" for n, reason, d in problems)
        out.append("<h2 id=\"check\">Check these</h2><p class=\"mut\">Failed or returned nothing, so the check "
                   "may not have happened. \"No output\" can also be normal.</p><table><thead><tr><th>Scan</th>"
                   f"<th>Reason</th><th>Last line</th></tr></thead><tbody>{prow}</tbody></table>")

    crow = "".join(
        f"<tr><td><a href=\"../scans/{quote(r.name)}.txt\">{_e(r.name)}</a></td>"
        f"<td><span class=\"pill {_STATUS_CLASS.get(r.status, '')}\">{_e(r.status)}</span></td>"
        f"<td>{'-' if r.rc is None else r.rc}</td><td>{r.secs:.0f}s</td>"
        f"<td><code>{_e(r.cmd, 600)}</code></td></tr>" for r in t.results)
    out.append("<h2 id=\"commands\">Commands</h2><input data-filter=\"#cmd\" placeholder=\"filter...\">"
               "<table id=\"cmd\"><thead><tr><th>Scan</th><th>Status</th><th>rc</th><th>Time</th><th>Command</th></tr></thead>"
               f"<tbody>{crow}</tbody></table>")

    mrows = "".join(f"<tr><td>{_e(p)}</td><td>{_e(port)}</td><td><code>{_e(c, 1000)}</code></td>"
                    f"<td class=\"mut\">{_e(manual_note(c))}</td></tr>"
                    for p, port, c in sorted(set(t.manual)))
    out.append("<h2 id=\"manual\">Suggested manual commands</h2><p class=\"mut\">Not executed by HongRecon.</p>"
               "<table><thead><tr><th>Plugin</th><th>Port</th><th>Command</th><th>Note</th></tr></thead>"
               f"<tbody>{mrows or '<tr><td colspan=4>none</td></tr>'}</tbody></table>")
    if t.notes:
        out.append("<h2 id=\"notes\">Notes from product and version</h2><p class=\"mut\">Advisory only: confirm "
                   "the version and whether it is exposed, by hand.</p><ul>"
                   + "".join(f"<li><b>{_e(port)}</b> {_e(note)}</li>" for port, note in t.notes) + "</ul>")
    return _page(f"HongRecon - {t.address}", "".join(out))


def write_index(base, targets) -> None:
    """results/index.html + results/summary.json across all targets."""
    rows, agg, inv_rows, inv_html = [], [], [], []
    for t in targets:
        sev = Counter(r["severity"] for r in _structured(t))
        for row in inventory_rows(t):
            inv_rows.append(row)
            inv_html.append(f"<tr><td><a href=\"{quote(t.address)}/report/index.html\">{_e(t.address)}</a></td>"
                            f"<td>{row[1]}/{_e(row[2])}</td><td>{_e(row[3])}</td>"
                            f"<td>{_e(f'{row[4]} {row[5]}'.strip()) or '-'}</td></tr>")
        svcs = sorted(t.confirmed(), key=lambda s: (s['proto'], s['port']))
        ports = ", ".join(f"{s['port']}/{s['proto']}" for s in svcs)
        _c, unfinished = _stats(t)
        pending = [f"{port}/{proto}" for proto, port in t.unidentified()]
        if pending:
            ports = ", ".join(filter(None, [ports, "not identified: " + ", ".join(pending)]))
        state = ("<span class=\"pill warn\">partial</span>" if unfinished or pending
                 else "<span class=\"pill ok\">complete</span>")
        rows.append(f"<tr><td><a href=\"{quote(t.address)}/report/index.html\">{_e(t.address)}</a></td>"
                    f"<td>{state}</td><td>{len(svcs)}</td>"
                    f"<td class=\"{'bad' if sev['high'] else 'mut'}\">{sev['high']}</td>"
                    f"<td class=\"{'warn' if sev['medium'] else 'mut'}\">{sev['medium']}</td>"
                    f"<td class=\"mut\">{sev['info']}</td>"
                    f"<td>{_e(ports, 500) or '-'}</td></tr>")
        agg.append({"target": t.address, "services": len(svcs), "findings": len(t.findings),
                    "high": sev["high"], "medium": sev["medium"], "info": sev["info"],
                    "ports": [f"{s['port']}/{s['proto']}" for s in svcs],
                    "unidentified_ports": pending,
                    "complete": not (unfinished or pending)})
    body = ("<h1>HongRecon results</h1>"
            + _cards([(len(targets), "targets", "mut"),
                      (sum(len(t.confirmed()) for t in targets), "open services", "ok"),
                      (sum(len(t.findings) for t in targets), "findings",
                       "warn" if any(t.findings for t in targets) else "mut")])
            + "<input data-filter=\"#tg\" placeholder=\"filter...\">"
            "<table id=\"tg\"><thead><tr><th>Target</th><th>Status</th><th>Services</th>"
            "<th>High</th><th>Medium</th><th>Info</th><th>Ports</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
            "<h2>Service inventory</h2><p class=\"mut\">All hosts, also as <a href=\"inventory.csv\">inventory.csv</a>.</p>"
            "<input data-filter=\"#inv\" placeholder=\"filter by host, port, service, version...\">"
            "<table id=\"inv\"><thead><tr><th>Target</th><th>Port</th><th>Service</th><th>Product / version</th></tr></thead>"
            f"<tbody>{''.join(inv_html) or '<tr><td colspan=4>none</td></tr>'}</tbody></table>")
    fsutil.write_text(base / "index.html", _page("HongRecon results", body))
    fsutil.write_text(base / "summary.json", json.dumps(agg, indent=2))
    fsutil.write_text(base / "inventory.csv", _csv_text(inv_rows))


# --------------------------------------------------------------------------- #
# CherryTree (.ctd, plain XML)
# --------------------------------------------------------------------------- #
def _xml(text) -> str:
    return _XML_BAD.sub("", str(text))


def _write_cherrytree(t, svcs) -> None:
    ts = str(int(time.time()))
    root = ET.Element("cherrytree")
    counter = [0]

    def node(parent, name, text=""):
        counter[0] += 1
        n = ET.SubElement(parent, "node", name=_xml(name)[:80], prog_lang="custom-colors", tags="",
                          readonly="0", nosearch_me="0", nosearch_ch="0", custom_icon_id="0",
                          is_bold="0", foreground="", ts_creation=ts, ts_lastsave=ts,
                          unique_id=str(counter[0]))
        ET.SubElement(n, "rich_text").text = _xml(text)
        return n

    try:
        notes_text = (t.dir / "notes.md").read_text(encoding="utf-8")
    except OSError:
        notes_text = ""
    top = node(root, t.address, f"HongRecon export for {t.address}")
    node(top, "Notes", notes_text)
    node(top, "Findings", "\n".join(f"[{s}] {d}: {x}" for s, d, x in t.findings) or "none")
    svc_node = node(top, "Services", "\n".join(f"{s['port']}/{s['proto']}  {s['service']}  "
                                               f"{s['product']} {s['version']}" for s in svcs))
    for s in svcs:
        prefix = f"{s['proto']}_{s['port']}_"
        parts = []
        for r in t.results:
            if r.name.startswith(prefix):
                try:
                    body = (t.scandir / f"{r.name}.txt").read_text(encoding="utf-8", errors="replace")
                except OSError:
                    body = ""
                parts.append(f"===== {r.name} ({r.status}) =====\n{body[:MAX_NODE_CHARS]}")
        node(svc_node, f"{s['port']}/{s['proto']} {s['service']}", "\n\n".join(parts))
    node(top, "Manual commands", "\n\n".join(f"# {p} ({port})\n{c}" for p, port, c in sorted(set(t.manual))) or "none")

    path = t.reportdir / "cherrytree.ctd"
    ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)
    fsutil.chown(path)
