"""Plugin catalogue generated from the config, so the documentation cannot drift from it.

    python -m hongrecon.plugindocs            print the catalogue
    python -m hongrecon.plugindocs --write    rewrite docs/plugin-catalog.md
"""
from __future__ import annotations

import sys
from pathlib import Path

from .config import load

DATA = Path(__file__).resolve().parent / "data" / "plugins.json"
TARGET = Path(__file__).resolve().parent.parent / "docs" / "plugin-catalog.md"


def _cell(text) -> str:
    return str(text).replace("|", "/").replace("\n", " ")


def render(cfg) -> str:
    lines = ["# Plugin catalogue", "",
             "Generated from `hongrecon/data/plugins.json` by `python -m hongrecon.plugindocs --write`. "
             "Do not edit by hand; edit the config and regenerate (a test checks this file is current).", "",
             f"{len(cfg.plugins)} plugins, {len(cfg.patterns)} finding patterns.", "",
             "## Plugins", "",
             "| Plugin | Default | Runs on | Tool | Tags | What it does |",
             "|--------|---------|---------|------|------|--------------|"]
    for p in cfg.plugins:
        on = ", ".join(s.strip("^$") for s in p.services) or "any service"
        if p.ports:
            on += " on " + ",".join(map(str, p.ports))
        if p.proto:
            on += f" ({p.proto})"
        if p.triggered_by:
            on += "; after: " + ", ".join(p.triggered_by)
        tool = p.tokens[0] if p.command and not p.shell and p.tokens else "manual only"
        flags = [f for f, v in (("heavy", p.heavy), ("root", p.root), ("needs creds", p.needs_creds),
                                  ("once per host", p.host_wide)) if v]
        about = p.description + (f" ({', '.join(flags)})" if flags else "")
        lines.append(f"| `{p.name}` | {'on' if p.enabled else 'off'} | {_cell(on)} | {_cell(tool)} | "
                     f"{_cell(', '.join(sorted(p.tags)))} | {_cell(about)} |")
    lines += ["", "## Finding patterns", "",
              "| Finding | Severity | Confidence | Next step |", "|---------|----------|------------|-----------|"]
    for pat in cfg.patterns:
        lines.append(f"| {_cell(pat.description)} | {pat.severity} | {pat.confidence} | {_cell(pat.advice) or '-'} |")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    text = render(load(DATA))
    if "--write" in argv:
        TARGET.write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {TARGET}")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
