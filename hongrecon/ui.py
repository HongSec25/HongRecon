"""Console + file logging. Everything printed is sanitised: scan output is
attacker-controlled (banners, page titles...) and must not be able to inject
terminal escape sequences."""
from __future__ import annotations

import datetime
import os
import re
import shutil
import sys

# C0 controls (except \t \n) and C1 controls, incl. ESC
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def sanitize(text, limit: int = 300) -> str:
    return _CTRL.sub("", str(text)).strip()[:limit]


_COLOURS = {
    "info": "\033[96m", "ok": "\033[92m", "warn": "\033[93m",
    "err": "\033[91m", "find": "\033[1m\033[92m", "cmd": "\033[94m",
}
_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"


def term_width() -> int:
    return shutil.get_terminal_size((120, 24)).columns


class _Logger:
    def __init__(self):
        self.fh = None
        self.tty = sys.stdout.isatty()
        self.color = self.tty and "NO_COLOR" not in os.environ

    def open(self, path):
        self.fh = open(path, "a", encoding="utf-8", buffering=1)

    def close(self):
        if self.fh:
            self.fh.close()
            self.fh = None

    def __call__(self, level: str, who: str, msg) -> None:
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        msg = sanitize(msg, 2000)
        prefix = f"[{ts}] [{level.upper():4}] [{who}] "
        if self.fh:                              # the log file always keeps the full text
            self.fh.write(prefix + msg + "\n")
        shown = msg
        if self.tty and level == "cmd":          # long nmap port lists would flood the screen
            room = max(50, term_width() - len(prefix) - 24)
            if len(msg) > room:
                shown = f"{msg[:room].rstrip()} ... [+{len(msg) - room} chars, full command in report]"
        if self.color:
            print(f"{_DIM}[{ts}]{_RESET} {_COLOURS.get(level, '')}[{level.upper():4}]{_RESET} "
                  f"[{who}] {shown}", flush=True)
        else:
            print(prefix + shown, flush=True)

    def raw(self, text: str = "", level: str = "") -> None:
        """A line with no timestamp prefix (summary tables). Indentation is kept."""
        text = _CTRL.sub("", str(text))[:2000]
        if self.fh:
            self.fh.write(text + "\n")
        if self.color and level:
            print(f"{_BOLD}{_COLOURS.get(level, '')}{text}{_RESET}", flush=True)
        else:
            print(text, flush=True)


log = _Logger()


def table(headers: list, rows: list) -> list:
    """Aligned plain-text table as a list of lines."""
    rows = [[_CTRL.sub("", str(c)) for c in r] for r in rows]
    widths = [len(h) for h in headers]
    for r in rows:
        for i, c in enumerate(r):
            widths[i] = max(widths[i], len(c))

    def line(cells):
        return "  ".join(c.ljust(w) for c, w in zip(cells, widths)).rstrip()

    return [line(headers), "  ".join("-" * w for w in widths)] + [line(r) for r in rows]
