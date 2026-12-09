"""Console + file logging. Everything printed is sanitised: scan output is
attacker-controlled (banners, page titles...) and must not be able to inject
terminal escape sequences.

On a terminal the output is a compact event feed plus one live status line (spinner,
elapsed time, running tools) pinned to the bottom. When stdout is a pipe or a file the
classic one-line-per-event format is used, so logs stay greppable.
"""
from __future__ import annotations

import datetime
import os
import re
import shutil
import sys
import textwrap

# C0 controls (except \t \n) and C1 controls, incl. ESC
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def sanitize(text, limit: int = 300) -> str:
    return _CTRL.sub("", str(text)).strip()[:limit]


def _utf8() -> bool:
    enc = (getattr(sys.stdout, "encoding", "") or "").lower().replace("-", "").replace("_", "")
    return enc in ("utf8", "utf8sig")


UTF8 = _utf8()
SEP = "│" if UTF8 else "|"
ARROW = "▸" if UTF8 else ">"
_ICONS = ({"info": "•", "ok": "✔", "warn": "▲", "err": "✖", "find": "★", "cmd": "$"} if UTF8 else
          {"info": ".", "ok": "+", "warn": "!", "err": "x", "find": "*", "cmd": "$"})
_SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏" if UTF8 else "|/-\\"

_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_COLOURS = {
    "info": "\033[96m", "ok": "\033[92m", "warn": "\033[93m", "err": "\033[91m",
    "find": "\033[1m\033[95m", "cmd": "\033[94m",
    # styles used by the summary
    "title": "\033[1m\033[96m", "high": "\033[1m\033[91m", "med": "\033[93m", "low": "\033[2m",
    "dim": "\033[2m", "bold": "\033[1m",
}
_GUTTER = 8 + 1 + 1 + 1 + 15 + 1          # time, icon and target columns


def term_width() -> int:
    return shutil.get_terminal_size((100, 24)).columns


def rule(title: str = "", width: int = 0) -> str:
    """A horizontal rule with an optional centred title."""
    width = width or min(term_width(), 78)
    ch = "─" if UTF8 else "-"
    if not title:
        return ch * width
    side = max(2, (width - len(title) - 2) // 2)
    return f"{ch * side} {title} {ch * max(2, width - side - len(title) - 2)}"


def box(lines: list) -> list:
    """Lines inside a rounded box."""
    lines = [_CTRL.sub("", str(x)) for x in lines]
    inner = max(len(x) for x in lines)
    tl, tr, bl, br, h, v = "╭╮╰╯─│" if UTF8 else "++++-|"
    return ([f"{tl}{h * (inner + 2)}{tr}"]
            + [f"{v} {x.ljust(inner)} {v}" for x in lines]
            + [f"{bl}{h * (inner + 2)}{br}"])


class _Logger:
    def __init__(self):
        self.fh = None
        self.tty = sys.stdout.isatty()
        self.color = self.tty and "NO_COLOR" not in os.environ
        self.live = self.tty and os.environ.get("TERM", "") != "dumb"
        self.verbose = False          # show every command as it starts (-v)
        self._status = ""
        self._frame = 0
        self._drawn = False

    def open(self, path):
        self.fh = open(path, "a", encoding="utf-8", buffering=1)

    def close(self):
        if self.fh:
            self.fh.close()
            self.fh = None

    # ---- live status line ---------------------------------------------------
    def _clear(self) -> None:
        if self._drawn:
            sys.stdout.write("\r\033[2K")
            self._drawn = False

    def _draw(self) -> None:
        if not (self.live and self._status):
            return
        self._frame = (self._frame + 1) % len(_SPINNER)
        text = _CTRL.sub("", f"{_SPINNER[self._frame]} {self._status}")[: max(20, term_width() - 1)]
        if self.color:
            text = f"{_COLOURS['info']}{text}{_RESET}"
        sys.stdout.write("\r\033[2K" + text)
        sys.stdout.flush()
        self._drawn = True

    def status(self, text: str) -> None:
        """Set the pinned status line (empty string removes it)."""
        self._status = text
        if text:
            self._draw()
        else:
            self._clear()
            sys.stdout.flush()

    # ---- event feed ---------------------------------------------------------
    def __call__(self, level: str, who: str, msg) -> None:
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        msg = sanitize(msg, 2000)
        if self.fh:                              # the log file always keeps the full text
            self.fh.write(f"[{ts}] [{level.upper():4}] [{who}] {msg}\n")
        if not self.tty:
            print(f"[{ts}] [{level.upper():4}] [{who}] {msg}", flush=True)
            return
        if level == "cmd" and not self.verbose:  # commands stay in the log / report unless -v
            return
        self._clear()
        who = sanitize(who, 40)
        room = max(30, term_width() - _GUTTER)
        if level == "cmd":
            body = [msg if len(msg) <= room else msg[: room - 1].rstrip() + "…"]
        else:
            body = textwrap.wrap(msg, room, break_long_words=True, break_on_hyphens=False) or [""]
        icon = _ICONS.get(level, "•")
        col = _COLOURS.get(level, "")
        for i, part in enumerate(body):
            if i == 0:
                head = f"{ts} {icon} {who:<15} "
                if self.color:
                    head = f"{_DIM}{ts}{_RESET} {col}{icon}{_RESET} {who:<15} "
            else:
                head = " " * _GUTTER
            if self.color and level in ("warn", "err", "find"):
                part = f"{col}{part}{_RESET}"
            print(head + part, flush=True)
        self._draw()

    def raw(self, text: str = "", style: str = "") -> None:
        """A line with no prefix (banner, summary). Indentation is kept."""
        text = _CTRL.sub("", str(text))[:2000]
        if self.fh:
            self.fh.write(text + "\n")
        self._clear()
        if self.color and style:
            print(f"{_COLOURS.get(style, '')}{text}{_RESET}", flush=True)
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
