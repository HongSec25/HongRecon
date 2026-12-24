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
import platform
import re
import shutil
import sys
import textwrap

from . import compat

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
_ICONS = {"info": "[*]", "ok": "[+]", "warn": "[!]", "err": "[-]", "find": "[+]", "cmd": "[$]"}
_SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏" if UTF8 else "|/-\\"

_RESET = "\033[0m"
_BOLD = "\033[1m"

# Mid-tone 256-colour shades, readable on both light and dark backgrounds. The bright
# cyan / yellow and the "faint" attribute wash out on light or transparent terminals.
_GREEN = "\033[38;5;28m"
_RED = "\033[38;5;160m"
_ORANGE = "\033[38;5;166m"      # used where yellow would normally be
_BLUE = "\033[38;5;32m"
_PINK = "\033[38;5;163m"
_GREY = "\033[38;5;244m"        # secondary text
_COLOURS = {
    "info": _BLUE, "ok": _GREEN, "warn": _ORANGE, "err": _RED,
    "find": _BOLD + _PINK, "cmd": _BLUE,
    # styles used by the banner and summary
    "title": _BOLD + _GREEN, "high": _BOLD + _RED, "med": _ORANGE, "low": _GREY,
    "dim": _GREY, "bold": _BOLD,
}
_TAGCOL = {"info": _BOLD + _BLUE, "ok": _BOLD + _GREEN, "warn": _BOLD + _ORANGE,
           "err": _BOLD + _RED, "find": _BOLD + _PINK, "cmd": _GREY}
_GUTTER = 8 + 1 + 3 + 1 + 15 + 1          # time, [*] marker and target columns

# ---- logo -----------------------------------------------------------------------
def _glyph(*rows: str) -> list:
    """Pad a glyph to 5 rows of equal width so glyphs can be joined row by row."""
    width = max(len(r) for r in rows)
    return [r.ljust(width) for r in list(rows) + [""] * (5 - len(rows))]


_GLYPHS = {
    "H": _glyph(" _  _ ", "| || |", "| __ |", "|_||_|"),
    "o": _glyph("     ", " ___ ", "/ _ \\", "\\___/"),
    "n": _glyph("      ", " _ _  ", "| ' \\ ", "|_||_|"),
    "g": _glyph("       ", " __ _  ", "/ _` | ", "\\__, | ", "|___/  "),
    " ": _glyph("  ", "  ", "  ", "  "),
    "R": _glyph(" ___ ", "| _ \\", "|   /", "|_|_\\"),
    "e": _glyph("     ", " ___ ", "/ -_)", "\\___|"),
    "c": _glyph("    ", " __ ", "/ _|", "\\__|"),
}


def logo(text: str = "Hong Recon") -> list:
    """ASCII-art title, built row by row from the glyph table."""
    rows = ["".join(_GLYPHS[ch][i] for ch in text).rstrip() for i in range(5)]
    return [r for r in rows if r]


_BLOCK = {
    "H": ["██╗  ██╗", "██║  ██║", "███████║", "██╔══██║", "██║  ██║", "╚═╝  ╚═╝"],
    "O": [" ██████╗ ", "██╔═══██╗", "██║   ██║", "██║   ██║", "╚██████╔╝", " ╚═════╝ "],
    "N": ["███╗   ██╗", "████╗  ██║", "██╔██╗ ██║", "██║╚██╗██║", "██║ ╚████║", "╚═╝  ╚═══╝"],
    "G": [" ██████╗ ", "██╔════╝ ", "██║  ███╗", "██║   ██║", "╚██████╔╝", " ╚═════╝ "],
}


def block_logo(text: str = "HONG") -> list:
    """Large block-letter title. Needs a UTF-8 terminal; otherwise the small ASCII logo is used."""
    if not UTF8:
        return logo("Hong")
    return ["".join(_BLOCK[c][i] for c in text).rstrip() for i in range(6)]


def panel(sections: list, min_width: int = 0) -> list:
    """Rounded box; each section is a list of lines and sections are divided by a rule."""
    sections = [[_CTRL.sub("", str(x)) for x in sec] for sec in sections]
    inner = max([min_width] + [len(x) for sec in sections for x in sec])
    tl, tr, bl, br, h, v, ml, mr = "╭╮╰╯─│├┤" if UTF8 else "++++-|++"
    out = [f"{tl}{h * (inner + 2)}{tr}"]
    for i, sec in enumerate(sections):
        if i:
            out.append(f"{ml}{h * (inner + 2)}{mr}")
        out += [f"{v} {x.ljust(inner)} {v}" for x in sec]
    out.append(f"{bl}{h * (inner + 2)}{br}")
    return out


def startup_banner(mode: str, version: str, plugins: int = 0, enabled: int = 0,
                   privileged: bool = False) -> list:
    """The shared startup banner. INTERACTIVE gets the full panel with the logo and a status
    table; CLI gets the compact one. Every value shown is read from the running tool."""
    dot = "•" if UTF8 else "|"
    title = "HONGRECON  |  RECONNAISSANCE FRAMEWORK"
    tagline = f"Service Discovery {dot} Enumeration {dot} Reporting"
    if mode.upper() != "INTERACTIVE":
        head = [title, "Service Discovery  |  Enumeration  |  Reporting",
                f"Version {version}  |  Mode: {mode.upper()}",
                "Only scan systems you are authorised to test."]
        if not plugins:
            return panel([head], 52)
        who = "ROOT" if privileged else "user (no SYN/UDP scans)"
        return panel([head, [f"{platform.system() or 'Unknown'}  |  {who}  |  {enabled}/{plugins} plugins"]], 52)
    art = [""] + ["  " + row for row in block_logo()] + [""]
    status = [f"{'VERSION':<12}{version}",
              f"{'MODE':<12}{mode.upper()}",
              f"{'PLATFORM':<12}{platform.system().upper() or 'UNKNOWN'}",
              f"{'PRIVILEGES':<12}" + ("ROOT" if privileged else "USER (no SYN/UDP scans, use sudo)"),
              f"{'PLUGINS':<12}{enabled} enabled of {plugins}"]
    return panel([art + [f"  {title}", f"  {tagline}", ""], ["  " + s for s in status]], 54)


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
        ansi = self.tty and compat.enable_ansi()      # old Windows consoles print escapes as text
        self.color = ansi and "NO_COLOR" not in os.environ
        self.live = ansi and os.environ.get("TERM", "") != "dumb"
        self.verbose = False          # show every command as it starts (-v)
        self.console = False          # running inside the interactive console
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
            text = f"{_COLOURS['ok']}{text}{_RESET}"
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
        icon = _ICONS.get(level, "[*]")
        col = _TAGCOL.get(level, "")
        for i, part in enumerate(body):
            if i == 0:
                head = f"{ts} {icon} {who:<15} "
                if self.color:
                    head = f"{_GREY}{ts}{_RESET} {col}{icon}{_RESET} {who:<15} "
            else:
                head = " " * _GUTTER
            if self.color and level in ("find", "err"):
                part = f"{_BOLD if level == 'find' else ''}{part}{_RESET}"
            print(head + part, flush=True)
        self._draw()

    def tag(self, level: str, msg) -> None:
        """Console message in the msfconsole style: '[*] text', '[+] ...', '[!] ...', '[-] ...'."""
        text = _CTRL.sub("", str(msg))[:2000]
        mark = _ICONS.get(level, "[*]")
        self._clear()
        if self.color:
            print(f"{_TAGCOL.get(level, '')}{mark}{_RESET} {text}", flush=True)
        else:
            print(f"{mark} {text}", flush=True)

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
