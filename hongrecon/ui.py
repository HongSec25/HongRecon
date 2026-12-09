"""Console + file logging. Everything printed is sanitised: scan output is
attacker-controlled (banners, page titles...) and must not be able to inject
terminal escape sequences."""
from __future__ import annotations

import datetime
import re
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


class _Logger:
    def __init__(self):
        self.fh = None
        self.tty = sys.stdout.isatty()

    def open(self, path):
        self.fh = open(path, "a", encoding="utf-8", buffering=1)

    def close(self):
        if self.fh:
            self.fh.close()
            self.fh = None

    def __call__(self, level: str, who: str, msg) -> None:
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        msg = sanitize(msg, 2000)
        plain = f"[{ts}] [{level.upper():4}] [{who}] {msg}"
        if self.fh:
            self.fh.write(plain + "\n")
        if self.tty:
            col = _COLOURS.get(level, "")
            print(f"{_BOLD}[{ts}]{_RESET} {col}[{level.upper():4}]{_RESET} [{who}] {msg}",
                  flush=True)
        else:
            print(plain, flush=True)


log = _Logger()
