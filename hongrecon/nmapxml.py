"""Parse nmap XML into plain dicts. Everything in the file originates from the
scanned host (banners, product strings), so values are size-capped and reduced
to a safe character set before being used anywhere (filenames, argv, reports)."""
from __future__ import annotations

import os
import re
import xml.etree.ElementTree as ET

MAX_XML_BYTES = 32 * 1024 * 1024
_UNSAFE = re.compile(r"[^A-Za-z0-9 ._+/:()-]")


def clean(value, limit: int = 80) -> str:
    return _UNSAFE.sub("", value or "")[:limit].strip().lstrip("-").strip()


_FP_BANNER = re.compile(r'\(\w+,\d+,"((?:[^"\\]|\\.)*)"\)')
_FP_ESC = re.compile(r"\\(x[0-9a-fA-F]{2}|.)")


def _unescape(m) -> str:
    c = m.group(1)
    return chr(int(c[1:], 16)) if c[0] == "x" and len(c) == 3 else {"r": "\r", "n": "\n", "t": "\t"}.get(c, c)


def banner_from_fingerprint(fp: str) -> str:
    """First line the service said, from nmap's 'unrecognized service' fingerprint (SF-Port21-TCP:...)."""
    m = _FP_BANNER.search(re.sub(r"\s?SF:|[\r\n]", "", fp or ""))     # nmap wraps the fingerprint: "\nSF:"
    if not m:
        return ""
    text = _FP_ESC.sub(_unescape, m.group(1))
    return clean(text.replace("\r", "\n").split("\n")[0], 60)


def shown(s: dict) -> str:
    """What to print in a version column: product and version, else the banner nmap could not identify."""
    pv = f"{s.get('product', '')} {s.get('version', '')}".strip()
    return pv or (f"banner: {s['banner']}" if s.get("banner") else "")


def parse(path, proto: str, allow_filtered: bool = False) -> list:
    try:
        if os.path.getsize(path) > MAX_XML_BYTES:
            return []
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError):
        return []
    found = []
    for port in root.iter("port"):
        state = port.find("state")
        if state is None:
            continue
        st = state.get("state", "")
        if st != "open" and not (allow_filtered and st == "open|filtered"):
            continue
        try:
            number = int(port.get("portid", ""))
        except ValueError:
            continue
        if not 1 <= number <= 65535:
            continue
        svc = port.find("service")
        get = (lambda k: svc.get(k, "")) if svc is not None else (lambda k: "")
        found.append({
            "proto": "udp" if port.get("protocol") == "udp" else "tcp" if port.get("protocol") == "tcp" else proto,
            "port": number,
            "name": re.sub(r"[^a-z0-9_.+-]", "", get("name").lower())[:40],
            "tunnel": "ssl" if get("tunnel") == "ssl" else "",
            "product": clean(get("product")),
            "version": clean(get("version")),
            **({"unrecognized": True, "banner": banner_from_fingerprint(get("servicefp"))}
               if get("servicefp") and not get("product") else {}),
        })
    return found
