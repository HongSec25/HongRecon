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
        })
    return found
