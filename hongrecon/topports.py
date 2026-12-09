"""Explicit top-N TCP port list from nmap's own frequency table.

The quick scan is run with `-p <list>` and the full scan with `-p- --exclude-ports <same list>`.
Both sides use the identical string, so no port can fall between the two scans, and the full
scan never repeats work the quick scan already did.
"""
from __future__ import annotations

NMAP_SERVICES = ("/usr/share/nmap/nmap-services", "/usr/local/share/nmap/nmap-services")


def top_tcp_ports(n: int, paths=NMAP_SERVICES):
    """The n most frequent TCP ports (sorted), or None if the table is missing/too small."""
    for path in paths:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        freq = {}
        for line in lines:
            if not line or line[0] == "#":
                continue
            parts = line.split()
            if len(parts) < 3 or not parts[1].endswith("/tcp"):
                continue
            try:
                port, ratio = int(parts[1][:-4]), float(parts[2])
            except ValueError:
                continue
            if 1 <= port <= 65535:
                freq[port] = max(ratio, freq.get(port, 0.0))
        if len(freq) >= n:
            ranked = sorted(freq.items(), key=lambda kv: (-kv[1], kv[0]))[:n]
            return sorted(p for p, _ in ranked)
    return None


def compress(ports) -> str:
    """[1,2,3,5,7,8] -> '1-3,5,7-8'"""
    ranges, start, prev = [], None, None
    for p in sorted(set(ports)):
        if start is None:
            start = prev = p
        elif p == prev + 1:
            prev = p
        else:
            ranges.append((start, prev))
            start = prev = p
    if start is not None:
        ranges.append((start, prev))
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in ranges)
