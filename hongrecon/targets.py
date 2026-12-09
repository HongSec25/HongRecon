"""Target parsing and scope enforcement.

Typos are the main way to scan the wrong thing, so this is strict:
  * anything that is not a clean IPv4 / CIDR / hostname is an error (never guessed)
  * leading '-' is refused (argument injection into nmap)
  * oversized ranges need an explicit --max-hosts
  * public addresses need --allow-public
  * --scope is an allowlist, --exclude a denylist
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket

from .ui import log

_LABEL = r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
HOST_RE = re.compile(rf"^{_LABEL}(\.{_LABEL})*$")
_BROADCAST = ipaddress.IPv4Address("255.255.255.255")


class TargetError(Exception):
    pass


def parse_nets(values, what: str) -> list:
    nets = []
    for v in values:
        try:
            nets.append(ipaddress.ip_network(v, strict=False))
        except ValueError:
            raise TargetError(f"{what}: {v!r} is not a valid IP/CIDR")
    return nets


def _expand_one(s: str, max_hosts: int) -> list:
    if s.startswith("-"):
        raise TargetError(f"{s!r}: targets may not start with '-'")
    if len(s) > 253:
        raise TargetError(f"{s[:30]!r}...: too long")
    if ":" in s:
        raise TargetError(f"{s!r}: IPv6 is not supported")
    try:
        net = ipaddress.ip_network(s, strict=False)
    except ValueError:
        if re.fullmatch(r"[0-9./]+", s):
            raise TargetError(f"{s!r}: not a valid IPv4 address or CIDR")
        if not HOST_RE.fullmatch(s):
            raise TargetError(f"{s!r}: not a valid hostname")
        return [s.lower()]
    usable = net.num_addresses - (2 if net.prefixlen < 31 else 0)
    if usable > max_hosts:
        raise TargetError(f"{s}: {usable} hosts exceeds --max-hosts {max_hosts} "
                          f"(raise it explicitly if intended)")
    hosts = list(net) if net.prefixlen >= 31 else list(net.hosts())
    return [str(h) for h in hosts]


def _refuse_reason(ip, allow_public: bool, scope: list):
    if ip.is_multicast or ip.is_unspecified or ip.is_reserved or ip == _BROADCAST:
        return "not a unicast host address"
    if scope and not any(ip in n for n in scope):
        return "outside --scope"
    if ip.is_global and not allow_public:
        return "public address (add --allow-public if you are authorised to test it)"
    return None


async def _resolve(host: str) -> list:
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except OSError:
        return []
    return list(dict.fromkeys(ipaddress.ip_address(i[4][0]) for i in infos))


async def prepare(specs, *, max_hosts: int, allow_public: bool, scope: list, exclude: list) -> list:
    errors, addrs = [], []
    for raw in specs:
        s = raw.split("#", 1)[0].strip()
        if not s:
            continue
        try:
            addrs.extend(_expand_one(s, max_hosts))
        except TargetError as exc:
            errors.append(str(exc))
    if errors:
        raise TargetError("\n".join(errors))
    addrs = list(dict.fromkeys(addrs))
    if len(addrs) > max_hosts:
        raise TargetError(f"{len(addrs)} targets exceeds --max-hosts {max_hosts}")

    keep, problems = [], []
    for a in addrs:
        try:
            ips = [ipaddress.ip_address(a)]
        except ValueError:
            ips = await _resolve(a)
            if not ips:
                problems.append(f"{a}: does not resolve")
                continue
        if any(ip in n for ip in ips for n in exclude):
            log("info", "scope", f"{a}: excluded by --exclude")
            continue
        reason = next((r for r in (_refuse_reason(ip, allow_public, scope) for ip in ips) if r), None)
        if reason:
            problems.append(f"{a} ({', '.join(map(str, ips))}): {reason}")
            continue
        keep.append(a)
    if problems:
        raise TargetError("\n".join(problems))
    if not keep:
        raise TargetError("no targets left to scan")
    return keep
