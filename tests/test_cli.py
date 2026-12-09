import argparse

import pytest

from hongrecon.cli import parse_force, parse_ports
from hongrecon.scanner import tag_groups, validate_nmap_extra


def test_ports_bare_list_is_tcp():
    assert parse_ports("80,443") == ("80,443", None)


def test_ports_prefixes():
    assert parse_ports("T:21,80,U:53,161") == ("21,80", "53,161")
    assert parse_ports("B:53") == ("53", "53")
    assert parse_ports("T:8000-8100") == ("8000-8100", None)


@pytest.mark.parametrize("bad", ["0", "70000", "90-80", "abc", "", "T:"])
def test_ports_invalid(bad):
    with pytest.raises(argparse.ArgumentTypeError):
        parse_ports(bad)


def test_force_services():
    out = parse_force(["tcp/443/https/secure,udp/161/snmp", "tcp/80/http"])
    assert [(s["proto"], s["port"], s["name"], s["tunnel"]) for s in out] == [
        ("tcp", 443, "https", "ssl"), ("udp", 161, "snmp", ""), ("tcp", 80, "http", "")]


@pytest.mark.parametrize("bad", ["http", "tcp/99999/http", "tcp/80", "tcp/80/http/maybe", "tcp/80/ht tp"])
def test_force_services_invalid(bad):
    with pytest.raises(argparse.ArgumentTypeError):
        parse_force([bad])


def test_nmap_extra_allows_harmless_flags():
    assert validate_nmap_extra("-sV --reason -Pn") == ["-sV", "--reason", "-Pn"]
    assert validate_nmap_extra("") == []


@pytest.mark.parametrize("bad", ["-oX out.xml", "-p80", "--top-ports 5", "-iL hosts.txt", "-F",
                                 "--resume x", "-oA=x"])
def test_nmap_extra_rejects_conflicting_flags(bad):
    with pytest.raises(ValueError):
        validate_nmap_extra(bad)


def test_tag_groups():
    assert tag_groups(["web+safe", "smb"]) == [frozenset({"web", "safe"}), frozenset({"smb"})]
