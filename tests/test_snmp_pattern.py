"""Any community string that answers is a finding, not only public / private."""
from pathlib import Path

import pytest

import hongrecon
from hongrecon.config import load

CFG = load(Path(hongrecon.__file__).parent / "data" / "plugins.json")
SNMP = "SNMP community string answers"


def hits(line):
    return {p.description for p in CFG.patterns if p.regex.search(line)}


@pytest.mark.parametrize("line", [
    "10.0.0.1 [public] Linux box 5.4.0 x86_64",
    "10.0.0.1 [s3cretname] Linux box 5.4.0 x86_64",
])
def test_answering_community_is_reported(line):
    assert SNMP in hits(line)


@pytest.mark.parametrize("line", [
    "Scanning 1 hosts, 121 communities",
    "Timeout: No Response from 10.0.0.1",
    "[+] 10.0.0.1 is up",
])
def test_other_lines_are_not(line):
    assert SNMP not in hits(line)
