"""Problems found scanning a Windows SMB target."""
from pathlib import Path

import pytest

import hongrecon
from hongrecon.config import load
from hongrecon.runner import clean_output

CFG = load(Path(hongrecon.__file__).parent / "data" / "plugins.json")
SMB = "SMB null/guest session"


def hits(line):
    return {p.description for p in CFG.patterns if p.regex.search(line)}


def test_enum4linux_section_heading_is_not_a_finding():
    line = clean_output("\x1b[94m[*] Check for anonymous access (null session)\x1b[0m")
    assert line == "[*] Check for anonymous access (null session)"
    assert SMB not in hits(line)


@pytest.mark.parametrize("line", [
    "[+] Server allows authentication via username '' and password ''",
    "[+] Server allows authentication via username 'kqzrtyp' and password ''",
    "|   account_used: guest. Server allows authentication as guest",
])
def test_real_anonymous_access_is_still_found(line):
    assert SMB in hits(line)


def test_failed_login_is_not_a_finding():
    assert SMB not in hits("[-] Could not establish null session: STATUS_ACCESS_DENIED")
