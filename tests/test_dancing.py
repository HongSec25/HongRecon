"""Problems found scanning a Windows SMB target."""
from pathlib import Path
from types import SimpleNamespace

import pytest

import hongrecon
from hongrecon.config import load
from hongrecon.models import Target
from hongrecon.runner import clean_output
from hongrecon.scanner import Recon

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


def test_no_brute_force_on_windows_system_listeners(tmp_path):
    recon = Recon.__new__(Recon)
    recon.cfg, recon._hint_logged, recon.plugins = CFG, set(), list(CFG.plugins)
    recon.opts = SimpleNamespace(vhost_discovery=False, only=[], plugin_options={})
    launched = []
    recon.spawn = lambda t, coro: None
    recon.run_plugin = lambda t, p, s, svc, **kw: launched.append(p.name)
    base = {"proto": "tcp", "tunnel": "", "name": "http", "version": ""}
    recon.dispatch(Target("10.0.0.1", tmp_path), [{**base, "port": 47001, "product": "Microsoft HTTPAPI httpd"}])
    assert "feroxbuster" not in launched and "curl-headers" in launched
    launched.clear()
    recon.dispatch(Target("10.0.0.2", tmp_path), [{**base, "port": 80, "product": "Microsoft HTTPAPI httpd"}])
    assert "feroxbuster" in launched


def test_failed_login_is_not_a_finding():
    assert SMB not in hits("[-] Could not establish null session: STATUS_ACCESS_DENIED")
