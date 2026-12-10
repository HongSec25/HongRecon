"""Unidentified ports, domains from hostnames, searchsploit suggestions and tighter patterns."""
import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import hongrecon
from hongrecon.config import load
from hongrecon.models import Target
from hongrecon.report import write_index, write_reports
from hongrecon.runner import Result
from hongrecon.scanner import Recon, base_domain, searchsploit_command

CFG = load(Path(hongrecon.__file__).parent / "data" / "plugins.json")
P = {p.name: p for p in CFG.plugins}
DNS = {"proto": "tcp", "port": 53, "name": "domain", "tunnel": "", "product": "", "version": ""}


def make_recon(plugins, **kw):
    """A Recon that records what it would launch instead of running anything."""
    opts = SimpleNamespace(only=[], plugin_options={}, vhost_discovery=True, threads=10)
    opts.__dict__.update(kw)
    recon = Recon.__new__(Recon)
    recon.opts, recon.cfg, recon.plugins = opts, CFG, [P[n] for n in plugins]
    recon._hint_logged = set()
    recon.launched = []
    recon.spawn = lambda t, coro: None
    recon.run_plugin = lambda t, p, s, svc, host=None, domain=None: recon.launched.append((p.name, domain))
    return recon


# ---- ports found but never identified ---------------------------------------
def test_unidentified_ports_are_reported_not_called_missing(tmp_path, capsys):
    t = Target("10.0.0.1", tmp_path)
    t.seen = {("tcp", 22), ("tcp", 80)}
    t.results.append(Result("tcp_full", None, 1.0, "nmap", "interrupted"))
    assert t.unidentified() == [("tcp", 22), ("tcp", 80)]

    write_reports(t)
    write_index(tmp_path, [t])
    md = (t.reportdir / "summary.md").read_text(encoding="utf-8")
    assert "22/tcp, 80/tcp" in md and "none found" not in md
    data = json.loads((t.reportdir / "summary.json").read_text(encoding="utf-8"))
    assert data["unidentified_ports"] == ["22/tcp", "80/tcp"] and data["complete"] is False
    assert "not identified: 22/tcp, 80/tcp" in (tmp_path / "index.html").read_text(encoding="utf-8")

    recon = Recon.__new__(Recon)
    recon.cfg, recon.runner = CFG, SimpleNamespace(missing=set())
    recon.print_summary([t])
    out = capsys.readouterr().out
    assert "open but not identified: 22/tcp, 80/tcp" in out and "no open ports found" not in out


def test_checked_ports_are_not_unidentified(tmp_path):
    t = Target("10.0.0.1", tmp_path)
    t.seen = {("udp", 161), ("udp", 500)}
    t.dispatched = {("udp", 161)}
    t.checked = {("udp", 161), ("udp", 500)}     # 500 was only open|filtered
    assert t.unidentified() == []


# ---- domains from hostnames --------------------------------------------------
@pytest.mark.parametrize("host,expected", [
    ("box.htb", "box.htb"),
    ("portal.dev.box.htb", "box.htb"),
    ("www.example.co.uk", "example.co.uk"),
    ("dc01", None),
    ("10.10.10.5", None),
])
def test_base_domain(host, expected):
    assert base_domain(host) == expected


@pytest.mark.parametrize("domain_first", [True, False])
def test_dns_plugin_starts_once_whichever_is_found_first(tmp_path, domain_first):
    t = Target("10.0.0.1", tmp_path)
    recon = make_recon(["dns-zone-transfer"])
    steps = [lambda: recon.add_vhost(t, "box.htb"), lambda: recon.dispatch(t, [dict(DNS)])]
    for step in steps if domain_first else reversed(steps):
        step()
    recon.add_vhost(t, "dev.box.htb")            # same domain: nothing new
    assert recon.launched == [("dns-zone-transfer", "box.htb")]


def test_no_auto_start_when_disabled_or_set_by_user(tmp_path):
    for kw, expected in (({"vhost_discovery": False}, [("dns-zone-transfer", None)]),
                         ({"plugin_options": {"dns-zone-transfer": {"domain": "mine.htb"}}},
                          [("dns-zone-transfer", None)])):
        t = Target("10.0.0.1", tmp_path)
        recon = make_recon(["dns-zone-transfer"], **kw)
        recon.dispatch(t, [dict(DNS)])
        if kw.get("vhost_discovery", True):
            recon.add_vhost(t, "box.htb")
        assert recon.launched == expected


def test_redirects_cannot_start_unlimited_domains(tmp_path):
    t = Target("10.0.0.1", tmp_path)
    recon = make_recon(["dns-zone-transfer"])
    recon.dispatch(t, [dict(DNS)])
    for name in ("a.htb", "b.htb", "c.htb", "d.htb"):
        recon.add_vhost(t, name)
    assert [d for _p, d in recon.launched] == ["a.htb", "b.htb"]


def test_discovered_domain_only_queries_the_target(tmp_path):
    ran = []

    async def run(t, name, argv, **kw):
        ran.append((name, argv))
        return Result(name, 0, 0.0, " ".join(argv), "ok")

    recon = make_recon(["dns-zone-transfer"])
    del recon.run_plugin                         # use the real one
    recon.runner = SimpleNamespace(run=run)
    recon.creds = {"username": None, "password": None, "domain": "WORKGROUP"}
    recon.secrets, recon._glimits, recon._tlimits = (), {}, {}
    t = Target("10.0.0.1", tmp_path)
    asyncio.run(recon.run_plugin(t, P["dns-zone-transfer"], DNS, "dns", domain="box.htb"))
    assert ran == [("tcp_53_dns-zone-transfer_dom-box.htb",
                    ["dig", "axfr", "box.htb", "@10.0.0.1", "-p", "53"])]


# ---- searchsploit suggestions -----------------------------------------------
@pytest.mark.parametrize("product,version,expected", [
    ("Apache httpd", "2.4.49", "searchsploit Apache 2.4.49"),
    ("OpenSSH", "8.2p1 Ubuntu 4ubuntu0.5", "searchsploit OpenSSH 8.2p1"),
    ("vsftpd", "2.3.4", "searchsploit vsftpd 2.3.4"),
    ("Microsoft Windows RPC", "", None),
    ("", "1.0", None),
])
def test_searchsploit_command(product, version, expected):
    assert searchsploit_command(product, version) == expected


def test_searchsploit_command_cannot_inject():
    cmd = searchsploit_command("--update; $(id)", "1.0`reboot`")
    assert cmd == "searchsploit update id 1.0"


def test_dispatch_adds_the_suggestion(tmp_path):
    t = Target("10.0.0.1", tmp_path)
    make_recon([]).dispatch(t, [{**DNS, "product": "dnsmasq", "version": "2.80"}])
    assert t.manual == [("searchsploit", "tcp/53", "searchsploit dnsmasq 2.80")]


# ---- fewer false findings ----------------------------------------------------
def _hits(line):
    return {p.description for p in CFG.patterns if p.regex.search(line)}


@pytest.mark.parametrize("line", [
    "|     State: NOT VULNERABLE",
    "Server: Microsoft-HTTPAPI/2.0",
    "curl http://10.0.0.1:5985/wsman",
    "wsman-status=404",
    "| mongodb-databases: ",
    "|   errmsg = unauthorized",
    "available databases: [3]",
])
def test_harmless_lines_are_not_findings(line):
    assert not _hits(line) & {"Script reports VULNERABLE", "WinRM endpoint responds",
                              "MongoDB reachable without authentication"}


@pytest.mark.parametrize("line,description", [
    ("|     State: VULNERABLE", "Script reports VULNERABLE"),
    ("|     State: LIKELY VULNERABLE", "Script reports VULNERABLE"),
    ("wsman-status=405", "WinRM endpoint responds"),
    ("|       sizeOnDisk = 83886080", "MongoDB reachable without authentication"),
    (";; XFR size: 12 records (messages 1, bytes 318)", "Zone transfer succeeded"),
    ("[+] Zone Transfer was successful!!", "Zone transfer succeeded"),
])
def test_real_evidence_is_still_found(line, description):
    assert description in _hits(line)


def test_winrm_probe_prints_the_status_line():
    argv = [tok.format_map({"scheme": "http", "address": "10.0.0.1", "port": "5985"})
            for tok in P["winrm-detect"].tokens]
    assert argv[argv.index("-w") + 1] == "\\nwsman-status=%{http_code}\\n"   # curl expands \n itself
