"""Silent UDP ports are "open|filtered", not open services (seen on a real HTB target)."""
import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import hongrecon
from hongrecon.config import load
from hongrecon.models import Target
from hongrecon.report import command_problems, write_reports
from hongrecon.runner import Result
from hongrecon.scanner import Recon

CFG = load(Path(hongrecon.__file__).parent / "data" / "plugins.json")
XML = """<?xml version="1.0"?><nmaprun><host><ports>
<port protocol="udp" portid="53"><state state="open|filtered"/><service name="domain"/></port>
<port protocol="udp" portid="161"><state state="open"/><service name="snmp"/></port>
<port protocol="udp" portid="500"><state state="closed"/><service name="isakmp"/></port>
</ports></host></nmaprun>"""


def test_silent_ports_only_get_udp_checks(tmp_path):
    recon = Recon.__new__(Recon)
    recon.cfg, recon._hint_logged = CFG, set()
    recon.opts = SimpleNamespace(vhost_discovery=True, only=[], plugin_options={})
    recon.plugins = list(CFG.plugins)
    launched = []
    recon.spawn = lambda t, coro: None
    recon.run_plugin = lambda t, p, s, svc, **kw: launched.append(p.name)
    silent = {"proto": "udp", "tunnel": "", "product": "", "version": "", "unconfirmed": True}
    t = Target("10.0.0.1", tmp_path)
    recon.dispatch(t, [{**silent, "port": 445, "name": "microsoft-ds"}, {**silent, "port": 161, "name": "snmp"}])
    assert "snmpwalk" in launched and "onesixtyone" in launched
    assert not {"enum4linux-ng", "smbmap", "smbclient-list"} & set(launched)


def test_silent_udp_ports_are_probed_but_not_called_open(tmp_path):
    t = Target("10.0.0.1", tmp_path)

    class FakeRunner:
        async def run(self, t, name, argv, **kw):
            Path(argv[argv.index("-oX") + 1]).write_text(XML, encoding="utf-8")
            return Result(name, 0, 0.0, "nmap", "ok")

    recon = Recon.__new__(Recon)
    recon.cfg, recon.runner, recon.plugins = CFG, FakeRunner(), []
    recon.opts = SimpleNamespace(timing=4, nmap_extra=[], vhost_discovery=True, only=[],
                                 plugin_options={}, triggers=False)
    asyncio.run(recon.detail(t, "udp", [53, 161, 500], "udp_top"))

    assert [s["port"] for s in t.confirmed()] == [161]
    assert t.no_reply() == ["53/udp"]

    t.results.append(Result("udp_53_dns-reverse", 9, 1.0, "dig", "failed"))
    assert not [row for row in command_problems(t) if row[0].startswith("udp_53_")]

    write_reports(t)
    data = json.loads((t.reportdir / "summary.json").read_text(encoding="utf-8"))
    assert [s["port"] for s in data["services"]] == [161]
    assert data["no_reply_ports"] == ["53/udp"]


def test_tcp_port_that_goes_silent_in_the_detail_scan_is_flagged_and_still_checked(tmp_path):
    xml = ('<?xml version="1.0"?><nmaprun><host><ports>'
           '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH"/></port>'
           '<port protocol="tcp" portid="21"><state state="filtered"/><service name="ftp"/></port>'
           '</ports></host></nmaprun>')

    class FakeRunner:
        async def run(self, t, name, argv, **kw):
            Path(argv[argv.index("-oX") + 1]).write_text(xml, encoding="utf-8")
            return Result(name, 0, 0.0, "nmap", "ok")

    t = Target("10.0.0.1", tmp_path)
    recon = Recon.__new__(Recon)
    recon.cfg, recon.runner, recon.plugins, recon.syn = CFG, FakeRunner(), [], "-sS"
    recon.opts = SimpleNamespace(timing=4, nmap_extra=[], vhost_discovery=True, only=[],
                                 plugin_options={}, triggers=False)
    seen = []
    recon.dispatch = lambda t, services: seen.extend(s["port"] for s in services)
    asyncio.run(recon.detail(t, "tcp", [21, 22], "tcp_full_live1"))
    assert t.lost == {"21/tcp"}
    assert sorted(seen) == [21, 22]


def test_open_port_without_a_version_is_probed_once_more(tmp_path):
    first = ('<?xml version="1.0"?><nmaprun><host><ports>'
             '<port protocol="tcp" portid="21"><state state="open"/><service name="ftp"/></port>'
             '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH"/></port>'
             '</ports></host></nmaprun>')
    second = ('<?xml version="1.0"?><nmaprun><host><ports>'
              '<port protocol="tcp" portid="21"><state state="open"/>'
              '<service name="ftp" product="ProFTPD"/></port></ports></host></nmaprun>')
    runs = []

    class FakeRunner:
        async def run(self, t, name, argv, **kw):
            runs.append(argv)
            Path(argv[argv.index("-oX") + 1]).write_text(second if "--version-intensity" in argv else first,
                                                         encoding="utf-8")
            return Result(name, 0, 0.0, "nmap", "ok")

    t = Target("10.0.0.1", tmp_path)
    recon = Recon.__new__(Recon)
    recon.cfg, recon.runner, recon.plugins, recon.syn = CFG, FakeRunner(), [], "-sS"
    recon.opts = SimpleNamespace(timing=4, nmap_extra=[], vhost_discovery=True, only=[],
                                 plugin_options={}, triggers=False)
    got = []
    recon.dispatch = lambda t, services: got.extend(services)
    asyncio.run(recon.detail(t, "tcp", [21, 22], "tcp_full_live1"))
    retry = [a for a in runs if "--version-intensity" in a]
    assert len(retry) == 1 and retry[0][retry[0].index("-p") + 1] == "21"
    assert {s["port"]: s["product"] for s in got} == {21: "ProFTPD", 22: "OpenSSH"}


def test_unrecognized_service_shows_its_banner_and_is_not_retried(tmp_path):
    from hongrecon.nmapxml import banner_from_fingerprint, shown
    fp = ("SF-Port21-TCP:V=7.993%I=7%D=12/24%Time=6B2D33A8%P=x86_64-pc-linux-gnu%r(Ge\n"
          'SF:nericLines,74,"220\\x20InFreight\\x20FTP\\x20v1\\.1\\r\\n500\\x20Invalid\\x20command\\r\\n");')
    assert banner_from_fingerprint(fp) == "220 InFreight FTP v1.1"
    assert shown({"product": "", "version": "", "banner": "220 InFreight FTP v1.1"}) == "banner: 220 InFreight FTP v1.1"
    assert shown({"product": "ProFTPD", "version": "", "banner": "x"}) == "ProFTPD"

    xml = ('<?xml version="1.0"?><nmaprun><host><ports><port protocol="tcp" portid="21"><state state="open"/>'
           '<service name="ftp" servicefp="' + fp.replace('"', "&quot;") + '"/></port>'
           '</ports></host></nmaprun>')
    runs = []

    class FakeRunner:
        async def run(self, t, name, argv, **kw):
            runs.append(argv)
            Path(argv[argv.index("-oX") + 1]).write_text(xml, encoding="utf-8")
            return Result(name, 0, 0.0, "nmap", "ok")

    t = Target("10.0.0.1", tmp_path)
    recon = Recon.__new__(Recon)
    recon.cfg, recon.runner, recon.plugins, recon.syn = CFG, FakeRunner(), [], "-sS"
    recon.opts = SimpleNamespace(timing=4, nmap_extra=[], vhost_discovery=True, only=[],
                                 plugin_options={}, triggers=False)
    got = []
    recon.dispatch = lambda t, services: got.extend(services)
    asyncio.run(recon.detail(t, "tcp", [21], "tcp_full_live1"))
    assert len(runs) == 1                                   # no --version-intensity retry
    assert got[0]["banner"] == "220 InFreight FTP v1.1"
