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
