"""--hostname through the real command line parser to the command that runs.

Regression: the parser lists every plugin option, with "" for unset ones, which was
mistaken for a user setting, so vhost-enum and the DNS plugins never auto-started."""
import asyncio
from pathlib import Path

import hongrecon
from hongrecon.cli import build_parser
from hongrecon.config import load
from hongrecon.models import Target
from hongrecon.runner import Result
from hongrecon.scanner import Recon

CFG = load(Path(hongrecon.__file__).parent / "data" / "plugins.json")
WEB = {"proto": "tcp", "port": 80, "name": "http", "tunnel": "", "product": "", "version": ""}


def run(tmp_path, *argv):
    """Dispatch a web service for --hostname thetoppers.htb; return vhost-enum's commands."""
    args = build_parser(CFG).parse_args(["10.0.0.1", *argv])
    args.plugin_options = {}                           # built the way cli.main() builds it
    for pl in CFG.plugins:
        for o in pl.options:
            args.plugin_options.setdefault(pl.name, {})[o.name] = getattr(args, f"po::{pl.name}::{o.name}")
    ran, tasks = [], []

    class FakeRunner:
        async def run(self, t, name, argv, **kw):
            ran.append(argv)
            return Result(name, 0, 0.0, " ".join(argv), "ok")

    recon = Recon.__new__(Recon)
    recon.opts, recon.cfg, recon.runner = args, CFG, FakeRunner()
    recon.plugins = [p for p in CFG.plugins if p.name == "vhost-enum"]
    recon.creds = {"username": None, "password": None, "domain": "WORKGROUP"}
    recon.secrets, recon._glimits, recon._tlimits, recon._hint_logged = (), {}, {}, set()
    recon.spawn = lambda t, coro: tasks.append(coro)
    recon.probe_redirect = lambda *a: asyncio.sleep(0)

    async def scenario():
        t = Target("10.0.0.1", tmp_path)
        recon.add_vhost(t, "thetoppers.htb", user=True)
        recon.dispatch(t, [dict(WEB)])
        for coro in tasks:
            await coro

    asyncio.run(scenario())
    return ran


def domain_of(argv):
    return argv[argv.index("--domain") + 1]


def test_hostname_starts_vhost_enum(tmp_path):
    assert [domain_of(a) for a in run(tmp_path)] == ["thetoppers.htb"]


def test_the_users_own_value_wins(tmp_path):
    ran = run(tmp_path, "--vhost-enum.hostname", "mine.htb")
    assert [domain_of(a) for a in ran] == ["mine.htb"]
