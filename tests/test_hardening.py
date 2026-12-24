import asyncio
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import hongrecon
from hongrecon.config import ConfigError, load
from hongrecon.manifest import verify, write_manifest
from hongrecon.models import Target
from hongrecon.privs import Privs
from hongrecon.runner import Masker, Runner, root_binary_problem
from hongrecon.scanner import _OPEN_RE, exam_violations
from hongrecon.topports import compress, top_tcp_ports

SHIPPED = Path(hongrecon.__file__).parent / "data" / "plugins.json"
linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs Linux")


def write(tmp_path, data, name="p.json"):
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


# ---- top ports / exclusion --------------------------------------------------
def test_top_tcp_ports_ranks_by_frequency(tmp_path):
    table = tmp_path / "nmap-services"
    table.write_text("# comment\nhttp 80/tcp 0.48\nssh 22/tcp 0.18\nsnmp 161/udp 0.59\n"
                     "ftp 21/tcp 0.19\nrare 9999/tcp 0.0001\n", encoding="utf-8")
    assert top_tcp_ports(3, [str(table)]) == [21, 22, 80]       # udp ignored, sorted by port
    assert top_tcp_ports(99, [str(table)]) is None              # table too small: caller falls back
    assert top_tcp_ports(3, [str(tmp_path / "missing")]) is None


def test_compress_ranges():
    assert compress([1, 2, 3, 5, 7, 8, 8]) == "1-3,5,7-8"
    assert compress([]) == ""


# ---- streamed discovery -------------------------------------------------------
def test_open_port_line_regex():
    m = _OPEN_RE.match("Discovered open port 8080/tcp on 10.0.0.5")
    assert m and m.group(1) == "8080" and m.group(2) == "tcp"
    assert not _OPEN_RE.match("Host is up (0.0010s latency).")


# ---- password masking in tool output ------------------------------------------
def test_masker_catches_secret_split_across_chunks():
    m = Masker(("hunter2",))
    out = m.feed("pass hun") + m.feed("ter2 done") + m.feed("", final=True)
    assert out == "pass **** done"


def test_masker_without_secrets_is_passthrough():
    m = Masker(())
    assert m.feed("abc") == "abc" and m.feed("", final=True) == ""


def make_opts(**kw):
    base = dict(max_scans=2, max_port_scans=1, max_heavy=1, timeout=30, dry_run=False, resume=False,
                proxychains=False, max_output_mb=1, max_file_mb=0, min_free_mb=0, max_per_target=2)
    base.update(kw)
    return SimpleNamespace(**base)


@linux_only
def test_secret_is_masked_inside_output_file(tmp_path):
    async def scenario():
        runner = Runner(make_opts(), Privs(False, 1000, 1000, str(tmp_path)))
        t = Target("10.0.0.1", tmp_path)
        res = await runner.run(t, "demo", ["printf", "user=bob password=hunter2 ok\\n"], secrets=("hunter2",))
        return t, res

    t, res = asyncio.run(scenario())
    text = (t.scandir / "demo.txt").read_text(encoding="utf-8")
    assert res.status == "ok"
    assert "hunter2" not in text and "password=****" in text
    assert (t.scandir / ".demo.done").exists()


@linux_only
def test_command_refused_when_disk_is_low(tmp_path):
    async def scenario():
        runner = Runner(make_opts(min_free_mb=10 ** 12), Privs(False, 1000, 1000, str(tmp_path)))
        return await runner.run(Target("10.0.0.1", tmp_path), "demo", ["printf", "x"])

    assert asyncio.run(scenario()).status == "refused"


@linux_only
def test_root_binary_must_not_be_world_writable(tmp_path):
    tool = tmp_path / "tool"
    tool.write_text("x", encoding="utf-8")
    os.chmod(tool, 0o777)
    assert root_binary_problem(str(tool)) is not None


def test_per_target_semaphore_is_shared_per_address(tmp_path):
    async def scenario():
        runner = Runner(make_opts(), Privs(False, 1000, 1000, str(tmp_path)))
        a, b = Target("10.0.0.1", tmp_path), Target("10.0.0.2", tmp_path)
        return runner._target_sem(a) is runner._target_sem(a), runner._target_sem(a) is runner._target_sem(b)

    same, different = asyncio.run(scenario())
    assert same and not different


# ---- evidence manifest ----------------------------------------------------------
def test_manifest_detects_modified_missing_and_added_files(tmp_path):
    t = Target("10.0.0.1", tmp_path)
    (t.scandir / "a.txt").write_text("one", encoding="utf-8")
    (t.scandir / "b.txt").write_text("two", encoding="utf-8")
    write_manifest(t.dir)
    count, problems = verify(t.dir)
    assert problems == [] and count >= 2

    (t.scandir / "a.txt").write_text("tampered", encoding="utf-8")
    (t.scandir / "b.txt").unlink()
    (t.scandir / "c.txt").write_text("new", encoding="utf-8")
    _count, problems = verify(t.dir)
    assert "modified: scans/a.txt" in problems
    assert "missing: scans/b.txt" in problems
    assert "added after the run: scans/c.txt" in problems


def test_manifest_ignores_your_own_working_files(tmp_path):
    t = Target("10.0.0.1", tmp_path)
    write_manifest(t.dir)
    (t.dir / "notes.md").write_text("my notes", encoding="utf-8")
    (t.loot / "hash.txt").write_text("loot", encoding="utf-8")
    (t.reportdir / "proof.txt").write_text("flag", encoding="utf-8")
    assert verify(t.dir)[1] == []


def test_verify_without_manifest(tmp_path):
    assert verify(tmp_path)[1]


# ---- exam mode --------------------------------------------------------------------
def test_exam_flags_banned_tool_tag_and_shell(tmp_path):
    cfg = load(write(tmp_path, {"plugins": [
        {"name": "msf", "services": ["^smb$"], "command": "msfconsole -q"},
        {"name": "brute", "services": ["^ssh$"], "command": "hydra {address}", "tags": ["bruteforce"]},
        {"name": "sh", "services": ["^ftp$"], "shell": True, "command": "echo {address} | cat"},
        {"name": "fine", "services": ["^http$"], "command": "curl {address}"},
    ]}), allow_shell=True)
    problems = exam_violations(cfg.plugins, cfg.exam_banned_tools, cfg.exam_banned_tags)
    text = "\n".join(problems)
    assert "msf" in text and "brute" in text and "sh:" in text and "fine" not in text


def test_shipped_plugin_set_passes_exam_mode():
    cfg = load(SHIPPED)
    enabled = [p for p in cfg.plugins if p.enabled]
    assert exam_violations(enabled, cfg.exam_banned_tools, cfg.exam_banned_tags) == []


# ---- profiles ----------------------------------------------------------------------
def test_shipped_profiles_load():
    cfg = load(SHIPPED)
    assert {"gentle", "ctf", "thorough"} <= set(cfg.profiles)
    assert cfg.profiles["gentle"]["timing"] == 2 and cfg.profiles["gentle"]["no_udp"] is True


@pytest.mark.parametrize("profile", [
    {"p": {"max_scans": 0}}, {"p": {"unknown": 1}}, {"p": {"no_udp": "yes"}},
    {"p": {"tags": ["BAD TAG"]}}, {"P!": {}},
])
def test_bad_profiles_rejected(tmp_path, profile):
    with pytest.raises(ConfigError):
        load(write(tmp_path, {"profiles": profile}))


def test_whatweb_does_not_follow_redirects():
    cfg = load(SHIPPED)
    whatweb = next(p for p in cfg.plugins if p.name == "whatweb")
    assert "--max-redirects=0" in whatweb.tokens


def test_vpn_profile_is_gentler_than_default_but_keeps_udp():
    from pathlib import Path
    import hongrecon
    from hongrecon.config import load
    vpn = load(Path(hongrecon.__file__).parent / "data" / "plugins.json").profiles["vpn"]
    assert vpn["timing"] == 3 and vpn["max_port_scans"] == 2 and vpn["max_scans"] == 4
    assert not vpn.get("no_udp")
