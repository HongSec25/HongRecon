"""Cross-tool correlation, duplicate-task prevention, inventory/next-step reports, tool checks, CLI."""
import asyncio
import csv
import io
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import hongrecon
from hongrecon.cli import main
from hongrecon.config import load
from hongrecon.models import Finding, Target
from hongrecon.report import _csv_cell, inventory_rows, next_steps, write_index, write_reports
from hongrecon.scanner import Recon, probe_version
from hongrecon.ui import startup_banner

CFG = load(Path(hongrecon.__file__).parent / "data" / "plugins.json")


def make(tmp_path, **opts):
    recon = Recon.__new__(Recon)
    recon.cfg = CFG
    recon.opts = SimpleNamespace(triggers=False, vhost_discovery=False, only=[], plugin_options={}, threads=30, **opts)
    recon.plugins = []
    recon._hint_logged = set()
    t = Target("10.0.0.5", tmp_path)
    t.severities = {p.description: p.severity for p in CFG.patterns}
    t.advice = {p.description: p.advice for p in CFG.patterns if p.advice}
    return recon, t


NULL = "Server allows authentication via username '' and password ''"


# ---- correlation -----------------------------------------------------------------
def test_two_independent_tools_confirm_a_finding_instead_of_being_dropped(tmp_path):
    recon, t = make(tmp_path)
    recon.matcher(t, "tcp_445_smbmap", ("tcp", 445))("Server allows authentication as guest")   # likely-level source
    recon.matcher(t, "tcp_445_enum4linux-ng", ("tcp", 445))(NULL)
    assert len(t.findings) == 1
    f = t.findings[0]
    assert f.also == ["tcp_445_enum4linux-ng"]
    assert f.tool == "smbmap" and f._tools == {"smbmap", "enum4linux"}


def test_one_tool_repeating_itself_does_not_raise_confidence(tmp_path):
    t = Target("10.0.0.5", tmp_path)
    t.add_finding("tcp_80_curl-headers", "X", "line", once=("tcp", 80), severity="info", confidence="possible")
    t.add_finding("tcp_80_curl-headers_vh-a.htb", "X", "other", once=("tcp", 80), severity="info", confidence="possible")
    f = t.findings[0]
    assert f.confidence == "possible"        # same tool family: not independent


def test_confidence_rises_one_step_per_independent_agreement_and_stops_at_confirmed(tmp_path):
    t = Target("10.0.0.5", tmp_path)
    once = ("tcp", 445)
    t.add_finding("tcp_445_smbmap", "Y", "a", once=once, confidence="possible")
    t.add_finding("tcp_445_enum4linux-ng", "Y", "b", once=once, confidence="possible")
    assert t.findings[0].confidence == "likely"
    t.add_finding("tcp_445_smbclient-list", "Y", "c", once=once, confidence="possible")
    assert t.findings[0].confidence == "likely"                      # raised once, not per tool
    t2 = Target("10.0.0.6", tmp_path)
    t2.add_finding("tcp_445_smbmap", "Y", "a", once=once, confidence="confirmed")
    t2.add_finding("tcp_445_enum4linux-ng", "Y", "b", once=once, confidence="confirmed")
    assert t2.findings[0].confidence == "confirmed"


def test_port_scan_counts_as_nmap_family(tmp_path):
    f = Finding("tcp_quick_detail@445/tcp", "d", "t")
    assert f.tool == "nmap"
    assert Finding("tcp_445_nmap-smb", "d", "t").tool == "nmap"
    assert Finding("tcp_445_enum4linux-ng", "d", "t").tool == "enum4linux"


def test_corroboration_shows_in_json_and_markdown(tmp_path):
    recon, t = make(tmp_path)
    recon.matcher(t, "tcp_445_smbmap", ("tcp", 445))("Server allows authentication as guest")
    recon.matcher(t, "tcp_445_enum4linux-ng", ("tcp", 445))(NULL)
    write_reports(t)
    data = json.loads((t.reportdir / "summary.json").read_text(encoding="utf-8"))
    assert data["findings"][0]["also_seen_in"] == ["tcp_445_enum4linux-ng"]
    assert "enum4linux-ng" in (t.reportdir / "summary.md").read_text(encoding="utf-8")


# ---- duplicate task prevention -------------------------------------------------------
def test_a_plugin_is_never_started_twice_for_the_same_service(tmp_path):
    recon, t = make(tmp_path)
    started = []

    class FakeRunner:
        env = {}

        async def run(self, tt, name, argv, **kw):
            started.append(name)
            return SimpleNamespace(name=name, rc=0, secs=0, cmd="x", status="ok")

    recon.runner = FakeRunner()
    recon.secrets = ()
    recon.creds = {"username": None, "password": None, "domain": "WORKGROUP"}
    recon._glimits, recon._tlimits = {}, {}
    plugin = next(p for p in CFG.plugins if p.name == "curl-robots")
    s = {"proto": "tcp", "port": 80, "name": "http", "tunnel": "", "product": "", "version": ""}

    async def go():
        for _ in range(3):
            await recon.run_plugin(t, plugin, s, "http")
        await recon.run_plugin(t, plugin, s, "http", host="a.htb")         # different vhost: allowed
        await recon.run_plugin(t, plugin, s, "http", host="a.htb")         # same again: not

    asyncio.run(go())
    assert started == ["tcp_80_curl-robots", "tcp_80_curl-robots_vh-a.htb"]


# ---- reports -------------------------------------------------------------------------
def test_inventory_csv_is_complete_and_neutralises_formulas(tmp_path):
    recon, t = make(tmp_path)
    t.services = [{"proto": "tcp", "port": 80, "name": "http", "service": "http", "tunnel": "",
                   "product": "=HYPERLINK(\"http://evil\")", "version": "2.4"},
                  {"proto": "udp", "port": 161, "name": "snmp", "service": "snmp", "tunnel": "",
                   "product": "", "version": "", "unconfirmed": True}]
    write_reports(t)
    rows = list(csv.reader(io.StringIO((t.reportdir / "inventory.csv").read_text(encoding="utf-8"))))
    assert rows[0] == ["target", "port", "proto", "service", "product", "version", "state"]
    assert rows[1][:4] == ["10.0.0.5", "80", "tcp", "http"] and rows[1][4].startswith("'=")
    assert rows[2][6] == "open|filtered"
    assert _csv_cell("+1+1") == "'+1+1" and _csv_cell("normal") == "normal"


def test_index_has_inventory_severity_counts_and_csv(tmp_path):
    recon, t = make(tmp_path)
    t.services = [{"proto": "tcp", "port": 21, "name": "ftp", "service": "ftp", "tunnel": "",
                   "product": "vsftpd", "version": "3.0.3"}]
    recon.matcher(t, "tcp_21_nmap-ftp", ("tcp", 21))("|_ftp-anon: Anonymous FTP login allowed (FTP code 230)")
    write_index(tmp_path, [t])
    html = (tmp_path / "index.html").read_text(encoding="utf-8")
    assert "Service inventory" in html and "vsftpd 3.0.3" in html and "inventory.csv" in html
    agg = json.loads((tmp_path / "summary.json").read_text(encoding="utf-8"))
    assert agg[0]["high"] == 1 and agg[0]["info"] == 0
    assert "vsftpd" in (tmp_path / "inventory.csv").read_text(encoding="utf-8")


def test_next_steps_are_grouped_and_appear_in_every_report(tmp_path):
    recon, t = make(tmp_path)
    check = recon.matcher(t, "tcp_80_curl-robots", ("tcp", 80))
    check("Disallow: /a")
    check("Disallow: /b")
    steps = next_steps(t)
    assert [(d, n) for _s, d, _a, n in steps] == [("robots.txt Disallow entry", 2)]
    write_reports(t)
    assert "Next steps" in (t.reportdir / "summary.md").read_text(encoding="utf-8")
    assert "Next steps" in (t.reportdir / "index.html").read_text(encoding="utf-8")
    assert json.loads((t.reportdir / "summary.json").read_text(encoding="utf-8"))["next_steps"][0]["count"] == 2


def test_evidence_manifest_covers_the_new_report_files(tmp_path):
    from hongrecon.manifest import verify, write_manifest
    recon, t = make(tmp_path)
    write_reports(t)
    write_manifest(t.dir)
    assert verify(str(t.dir))[1] == []
    (t.reportdir / "inventory.csv").write_text("tampered", encoding="utf-8")
    assert verify(str(t.dir))[1]


# ---- tool checks -----------------------------------------------------------------------
def test_probe_version_reads_a_real_programs_version_line():
    out = probe_version(sys.executable, "python", {})
    assert out.lower().startswith("python 3.")


def test_probe_version_survives_programs_that_do_not_answer(monkeypatch):
    import subprocess

    def hang(*a, **kw):
        raise subprocess.TimeoutExpired(a[0], kw.get("timeout", 1))

    monkeypatch.setattr(subprocess, "run", hang)
    assert probe_version("tool", "tool", {}) == "no answer"
    monkeypatch.undo()
    assert probe_version(str(Path("definitely") / "missing-tool"), "nope", {}) == ""


def test_tool_report_lists_missing_tools_too(tmp_path):
    recon, _t = make(tmp_path)
    recon.plugins = [p for p in CFG.plugins if p.name in ("curl-robots", "smbmap")]
    recon.runner = SimpleNamespace(which=lambda b: sys.executable if b == "curl" else None, env={})
    rows = {r[0]: r for r in recon.tool_report(versions=False)}
    assert rows["curl"][1] and rows["smbmap"][1] == "" and rows["smbmap"][3] == ["smbmap"]
    assert "nmap" in rows                                  # always reported: the engine needs it


# ---- UI ---------------------------------------------------------------------------------
def test_cli_banner_shows_platform_privileges_and_plugin_counts_when_known():
    lines = startup_banner("CLI", "2.5.0", 65, 60, privileged=False)
    text = "\n".join(lines)
    assert "60/65 plugins" in text and "user" in text
    assert len({len(x) for x in lines}) == 1 and len(lines) < 10
    assert len(startup_banner("CLI", "2.5.0")) < 9                     # old compact form still works


# ---- the real CLI, without running any tool ---------------------------------------------------
def test_dry_run_end_to_end_writes_every_report(tmp_path, capsys):
    out = tmp_path / "res"
    rc = main(["127.0.0.1", "--dry-run", "-o", str(out), "--force-services",
               "tcp/80/http,tcp/445/microsoft-ds,tcp/21/ftp"])
    assert rc == 0
    rep = out / "127.0.0.1" / "report"
    for name in ("index.html", "summary.md", "summary.json", "inventory.csv", "manual_commands.md"):
        assert (rep / name).is_file(), name
    assert (out / "inventory.csv").is_file() and (out / "index.html").is_file()
    assert (out / "127.0.0.1" / "report" / "manifest.sha256").is_file()
    inv = (rep / "inventory.csv").read_text(encoding="utf-8")
    assert "445,tcp,smb" in inv and "21,tcp,ftp" in inv
    commands = (out / "127.0.0.1" / "commands.log").read_text(encoding="utf-8")
    assert "nmap-smb-ms17-010" in commands and "curl-robots" in commands
    assert "ftp-anon-list" not in commands                    # only after an anonymous-login finding


def test_check_prints_tool_table_and_list_plugins_shows_availability(capsys):
    assert main(["--check"]) == 0
    out = capsys.readouterr().out
    assert "tools:" in out and "TOOL" in out and "plugins that need root" in out
    assert main(["--list-plugins"]) == 0
    listing = capsys.readouterr().out
    assert "nmap-smb-ms17-010" in listing and "# Safe check for MS17-010" in listing


def test_probe_version_strips_colour_codes_and_log_prefixes(monkeypatch):
    """Seen on Kali: enum4linux-ng, sslscan and joomscan colour their output even when piped, and
    dnsrecon prefixes a log timestamp."""
    import subprocess

    def fake(text):
        return lambda *a, **kw: SimpleNamespace(stdout=text.encode())

    cases = [("\x1b[92mENUM4LINUX - next generation (v1.3.10)\x1b[0m\n", "ENUM4LINUX - next generation (v1.3.10)"),
             ("\x1b[1;34m          2.1.5\x1b[0m\n", "2.1.5"),
             ("2026-12-24T08:10:30.922575-0500 INFO DNSRecon version 1.6.3\n", "DNSRecon version 1.6.3"),
             ("Usage: rpcinfo [options]\n", "")]
    for raw, expected in cases:
        monkeypatch.setattr(subprocess, "run", fake(raw))
        assert probe_version("tool", "tool", {}) == expected, raw
