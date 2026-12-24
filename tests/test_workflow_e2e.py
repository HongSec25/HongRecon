"""End-to-end behaviour through the real CLI entry point (no tool is ever executed: dry-run,
refusals, or a patched scan), plus fixtures taken from real runs.

Unit and mocked tests only. They do not replace running HongRecon against real services on Kali."""
import asyncio
import json
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import hongrecon
from hongrecon.cli import main
from hongrecon.config import load
from hongrecon.manifest import manifest_digest, verify, write_manifest
from hongrecon.models import Target
from hongrecon.scanner import Recon

CFG = load(Path(hongrecon.__file__).parent / "data" / "plugins.json")
BY = {p.name: p for p in CFG.plugins}


def run(argv, capsys):
    rc = main(argv)
    out = capsys.readouterr()
    return rc, out.out, out.err


def recon_for(tmp_path):
    r = Recon.__new__(Recon)
    r.cfg = CFG
    r.opts = SimpleNamespace(triggers=True, vhost_discovery=False, only=[], plugin_options={}, threads=30)
    r.plugins = list(CFG.plugins)
    r._hint_logged = set()
    t = Target("10.0.0.5", tmp_path)
    t.severities = {p.description: p.severity for p in CFG.patterns}
    return r, t


# ---- fixtures: lines from a real run against an HTB Academy Footprinting host (Samba/NFS/FTP) -----
REAL = [
    ("tcp_21_nmap-ftp", ("tcp", 21), "| ftp-anon: Anonymous FTP login allowed (FTP code 230)",
     "Anonymous FTP login allowed", "high"),
    ("tcp_2049_nfs-showmount", ("tcp", 2049), "/var/nfs      10.0.0.0/8",
     "NFS export restricted to a network range", "medium"),
    ("tcp_2049_nfs-showmount", ("tcp", 2049), "/mnt/nfsshare 10.0.0.0/8",
     "NFS export restricted to a network range", "medium"),
    ("tcp_139_enum4linux-ng", ("tcp", 139), "[+] Server allows authentication via username '' and password ''",
     "SMB null/guest session", "high"),
    ("tcp_445_enum4linux-ng", ("tcp", 445), "[+] Server allows authentication via username 'zquisvco' and password ''",
     "SMB null/guest session", "high"),
]


@pytest.mark.parametrize("source, key, line, description, severity", REAL)
def test_real_output_lines_produce_the_expected_finding(tmp_path, source, key, line, description, severity):
    recon, t = recon_for(tmp_path)
    recon.matcher(t, source, key)(line)
    assert [(f[1], f.severity) for f in t.findings] == [(description, severity)]


def test_real_signing_line_is_located_at_the_host(tmp_path):
    recon, t = recon_for(tmp_path)
    check = recon.matcher(t, "tcp_full_live1_detail")
    for line in ("139/tcp open  netbios-ssn Samba smbd 4", "Host script results:",
                 "| smb2-security-mode:", "|   3:1:1:", "|_    Message signing enabled but not required"):
        check(line)
    assert [(f[1], f.port) for f in t.findings] == [("SMB signing disabled / not required", "host:smb2-security-mode")]


def test_findings_from_the_real_run_are_one_per_port_and_kind(tmp_path):
    recon, t = recon_for(tmp_path)
    for source, key, line, *_ in REAL:
        recon.matcher(t, source, key)(line)
        recon.matcher(t, source, key)(line)                       # tools print things twice
    assert len(t.findings) == 5                                   # 1 ftp + 2 nfs + 2 smb ports


# ---- follow-ups --------------------------------------------------------------------------------
def test_null_session_finding_starts_the_recursive_share_listing(tmp_path):
    recon, t = recon_for(tmp_path)
    launched = []
    recon.spawn = lambda tt, coro: (launched.append(coro.cr_frame.f_locals["p"].name), coro.close())
    t.services = [{"proto": "tcp", "port": 445, "name": "smb", "service": "smb", "tunnel": "",
                   "product": "", "version": ""}]
    recon.on_finding(t, "SMB null/guest session", ("tcp", 445))
    recon.on_finding(t, "SMB null/guest session", ("tcp", 445))        # same finding again
    assert launched == ["smbmap-recursive"]
    p = BY["smbmap-recursive"]
    assert p.host_wide and p.triggered_by == ("SMB null/guest session",) and "-R" not in p.tokens


def test_snmp_plugins_use_the_discovered_port():
    for name in ("onesixtyone", "snmpwalk"):
        assert "{port}" in BY[name].command and not BY[name].host_wide, name
    argv = [tok.format_map({"port": "1161", "address": "10.0.0.5", "wl_snmp": "w.txt",
                            "opt_community": "public"}) for tok in BY["snmpwalk"].tokens]
    assert argv[-1] == "10.0.0.5:1161"
    argv = [tok.format_map({"port": "1161", "address": "10.0.0.5", "wl_snmp": "w.txt"}) for tok in BY["onesixtyone"].tokens]
    assert argv[:3] == ["onesixtyone", "-p", "1161"]


# ---- service normalisation edge cases ---------------------------------------------------------------
@pytest.mark.parametrize("svc, expected", [
    ({"proto": "tcp", "port": 443, "name": "http", "tunnel": "ssl"}, "https"),
    ({"proto": "tcp", "port": 8443, "name": "https-alt", "tunnel": "ssl"}, "https"),
    ({"proto": "tcp", "port": 445, "name": "tcpwrapped", "tunnel": ""}, "smb"),       # port hint
    ({"proto": "tcp", "port": 31337, "name": "", "tunnel": ""}, "unknown"),
    ({"proto": "tcp", "port": 636, "name": "ldap", "tunnel": "ssl"}, "ldap"),
    ({"proto": "udp", "port": 161, "name": "snmp", "tunnel": ""}, "snmp"),
    ({"proto": "tcp", "port": 8080, "name": "http-proxy", "tunnel": ""}, "http"),
    ({"proto": "tcp", "port": 593, "name": "http-rpc-epmap", "tunnel": ""}, "http-rpc-epmap"),
])
def test_normalize_edge_cases(svc, expected):
    r = Recon.__new__(Recon)
    r.cfg = CFG
    assert r.normalize(svc) == expected


def test_http_rpc_epmap_is_not_treated_as_a_web_server():
    s = {"proto": "tcp", "port": 593, "name": "http-rpc-epmap", "tunnel": "", "product": "", "version": ""}
    assert not any(Recon.matches(p, s, "http-rpc-epmap") for p in CFG.plugins if "web" in p.tags)


# ---- evidence integrity ------------------------------------------------------------------------------
def make_evidence(tmp_path):
    t = Target("10.0.0.5", tmp_path)
    (t.scandir / "a.txt").write_text("evidence", encoding="utf-8")
    write_manifest(t.dir)
    return t


def test_verify_survives_a_garbled_manifest(tmp_path):
    t = make_evidence(tmp_path)
    (t.reportdir / "manifest.sha256").write_bytes(b"\xff\xfe\x00not utf8 \x80\x81")
    count, problems = verify(t.dir)
    assert count == 0 and problems and "unreadable" in problems[0]


def test_manifest_hash_detects_an_edited_manifest(tmp_path):
    t = make_evidence(tmp_path)
    noted = manifest_digest(t.dir)
    assert verify(t.dir, noted)[1] == []
    # an attacker edits a file AND rewrites the manifest to match: only the noted hash gives it away
    (t.scandir / "a.txt").write_text("forged", encoding="utf-8")
    write_manifest(t.dir)
    assert verify(t.dir)[1] == []                                     # manifest alone cannot tell
    assert any("manifest itself" in p for p in verify(t.dir, noted)[1])


def test_verify_cli_prints_the_manifest_hash(tmp_path, capsys):
    t = make_evidence(tmp_path)
    rc, out, _ = run(["--verify", str(t.dir)], capsys)
    assert rc == 0 and manifest_digest(t.dir) in out
    rc, out, err = run(["--verify", str(t.dir), "--manifest-hash", "0" * 64], capsys)
    assert rc == 1 and "manifest itself" in err


def test_manifest_path_traversal_entries_are_rejected(tmp_path):
    t = make_evidence(tmp_path)
    m = t.reportdir / "manifest.sha256"
    m.write_text(m.read_text(encoding="utf-8") + "0" * 64 + "  ../../etc/passwd\n", encoding="utf-8")
    assert any("escapes" in p for p in verify(t.dir)[1])


# ---- error messages ---------------------------------------------------------------------------------
def test_no_targets_explains_what_to_type(capsys):
    rc, _out, err = run(["--no-udp"], capsys)
    assert rc == 2 and "hongrecon 10.10.10.5" in err and "--help" in err


def test_help_has_examples(capsys):
    with pytest.raises(SystemExit):
        main(["--help"])
    assert "examples:" in capsys.readouterr().out


def test_missing_nmap_stops_the_scan_with_one_clear_message(tmp_path, capsys, monkeypatch):
    real_which = shutil.which
    monkeypatch.setattr(shutil, "which", lambda b, *a, **k: None if b == "nmap" else real_which(b, *a, **k))
    rc, _out, err = run(["127.0.0.1", "-o", str(tmp_path / "r")], capsys)
    assert rc == 2 and "nmap is not installed" in err and "apt install" in err
    assert not (tmp_path / "r").exists()                              # nothing was created


# ---- scope and exam mode, through the CLI ---------------------------------------------------------------
def test_public_target_is_refused(tmp_path, capsys):
    rc, _out, err = run(["8.8.8.8", "--dry-run", "-o", str(tmp_path / "r")], capsys)
    assert rc == 2 and "target error" in err


def test_target_outside_scope_is_refused(tmp_path, capsys):
    rc, _out, err = run(["192.168.1.9", "--scope", "10.0.0.0/8", "--dry-run", "-o", str(tmp_path / "r")], capsys)
    assert rc == 2 and "scope" in err.lower()
    assert not (tmp_path / "r" / "192.168.1.9").exists()


def test_excluded_target_is_never_scanned(tmp_path, capsys):
    rc, _out, err = run(["10.0.0.5", "--exclude", "10.0.0.5", "--dry-run", "-o", str(tmp_path / "r")], capsys)
    assert rc == 2 and not (tmp_path / "r" / "10.0.0.5").exists()


def test_exam_mode_requires_a_scope(tmp_path, capsys):
    rc, _out, err = run(["10.0.0.5", "--exam", "--dry-run", "-o", str(tmp_path / "r")], capsys)
    assert rc == 2 and "--scope" in err


def test_exam_mode_refuses_banned_tools_and_shell_plugins(tmp_path, capsys):
    plugdir = tmp_path / "plug"
    plugdir.mkdir()
    (plugdir / "x.json").write_text(json.dumps({"plugins": [
        {"name": "sqli", "services": ["^http$"], "command": "sqlmap -u http://{address}/"}]}), encoding="utf-8")
    rc, _out, err = run(["10.0.0.5", "--exam", "--scope", "10.0.0.0/8", "--add-plugins-dir", str(plugdir),
                         "--only", "sqli", "--dry-run", "-o", str(tmp_path / "r")], capsys)
    assert rc == 2 and "banned" in err and not (tmp_path / "r").exists()


def test_exam_mode_runs_the_default_plugin_set(tmp_path, capsys):
    rc, out, _err = run(["10.0.0.5", "--exam", "--scope", "10.0.0.0/8", "--dry-run", "--force-services",
                         "tcp/445/microsoft-ds", "-o", str(tmp_path / "r")], capsys)
    assert rc == 0 and "exam mode" in out


def test_shell_plugins_need_the_explicit_flag(tmp_path, capsys):
    plugdir = tmp_path / "plug"
    plugdir.mkdir()
    (plugdir / "x.json").write_text(json.dumps({"plugins": [
        {"name": "sh", "services": ["^ftp$"], "shell": True, "command": "echo {address} | cat"}]}), encoding="utf-8")
    rc, _out, err = run(["10.0.0.5", "--add-plugins-dir", str(plugdir), "--dry-run", "-o", str(tmp_path / "r")], capsys)
    assert rc == 2 and "shell" in err.lower()


# ---- an interrupted scan still leaves verifiable evidence ---------------------------------------------------
def test_interrupted_scan_writes_reports_and_a_verifiable_manifest(tmp_path, capsys, monkeypatch):
    """Ctrl+C while a target is being scanned: exit 130, partial reports, manifest that verifies."""
    async def interrupted(self, t):
        main_task = next(x for x in asyncio.all_tasks()
                         if getattr(x.get_coro(), "__qualname__", "") == "_amain")
        (t.scandir / "tcp_quick.txt").write_text("# nmap ...\n22/tcp open ssh\n", encoding="utf-8")
        self._on_signal(main_task)                                  # what the SIGINT handler does
        await asyncio.sleep(30)

    monkeypatch.setattr(Recon, "scan_target", interrupted)
    out = tmp_path / "res"
    rc, _o, _e = run(["10.0.0.5", "--dry-run", "-o", str(out)], capsys)
    assert rc == 130
    rep = out / "10.0.0.5" / "report"
    for name in ("index.html", "summary.json", "summary.md", "inventory.csv", "manifest.sha256"):
        assert (rep / name).is_file(), name
    assert (out / "index.html").is_file()
    count, problems = verify(out / "10.0.0.5")
    assert problems == [] and count >= 4


# ---- UDP coverage and SNMP community feedback (HTB "Footprinting" lab style hosts) ------------------------
def test_dry_run_scans_the_key_udp_ports_as_well_as_the_top_ports(tmp_path, capsys):
    """IPMI (623) is not in nmap's top-20 UDP list, so it needs its own probe."""
    out = tmp_path / "r"
    rc, _o, _e = run(["127.0.0.1", "--dry-run", "--no-full", "-o", str(out)], capsys)
    assert rc == 0
    log = (out / "127.0.0.1" / "commands.log").read_text(encoding="utf-8")
    key = next(line for line in log.splitlines() if " udp_key:" in line)
    assert "-sU" in key and "623" in key and "161" in key and "--max-retries 3" in key
    assert " udp_top:" in log                                          # the top ports are still scanned


def test_key_udp_scan_is_skipped_with_no_udp(tmp_path, capsys):
    out = tmp_path / "r"
    run(["127.0.0.1", "--dry-run", "--no-full", "--no-udp", "-o", str(out)], capsys)
    log = (out / "127.0.0.1" / "commands.log").read_text(encoding="utf-8")
    assert "udp_key" not in log and "udp_top" not in log


def snmp_recon(tmp_path):
    recon, t = recon_for(tmp_path)
    t.services = [{"proto": "udp", "port": 161, "name": "snmp", "service": "snmp", "tunnel": "",
                   "product": "", "version": "", "unconfirmed": True}]
    started = []

    class FakeRunner:
        env = {}

        async def run(self, tt, name, argv, **kw):
            started.append((name, argv))
            return SimpleNamespace(name=name, rc=0, secs=0, cmd="x", status="ok")

    recon.runner = FakeRunner()
    recon.secrets = ()
    recon.creds = {"username": None, "password": None, "domain": "WORKGROUP"}
    recon._glimits, recon._tlimits = {}, {}
    return recon, t, started


def test_community_string_found_by_onesixtyone_is_walked(tmp_path):
    recon, t, started = snmp_recon(tmp_path)
    tasks = []
    recon.spawn = lambda tt, coro: tasks.append(coro)
    check = recon.matcher(t, "udp_161_onesixtyone", ("udp", 161))
    check("10.0.0.5 [backup] Linux ubuntu 5.4.0 #1 SMP")
    check("10.0.0.5 [backup] Linux ubuntu 5.4.0 #1 SMP")              # printed twice: one walk
    check("10.0.0.5 [public] Linux ubuntu")                           # the default walk already uses it
    assert len(tasks) == 1 and t.communities == {"backup"}

    async def go():
        await tasks[0]

    asyncio.run(go())
    (name, argv), = started
    assert name == "udp_161_snmpwalk_community-backup"
    assert argv[argv.index("-c") + 1] == "backup" and argv[-1] == "10.0.0.5:161"


@pytest.mark.parametrize("hostile", ["-v3", "--help", "a b", "x" * 60, "a;rm", "$(id)"])
def test_hostile_community_strings_are_ignored(tmp_path, hostile):
    recon, t, _started = snmp_recon(tmp_path)
    tasks = []
    recon.spawn = lambda tt, coro: tasks.append(coro)
    recon.matcher(t, "udp_161_onesixtyone", ("udp", 161))(f"10.0.0.5 [{hostile}] Linux")
    assert tasks == [] and not t.communities


def test_community_walks_are_capped(tmp_path):
    recon, t, _started = snmp_recon(tmp_path)
    tasks = []
    recon.spawn = lambda tt, coro: (tasks.append(1), coro.close())
    for i in range(10):
        recon.on_community(t, ("udp", 161), f"comm{i}")
    assert len(tasks) == 3 and len(t.communities) == 3


def test_only_onesixtyone_output_can_start_a_community_walk(tmp_path):
    recon, t, _started = snmp_recon(tmp_path)
    tasks = []
    recon.spawn = lambda tt, coro: tasks.append(coro)
    recon.matcher(t, "udp_161_nmap-whatever", ("udp", 161))("10.0.0.5 [evil] Linux")
    assert tasks == []


# ---- from the second real run: one IPMI problem was reported twice -----------------------------------------
IPMI_BLOCK = [
    "| ipmi-cipher-zero: ",
    "|   VULNERABLE:",
    "|   IPMI 2.0 RAKP Cipher Zero Authentication Bypass",
    "|     State: VULNERABLE",
    "|     Risk factor: High",
    "|_    Description: ...",
]


def test_one_nmap_vulnerability_block_is_one_finding(tmp_path):
    recon, t = recon_for(tmp_path)
    check = recon.matcher(t, "udp_623_nmap-ipmi", ("udp", 623))
    for line in IPMI_BLOCK:
        check(line)
    assert [(f[1], f[2]) for f in t.findings] == [
        ("Script reports VULNERABLE", "IPMI 2.0 RAKP Cipher Zero Authentication Bypass - State: VULNERABLE")]


@pytest.mark.parametrize("line, hit", [
    ("|   VULNERABLE:", False),                 # the section header
    ("|   VULNERABLE: ", False),                # header with trailing space
    ("|     State: VULNERABLE", True),
    ("|     State: LIKELY VULNERABLE", True),   # existing, deliberate behaviour
    ("|     State: NOT VULNERABLE", False),
    ("|_smb-vuln-x: VULNERABLE (patch pending)", True),
])
def test_vulnerable_pattern(line, hit):
    pat = next(p for p in CFG.patterns if p.description == "Script reports VULNERABLE")
    assert bool(pat.regex.search(line)) is hit


def test_smbmap_recursive_uses_flags_that_smbmap_1_10_7_accepts():
    """Kali's smbmap 1.10.7 rejected '-R' ("unrecognized arguments"); recursion is -r with --depth.
    Flags checked against `smbmap -h` from a real Kali install."""
    accepted = {"-H", "-u", "-p", "-r", "--depth", "-P", "-s", "-d", "-L"}
    tokens = BY["smbmap-recursive"].tokens
    flags = {t for t in tokens if t.startswith("-") and t != "-"}
    assert flags <= accepted, flags - accepted
    assert tokens[:2] == ("smbmap", "-H") and "--depth" in tokens and tokens[tokens.index("--depth") + 1] == "3"


def test_vulnerability_title_is_kept_and_two_vulns_on_one_port_stay_separate(tmp_path):
    recon, t = recon_for(tmp_path)
    check = recon.matcher(t, "tcp_445_nmap-smb-ms17-010", ("tcp", 445))
    for line in ("| smb-vuln-ms17-010: ", "|   VULNERABLE:",
                 "|   Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)",
                 "|     State: VULNERABLE", "| other-vuln: ", "|   VULNERABLE:", "|   Another flaw",
                 "|     State: VULNERABLE"):
        check(line)
    assert [f[2] for f in t.findings] == [
        "Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010) - State: VULNERABLE",
        "Another flaw - State: VULNERABLE"]


def test_state_line_without_a_title_is_kept_as_it_is(tmp_path):
    recon, t = recon_for(tmp_path)
    check = recon.matcher(t, "tcp_80_nmap-http", ("tcp", 80))
    check("|   VULNERABLE:")
    check("|     State: VULNERABLE")
    assert [f[2] for f in t.findings] == ["State: VULNERABLE"]


def test_failures_on_silent_udp_ports_do_not_count_as_not_completed(tmp_path, capsys):
    from hongrecon.runner import Result
    recon, t = recon_for(tmp_path)
    recon.runner = SimpleNamespace(missing=set())
    recon._t0 = 0
    t.services = [{"proto": "udp", "port": 161, "name": "snmp", "service": "snmp", "tunnel": "",
                   "product": "", "version": "", "unconfirmed": True}]
    t.results = [Result("udp_161_snmpwalk", 1, 9.0, "snmpbulkwalk ...", "failed"),
                 Result("udp_161_onesixtyone", 0, 1.0, "onesixtyone ...", "ok"),
                 Result("tcp_21_nmap-ftp", 0, 1.0, "nmap ...", "ok")]
    recon.print_summary([t])
    out = capsys.readouterr().out
    assert "2 command(s) ok" in out and "not completed" not in out      # ok counts all; only failures are skipped


def test_finding_text_has_no_nmap_script_decoration(tmp_path):
    recon, t = recon_for(tmp_path)
    recon.matcher(t, "tcp_full_live1_detail", None)("|_    Message signing enabled but not required")
    assert [f[2] for f in t.findings] == ["Message signing enabled but not required"]


def test_summary_suggests_vpn_profile_when_common_services_have_no_version(tmp_path, capsys):
    recon, t = recon_for(tmp_path)
    recon.runner = SimpleNamespace(missing=set())
    recon._t0 = 0
    recon.opts.timing = 4
    t.services = [{"proto": "tcp", "port": 22, "name": "ssh", "service": "ssh", "tunnel": "",
                   "product": "", "version": ""}]
    recon.print_summary([t])
    assert "--profile vpn" in capsys.readouterr().out
    t.services[0]["product"] = "OpenSSH"
    recon.print_summary([t])
    assert "--profile vpn" not in capsys.readouterr().out
    t.services[0].update(product="", unrecognized=True)          # a custom service: nmap simply has no match
    recon.print_summary([t])
    assert "--profile vpn" not in capsys.readouterr().out
