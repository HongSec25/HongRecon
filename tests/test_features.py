import asyncio
import json
import sys
import xml.etree.ElementTree as ET
from types import SimpleNamespace

import pytest

from hongrecon.config import ConfigError, load
from hongrecon.models import Target
from hongrecon.privs import Privs
from hongrecon.report import compute_changes, write_index, write_reports
from hongrecon.runner import Result, Runner
from hongrecon.scanner import host_from_location, host_header


# ---- virtual host discovery ------------------------------------------------
@pytest.mark.parametrize("location,expected", [
    ("http://box.htb/login", "box.htb"),
    ("https://Portal.Example.COM:8443/", "portal.example.com"),
    ("/relative/path", None),
    ("http://10.10.10.5/", None),          # IPs are never vhosts
    ("http://localhost/", None),
    ("http://10.0.0.5/", None),
    ("http://bad_host/", None),            # underscore: not a valid hostname
    ("http://evil.com\x00.box.htb/", None),
    ("javascript:alert(1)", None),
])
def test_host_from_location(location, expected):
    assert host_from_location(location, "10.10.10.5") == expected


def test_own_address_is_not_a_vhost():
    assert host_from_location("http://target.htb/", "target.htb") is None


def test_host_header_includes_nondefault_port():
    assert host_header("box.htb", 80) == "Host: box.htb"
    assert host_header("box.htb", 443) == "Host: box.htb"
    assert host_header("box.htb", 8080) == "Host: box.htb:8080"


# ---- config: triggers and creds ---------------------------------------------
def write(tmp_path, data, name="p.json"):
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_triggered_by_must_reference_defined_pattern(tmp_path):
    plugin = {"name": "x", "services": ["^http$"], "command": "curl {address}", "triggered_by": ["Nope"]}
    with pytest.raises(ConfigError):
        load(write(tmp_path, {"plugins": [plugin]}))
    data = {"patterns": [{"description": "Nope", "regex": "nope"}], "plugins": [plugin]}
    assert load(write(tmp_path, data, "ok.json")).plugins[0].triggered_by == ("Nope",)


def test_credential_and_host_placeholders_allowed(tmp_path):
    plugin = {"name": "x", "services": ["^smb$"], "needs_creds": True,
              "command": "tool -u {username}%{password} -d {domain} -H {hosthdr} {host}"}
    assert load(write(tmp_path, {"plugins": [plugin]})).plugins[0].needs_creds


# ---- password masking --------------------------------------------------------
def test_password_never_reaches_logs(tmp_path):
    opts = SimpleNamespace(max_scans=1, max_port_scans=1, max_heavy=1, timeout=10, dry_run=True,
                           resume=False, proxychains=False, max_output_mb=1)

    async def scenario():
        runner = Runner(opts, Privs(False, 1000, 1000, str(tmp_path)))
        t = Target("10.0.0.1", tmp_path)
        res = await runner.run(t, "auth", ["smbclient", "-U", "bob%S3cret!pw", "//x/"], secrets=("S3cret!pw",))
        return t, res

    t, res = asyncio.run(scenario())
    assert "S3cret" not in res.cmd and "****" in res.cmd
    assert "S3cret" not in (t.dir / "commands.log").read_text(encoding="utf-8")


def test_proxychains_prefix_is_shown(tmp_path):
    opts = SimpleNamespace(max_scans=1, max_port_scans=1, max_heavy=1, timeout=10, dry_run=True,
                           resume=False, proxychains=True, max_output_mb=1)

    async def scenario():
        runner = Runner(opts, Privs(False, 1000, 1000, str(tmp_path)))
        return await runner.run(Target("10.0.0.1", tmp_path), "x", ["curl", "http://a/"])

    assert asyncio.run(scenario()).cmd.startswith("proxychains4 -q curl")


# ---- reports ------------------------------------------------------------------
def make_target(tmp_path):
    t = Target("10.0.0.1", tmp_path)
    t.services.append({"proto": "tcp", "port": 80, "name": "http", "tunnel": "", "product": "Apache",
                       "version": "2.4", "service": "http"})
    t.results.append(Result("tcp_80_whatweb", 0, 3.0, "whatweb http://10.0.0.1", "ok"))
    (t.scandir / "tcp_80_whatweb.txt").write_text("Apache[2.4]\n", encoding="utf-8")
    return t


def test_html_report_escapes_hostile_text(tmp_path):
    t = make_target(tmp_path)
    t.add_finding("tcp_80_whatweb", "Directory listing enabled", "<script>alert(1)</script><img src=x onerror=1>")
    write_reports(t)
    page = (t.reportdir / "index.html").read_text(encoding="utf-8")
    assert "&lt;script&gt;alert(1)" in page
    assert "<script>alert(1)" not in page and "<img src=x" not in page
    assert "Content-Security-Policy" in page


def test_interrupted_command_is_reported_as_partial(tmp_path):
    t = make_target(tmp_path)
    t.results.append(Result("tcp_80_feroxbuster", None, 293.0, "feroxbuster -u http://10.0.0.1", "interrupted"))
    write_reports(t)
    md = (t.reportdir / "summary.md").read_text(encoding="utf-8")
    page = (t.reportdir / "index.html").read_text(encoding="utf-8")
    assert "Partial results" in md and "tcp_80_feroxbuster" in md
    assert "Partial results" in page and "interrupted" in page
    write_index(tmp_path, [t])
    assert "partial" in (tmp_path / "index.html").read_text(encoding="utf-8")
    assert json.loads((t.reportdir / "summary.json").read_text(encoding="utf-8"))["complete"] is False


def test_findings_are_ranked_by_severity(tmp_path):
    t = make_target(tmp_path)
    t.severities = {"Anonymous FTP login allowed": "high", "robots.txt Disallow entry": "info"}
    t.add_finding("tcp_80_curl-robots", "robots.txt Disallow entry", "Disallow: /secret")
    t.add_finding("tcp_21_nmap-ftp", "Anonymous FTP login allowed", "Anonymous FTP login allowed")
    write_reports(t)
    md = (t.reportdir / "summary.md").read_text(encoding="utf-8")
    assert "[HIGH] Anonymous FTP login allowed" in md
    assert md.index("Anonymous FTP login allowed") < md.index("robots.txt Disallow entry")
    data = json.loads((t.reportdir / "summary.json").read_text(encoding="utf-8"))
    assert [f["severity"] for f in data["findings"]] == ["high", "info"]
    assert ">high<" in (t.reportdir / "index.html").read_text(encoding="utf-8")


def test_complete_run_has_no_partial_banner(tmp_path):
    t = make_target(tmp_path)
    write_reports(t)
    assert "Partial results" not in (t.reportdir / "summary.md").read_text(encoding="utf-8")


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs Linux")
def test_cancelled_command_leaves_an_interrupted_result(tmp_path):
    opts = SimpleNamespace(max_scans=2, max_port_scans=1, max_heavy=1, timeout=30, dry_run=False,
                           resume=False, proxychains=False, max_output_mb=1, max_file_mb=0,
                           min_free_mb=0, max_per_target=2)

    async def scenario():
        runner = Runner(opts, Privs(False, 1000, 1000, str(tmp_path)))
        t = Target("10.0.0.1", tmp_path)
        task = asyncio.ensure_future(runner.run(t, "slow", ["sleep", "30"]))
        await asyncio.sleep(0.5)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        return t

    t = asyncio.run(scenario())
    assert [r.status for r in t.results] == ["interrupted"]


def test_index_and_aggregate_json(tmp_path):
    t = make_target(tmp_path)
    write_reports(t)
    write_index(tmp_path, [t])
    assert "10.0.0.1/report/index.html" in (tmp_path / "index.html").read_text(encoding="utf-8")
    assert json.loads((tmp_path / "summary.json").read_text(encoding="utf-8"))[0]["target"] == "10.0.0.1"


def test_diff_against_previous_run(tmp_path):
    t = make_target(tmp_path)
    write_reports(t)                      # first run: nothing to compare with
    assert "Changes since previous run" not in (t.reportdir / "summary.md").read_text(encoding="utf-8")

    t.services.append({"proto": "tcp", "port": 22, "name": "ssh", "tunnel": "", "product": "",
                       "version": "", "service": "ssh"})
    t.add_finding("x", "Anonymous FTP login allowed", "Anonymous FTP login allowed")
    write_reports(t)                      # second run
    md = (t.reportdir / "summary.md").read_text(encoding="utf-8")
    assert "Changes since previous run" in md and "new service: 22/tcp" in md
    assert (t.reportdir / "summary.prev.json").exists()


def test_compute_changes_detects_missing_service():
    prev = {"services": [{"proto": "tcp", "port": 80, "service": "http"}], "findings": []}
    changes = compute_changes(prev, [], [])
    assert changes["missing_services"] == [("tcp", 80, "http")]
    assert compute_changes(None, [], []) is None


def test_cherrytree_export_is_valid_xml(tmp_path):
    t = make_target(tmp_path)
    t.add_finding("x", "d", "text with \x0b control char")
    t.manual.append(("p", "tcp/80", "hydra -L u -P p"))
    write_reports(t, cherrytree=True)
    root = ET.parse(t.reportdir / "cherrytree.ctd").getroot()
    assert root.tag == "cherrytree"
    names = [n.get("name") for n in root.iter("node")]
    assert "Findings" in names and "Services" in names and "80/tcp http" in names
