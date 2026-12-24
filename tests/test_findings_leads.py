"""Structured findings, hostname leads from other tools' output, and the reports built from them."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import hongrecon
from hongrecon.config import ConfigError, load
from hongrecon.models import MAX_LEADS, Finding, Target
from hongrecon.report import write_reports
from hongrecon.scanner import Recon, apt_hint, lead_names

SHIPPED = Path(hongrecon.__file__).parent / "data" / "plugins.json"
CFG = load(SHIPPED)


def make(tmp_path, **opts):
    recon = Recon.__new__(Recon)
    recon.cfg = CFG
    recon.opts = SimpleNamespace(triggers=False, vhost_discovery=True, **opts)
    recon.plugins = []
    recon._hint_logged = set()
    t = Target("10.0.0.5", tmp_path)
    t.severities = {p.description: p.severity for p in CFG.patterns}
    return recon, t


# ---- Finding ---------------------------------------------------------------------
def test_finding_is_still_a_triple_with_structured_fields():
    f = Finding("tcp_21_nmap-ftp", "Anonymous FTP login allowed", "line", "high", "confirmed")
    src, desc, text = f                                   # old unpacking keeps working
    assert (src, desc, text) == ("tcp_21_nmap-ftp", "Anonymous FTP login allowed", "line")
    assert (f.severity, f.confidence, f.evidence, f.port) == ("high", "confirmed", "tcp_21_nmap-ftp", "tcp/21")


def test_port_scan_finding_names_its_port_and_evidence_file():
    f = Finding("tcp_quick_detail@445/tcp", "SMB null/guest session", "x", "high", "confirmed")
    assert f.evidence == "tcp_quick_detail" and f.port == "445/tcp"


def test_matcher_records_severity_and_confidence_from_the_pattern(tmp_path):
    recon, t = make(tmp_path)
    recon.matcher(t, "tcp_21_nmap-ftp", ("tcp", 21))("|_ftp-anon: Anonymous FTP login allowed (FTP code 230)")
    recon.matcher(t, "tcp_80_curl-robots", ("tcp", 80))("Disallow: /secret")
    by_desc = {f[1]: f for f in t.findings}
    assert by_desc["Anonymous FTP login allowed"].severity == "high"
    assert by_desc["Anonymous FTP login allowed"].confidence == "confirmed"
    assert by_desc["robots.txt Disallow entry"].severity == "info"


def test_pattern_confidence_is_validated(tmp_path):
    cfg = {"patterns": [{"description": "x", "regex": "x", "confidence": "certain"}], "plugins": []}
    path = tmp_path / "c.json"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    with pytest.raises(ConfigError, match="confidence"):
        load(path)


def test_shipped_patterns_carry_valid_confidence():
    assert {p.confidence for p in CFG.patterns} <= {"confirmed", "likely", "possible"}
    ftp = next(p for p in CFG.patterns if p.description == "Anonymous FTP login allowed")
    assert ftp.confidence == "confirmed"
    cred = next(p for p in CFG.patterns if p.description == "Credential-like string in output")
    assert cred.confidence == "possible"          # a guess from text must never read as confirmed


# ---- hostname leads --------------------------------------------------------------
@pytest.mark.parametrize("line, expected", [
    ("| ssl-cert: Subject: commonName=dc01.corp.htb/organizationName=X", ["dc01.corp.htb"]),
    ("|_http-title: Did not follow redirect to http://academy.htb/", ["academy.htb"]),
    ("|   DNS_Computer_Name: DC01.htb.local", ["dc01.htb.local"]),
    ("|   FQDN: dc01.htb.local", ["dc01.htb.local"]),
    ("| Subject Alternative Name: DNS:*.corp.htb, DNS:mail.corp.htb", ["corp.htb", "mail.corp.htb"]),
    ("|_http-title: Did not follow redirect to http://10.0.0.5/", []),     # our own address
    ("|_http-title: Did not follow redirect to http://192.168.1.9/", []),   # any IP
    ("| ssl-cert: Subject: commonName=localhost", []),
    ("| ssl-cert: Subject: commonName=printer", []),                       # no dot: not a DNS name
    ("nothing interesting here", []),
])
def test_lead_names(line, expected):
    assert lead_names(line, "10.0.0.5") == expected


def test_lead_names_reject_hostile_values():
    for hostile in ("a;rm -rf /.htb", "x" * 300 + ".htb", "-evil.htb", "a b.htb", "$(id).htb"):
        assert lead_names(f"commonName={hostile}", "10.0.0.5") == [], hostile


def test_tool_output_with_a_hostname_starts_vhost_handling_once(tmp_path):
    recon, t = make(tmp_path)
    calls = []
    recon.add_vhost = lambda tt, host, user=False: calls.append(host)
    check = recon.matcher(t, "tcp_443_nmap-http", ("tcp", 443))
    for _ in range(3):                                    # same lead, many lines/tools: one action
        check("| ssl-cert: Subject: commonName=portal.corp.htb")
    check("| Subject Alternative Name: DNS:portal.corp.htb, DNS:vpn.corp.htb")
    assert calls == ["portal.corp.htb", "vpn.corp.htb"]
    assert t.leads["portal.corp.htb"] == "tcp_443_nmap-http"


def test_leads_are_ignored_when_vhost_discovery_is_off(tmp_path):
    recon, t = make(tmp_path)
    recon.opts.vhost_discovery = False
    recon.add_vhost = lambda *a, **k: pytest.fail("must not act on leads")
    recon.matcher(t, "x", ("tcp", 443))("| ssl-cert: Subject: commonName=portal.corp.htb")
    assert not t.leads


def test_lead_table_is_bounded(tmp_path):
    t = Target("10.0.0.5", tmp_path)
    for i in range(MAX_LEADS + 50):
        t.add_lead(f"h{i}.corp.htb", "x")
    assert len(t.leads) == MAX_LEADS


# ---- reports ---------------------------------------------------------------------
def test_reports_carry_structured_fields_and_leads(tmp_path):
    recon, t = make(tmp_path)
    recon.matcher(t, "tcp_21_nmap-ftp", ("tcp", 21))("|_ftp-anon: Anonymous FTP login allowed (FTP code 230)")
    recon.matcher(t, "tcp_80_curl-robots", ("tcp", 80))("Disallow: /secret")
    t.add_lead("academy.htb", "tcp_80_redirect-probe")
    write_reports(t)

    data = json.loads((t.reportdir / "summary.json").read_text(encoding="utf-8"))
    assert data["schema_version"] == 2
    first = data["findings"][0]                           # most serious first
    assert first["severity"] == "high" and first["confidence"] == "confirmed"
    assert first["evidence"] == "tcp_21_nmap-ftp" and first["port"] == "tcp/21"
    assert data["hostnames"] == [{"name": "academy.htb", "source": "tcp_80_redirect-probe"}]

    md = (t.reportdir / "summary.md").read_text(encoding="utf-8")
    assert "confirmed" in md and "scans/tcp_21_nmap-ftp.txt" in md and "academy.htb" in md
    html = (t.reportdir / "index.html").read_text(encoding="utf-8")
    assert "../scans/tcp_21_nmap-ftp.txt" in html and "Confidence" in html and "academy.htb" in html


def test_hostile_text_stays_escaped_in_the_html_report(tmp_path):
    recon, t = make(tmp_path)
    t.add_finding("tcp_80_x", "Credential-like string in output", "<script>alert(1)</script>",
                  severity="medium", confidence="possible")
    write_reports(t)
    html = (t.reportdir / "index.html").read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html


# ---- install hints ---------------------------------------------------------------
def test_apt_hint_maps_tool_names_to_packages():
    hint = apt_hint(["snmpbulkwalk", "dig", "nmap", "ldapsearch"])
    assert hint == "sudo apt install -y dnsutils ldap-utils nmap snmp"
    assert apt_hint([]) == ""
    assert "seclists" in apt_hint([], need_wordlists=True)
