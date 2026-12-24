"""The shipped plugin set: metadata, new coverage, safety rules, and the generated catalogue."""
import sys
from pathlib import Path

import pytest

import hongrecon
from hongrecon.config import load
from hongrecon.plugindocs import DATA, TARGET, render
from hongrecon.scanner import Recon, exam_violations

CFG = load(Path(hongrecon.__file__).parent / "data" / "plugins.json")
P = {p.name: p for p in CFG.plugins}


def svc(proto, port, name, tunnel=""):
    return {"proto": proto, "port": port, "name": name, "tunnel": tunnel, "product": "", "version": ""}


def norm(s):
    r = Recon.__new__(Recon)
    r.cfg = CFG
    return r.normalize(s)


def matching(s):
    name = norm(s)
    return {p.name for p in CFG.plugins if Recon.matches(p, s, name)}


def test_every_plugin_is_documented():
    missing = [p.name for p in CFG.plugins if not p.description.strip()]
    assert not missing, f"plugins without a description: {missing}"


def test_generated_catalogue_is_current():
    expected = render(load(DATA))
    actual = TARGET.read_text(encoding="utf-8").replace("\r\n", "\n")
    assert actual == expected, "run: python -m hongrecon.plugindocs --write"
    assert all(f"`{p.name}`" in actual for p in CFG.plugins)


# ---- coverage added in 2.5.0 -----------------------------------------------------
@pytest.mark.parametrize("proto, port, nmap_name, expected", [
    ("tcp", 88, "kerberos-sec", "nmap-kerberos"),
    ("udp", 123, "ntp", "nmap-ntp"),
    ("udp", 623, "asf-rmcp", "nmap-ipmi"),                # the name nmap really gives IPMI
    ("udp", 500, "isakmp", "nmap-ike"),
    ("udp", 137, "netbios-ns", "nmap-netbios-ns"),
    ("tcp", 1521, "oracle-tns", "nmap-oracle"),
    ("tcp", 1099, "java-rmi", "nmap-rmi"),
    ("tcp", 445, "microsoft-ds", "nmap-smb-ms17-010"),
    ("tcp", 21, "ftp", "nmap-ftp"),
])
def test_new_services_get_a_plugin(proto, port, nmap_name, expected):
    got = matching(svc(proto, port, nmap_name))
    assert expected in got


def test_ipmi_is_found_by_port_when_nmap_cannot_name_it():
    assert "nmap-ipmi" in matching(svc("udp", 623, "unknown"))


def test_elasticsearch_and_docker_checks_apply_only_on_their_ports():
    assert "elasticsearch-root" in matching(svc("tcp", 9200, "http"))
    assert "elasticsearch-root" not in matching(svc("tcp", 8080, "http"))
    assert "docker-api" in matching(svc("tcp", 2375, "http"))
    assert "docker-api" not in matching(svc("tcp", 2375, "http", tunnel="ssl"))   # plain HTTP only
    assert "docker-api" not in matching(svc("tcp", 80, "http"))


def test_ftp_listing_waits_for_the_anonymous_login_finding():
    p = P["ftp-anon-list"]
    assert p.triggered_by == ("Anonymous FTP login allowed",)
    assert "--list-only" in p.tokens and "anonymous:anonymous@" in p.tokens


def test_http_scripts_include_git_and_webdav_checks():
    cmd = P["nmap-http"].command
    assert "http-git" in cmd and "http-webdav-scan" in cmd


def test_new_patterns_are_confident_only_when_the_tool_proves_it():
    by = {p.description: p for p in CFG.patterns}
    for name in ("Exposed .git repository", "Elasticsearch answers without authentication",
                 "Docker API exposed without authentication"):
        assert by[name].confidence == "confirmed" and by[name].advice
    assert by["Exposed .git repository"].regex.search("|   Git repository found!")
    assert not by["Exposed .git repository"].regex.search("no repository")
    assert by["Docker API exposed without authentication"].regex.search('{"ApiVersion":"1.41"}')
    assert not by["Docker API exposed without authentication"].regex.search('{"apiVersion":"v1"}')


# ---- safety rules for the shipped set --------------------------------------------
def test_default_plugins_never_break_exam_mode():
    default = [p for p in CFG.plugins if p.enabled]
    assert exam_violations(default, CFG.exam_banned_tools, CFG.exam_banned_tags) == []


def test_no_shipped_plugin_uses_a_shell():
    assert not [p.name for p in CFG.plugins if p.shell]


def test_no_default_plugin_brute_forces_or_exploits():
    risky = [p.name for p in CFG.plugins if p.enabled and p.tags & {"exploit", "bruteforce"}]
    assert risky == []


def test_new_udp_plugins_are_root_and_udp_only():
    for name in ("nmap-ntp", "nmap-ipmi", "nmap-ike", "nmap-netbios-ns"):
        assert P[name].proto == "udp" and P[name].root, name


def test_service_plugins_do_not_repeat_version_detection_except_known_exceptions():
    repeated = {p.name for p in CFG.plugins if p.tokens[:1] == ("nmap",) and "-sV" in p.tokens}
    assert repeated == {"nmap-http", "nmap-smtp", "nmap-pop3-imap", "ldap"}


def test_the_only_vulnerability_check_is_the_read_only_ms17_010_script():
    cmds = " ".join(p.command for p in CFG.plugins if p.command and p.enabled)
    assert "smb-vuln-ms17-010" in cmds
    for dangerous in ("smb-vuln-ms08-067", "smb-vuln-cve2009-3103", "--script=vuln", "http-shellshock"):
        assert dangerous not in cmds


@pytest.mark.skipif(sys.version_info < (3, 9), reason="n/a")
def test_aliases_do_not_shadow_each_other():
    assert CFG.aliases["kerberos-sec"] == "kerberos" and CFG.aliases["isakmp"] == "ike"
