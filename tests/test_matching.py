from pathlib import Path
from types import SimpleNamespace

import pytest

import hongrecon
from hongrecon.config import load
from hongrecon.scanner import Recon, apt_hint

CFG = load(Path(hongrecon.__file__).parent / "data" / "plugins.json")
P = {p.name: p for p in CFG.plugins}


def svc(**kw):
    base = dict(proto="tcp", port=80, name="http", tunnel="", product="", version="")
    base.update(kw)
    return base


def test_sslscan_only_for_tls_services():
    assert not Recon.matches(P["sslscan"], svc(), "http")
    assert Recon.matches(P["sslscan"], svc(tunnel="ssl"), "https")
    assert Recon.matches(P["sslscan"], svc(port=993, name="imap", tunnel="ssl"), "imap")
    assert not Recon.matches(P["sslscan"], svc(port=143, name="imap"), "imap")


def test_ldapsearch_only_for_plain_ldap():
    assert Recon.matches(P["ldapsearch-base"], svc(port=389, name="ldap"), "ldap")
    assert not Recon.matches(P["ldapsearch-base"], svc(port=636, name="ldap", tunnel="ssl"), "ldap")


def test_winrm_detect_matches_by_port_only():
    assert Recon.matches(P["winrm-detect"], svc(port=5985), "http")
    assert not Recon.matches(P["winrm-detect"], svc(port=80), "http")


def test_protocol_restriction():
    snmp = svc(proto="udp", port=161, name="snmp")
    assert Recon.matches(P["onesixtyone"], snmp, "snmp")
    assert not Recon.matches(P["onesixtyone"], svc(proto="tcp", port=161, name="snmp"), "snmp")


def test_http_plugins_match_http_and_https():
    assert Recon.matches(P["curl-robots"], svc(), "http")
    assert Recon.matches(P["curl-robots"], svc(port=443, tunnel="ssl"), "https")
    assert not Recon.matches(P["curl-robots"], svc(port=22, name="ssh"), "ssh")


def test_vhost_and_dns_plugins_declare_required_options():
    assert P["vhost-enum"].requires == ("hostname",)
    assert P["dns-zone-transfer"].requires == ("domain",)


def test_disabled_by_default():
    for name in ("nikto", "gobuster", "ffuf", "dirsearch"):
        assert not P[name].enabled


def test_default_directory_scan_is_the_quick_one():
    quick, deep = P["feroxbuster"], P["feroxbuster-deep"]
    assert quick.enabled and not deep.enabled
    assert "{wl_dirs_small}" in quick.command and "{wl_dirs}" in deep.command
    defaults = {o.name: str(o.default) for o in quick.options}
    assert defaults["depth"] == "1" and defaults["extensions"] == "php,html,txt"
    assert quick.scan_output and deep.scan_output      # hits must reach the finding patterns


def test_deep_flag_swaps_the_directory_scan():
    def picked(**kw):
        opts = SimpleNamespace(only=[], tags=[], exclude_tags=[], deep=False)
        opts.__dict__.update(kw)
        recon = SimpleNamespace(opts=opts)
        return {n for n in ("feroxbuster", "feroxbuster-deep") if Recon._selected(recon, P[n])}

    assert picked() == {"feroxbuster"}
    assert picked(deep=True) == {"feroxbuster-deep"}
    assert picked(deep=True, exclude_tags=["dirbuster"]) == set()


def _swapped(installed, **kw):
    opts = SimpleNamespace(only=[], exclude_tags=[])
    opts.__dict__.update(kw)
    runner = SimpleNamespace(which=lambda b: "/usr/bin/" + b if b in installed else None)
    recon = SimpleNamespace(opts=opts, cfg=CFG, runner=runner, plugins=[P["feroxbuster"]])
    Recon._apply_fallbacks(recon)
    return [p.name for p in recon.plugins]


def test_missing_directory_buster_falls_back():
    assert _swapped({"feroxbuster", "gobuster"}) == ["feroxbuster"]
    assert _swapped({"gobuster", "ffuf"}) == ["gobuster"]
    assert _swapped({"ffuf"}) == ["ffuf"]
    assert _swapped(set()) == ["feroxbuster"]              # nothing to swap to: reported as missing
    assert _swapped({"gobuster"}, only=["feroxbuster"]) == ["feroxbuster"]


def test_apt_hint_uses_package_names():
    assert apt_hint({"dig", "gobuster"}) == "sudo apt install -y dnsutils gobuster"
    assert apt_hint(set(), need_wordlists=True) == "sudo apt install -y seclists"
    assert apt_hint(set()) == ""


def test_nmap_service_plugins_do_not_repeat_version_detection():
    keeps = {"nmap-http", "nmap-smtp", "nmap-pop3-imap", "ldap"}       # may need TLS detection
    repeated = {p.name for p in CFG.plugins if p.tokens[:1] == ("nmap",) and "-sV" in p.tokens}
    assert repeated == keeps


def test_cms_plugins_are_finding_triggered():
    assert P["wpscan"].triggered_by == ("WordPress detected",)
    assert P["joomscan"].triggered_by == ("Joomla detected",)


def _hits(line):
    return {p.description for p in CFG.patterns if p.regex.search(line)}


def test_every_shipped_pattern_has_a_severity():
    assert {p.severity for p in CFG.patterns} <= {"high", "medium", "info"}
    by = {p.description: p.severity for p in CFG.patterns}
    assert by["Anonymous FTP login allowed"] == "high"
    assert by["robots.txt Disallow entry"] == "info"


def test_sensitive_file_pattern_matches_feroxbuster_lines():
    assert "Sensitive file reachable" in _hits("200      GET       12l       30w      456c http://h:8080/.env")
    assert "Sensitive file reachable" in _hits("200      GET        1l        2w       90c http://h/site/backup.zip")
    assert "Sensitive file reachable" not in _hits("404      GET        9l       31w      271c http://h/.env")
    assert "Sensitive file reachable" not in _hits("200      GET       12l       30w      456c http://h/index.html")


def test_credential_and_key_patterns():
    assert "Credential-like string in output" in _hits("db_password = hunter2")
    assert "Credential-like string in output" not in _hits("password: ****")


@pytest.mark.parametrize("line", [
    "- DOMAIN_PASSWORD_COMPLEX: false",
    "- DOMAIN_PASSWORD_NO_ANON_CHANGE: false",
    "- DOMAIN_PASSWORD_STORE_CLEARTEXT: false",
    "DOMAIN_PASSWORD_HISTORY_LENGTH: unlimited",
    "min_password_length: disabled",
])
def test_password_policy_settings_are_not_credential_findings(line):
    assert "Credential-like string in output" not in _hits(line)


def test_nfs_export_restricted_to_a_network_is_flagged():
    # real showmount output: restricted but to a CIDR that can cover a whole lab network
    assert "NFS export restricted to a network range" in _hits("/var/nfs      10.0.0.0/8")
    assert "NFS export restricted to a network range" in _hits("/mnt/nfsshare 10.0.0.0/8")
    assert "NFS export visible" not in _hits("/var/nfs      10.0.0.0/8")


def test_nfs_export_open_to_everyone_is_still_flagged():
    assert "NFS export visible" in _hits("/export *")
    assert "NFS export restricted to a network range" not in _hits("/export *")
    assert "Private key material in output" in _hits("-----BEGIN RSA PRIVATE KEY-----")
    assert "Admin or login panel found" in _hits("301      GET        9l       28w      311c http://h/admin")


def test_credential_plugins_need_creds():
    for name in ("smbclient-auth", "smbmap-auth", "rpcclient-auth"):
        assert P[name].needs_creds
