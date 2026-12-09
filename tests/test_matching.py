from pathlib import Path

import hongrecon
from hongrecon.config import load
from hongrecon.scanner import Recon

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


def test_cms_plugins_are_finding_triggered():
    assert P["wpscan"].triggered_by == ("WordPress detected",)
    assert P["joomscan"].triggered_by == ("Joomla detected",)


def test_credential_plugins_need_creds():
    for name in ("smbclient-auth", "smbmap-auth", "rpcclient-auth"):
        assert P[name].needs_creds
