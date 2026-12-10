"""HTTPS virtual hosts (SNI) and following up hostnames found by DNS / vhost plugins."""
from pathlib import Path
from types import SimpleNamespace

import hongrecon
from hongrecon.config import load
from hongrecon.models import Target
from hongrecon.scanner import MAX_AUTO_VHOSTS, Recon, names_from_output

CFG = load(Path(hongrecon.__file__).parent / "data" / "plugins.json")
P = {p.name: p for p in CFG.plugins}

DIG = """; <<>> DiG 9.20 <<>> axfr box.htb @10.0.0.1 -p 53
box.htb.\t\t604800\tIN\tSOA\tns1.box.htb. admin.box.htb. 2 604800 86400 2419200 604800
box.htb.\t\t604800\tIN\tA\t10.0.0.1
dev.box.htb.\t604800\tIN\tA\t10.0.0.1
www.box.htb.\t604800\tIN\tCNAME\tbox.htb.
*.box.htb.\t604800\tIN\tA\t10.0.0.1
evil.example.com.\t604800\tIN\tA\t10.9.9.9
;; XFR size: 7 records (messages 1, bytes 200)
"""


def test_zone_transfer_gives_only_subdomains_with_addresses():
    assert names_from_output(DIG, "box.htb", "dns-records") == ["dev.box.htb", "www.box.htb"]


def test_dnsrecon_records_are_read():
    text = "[+] \t A app.box.htb 10.0.0.1\n[*] \t NS ns1.box.htb 10.0.0.1\n"
    assert names_from_output(text, "box.htb", "dns-records") == ["app.box.htb"]


def test_vhost_scan_formats_and_statuses():
    text = ("Found: dev.box.htb Status: 200 [Size: 812]\n"
            "app.box.htb:80 Status: 302 [Size: 0]\n"
            "Found: old.box.htb (Status: 403) [Size: 199]\n"
            "[2Kapi.box.htb Status: 401 [Size: 55]\n"
            "Found: gc._msdcs.box.htb Status: 400 [Size: 301]\n")
    assert names_from_output(text, "box.htb", "vhost-scan") == [
        "dev.box.htb", "app.box.htb", "old.box.htb", "api.box.htb"]


def test_a_subdomain_answering_404_is_followed_unless_everything_does():
    assert names_from_output("Found: s3.box.htb Status: 404 [Size: 21]\n",
                             "box.htb", "vhost-scan") == ["s3.box.htb"]
    wildcard = "".join(f"Found: n{i}.box.htb Status: 404 [Size: 21]\n" for i in range(5))
    assert names_from_output(wildcard, "box.htb", "vhost-scan") == []


def test_wildcard_server_answers_are_ignored():
    same = "".join(f"Found: n{i}.box.htb Status: 200 [Size: 500]\n" for i in range(50))
    assert names_from_output(same + "Found: dev.box.htb Status: 200 [Size: 812]\n",
                             "box.htb", "vhost-scan") == ["dev.box.htb"]
    varied = "".join(f"Found: n{i}.box.htb Status: 200 [Size: {500 + i}]\n" for i in range(50))
    assert names_from_output(varied, "box.htb", "vhost-scan") == []


def test_found_names_are_added_but_capped(tmp_path):
    recon = Recon.__new__(Recon)
    recon.opts = SimpleNamespace(only=[], plugin_options={}, vhost_discovery=True)
    recon.cfg, recon.plugins, recon._hint_logged = CFG, [], set()
    t = Target("10.0.0.1", tmp_path)
    (t.scandir / "scan.txt").write_text(
        "".join(f"h{i}.box.htb.\t60\tIN\tA\t10.0.0.1\n" for i in range(20)), encoding="utf-8")
    recon.follow_names(t, "scan", "box.htb", "dns-records")
    assert len(t.vhosts) == MAX_AUTO_VHOSTS and "h0.box.htb" in t.vhosts


def test_plugins_declare_what_they_find():
    assert P["vhost-enum"].finds_names == "vhost-scan"
    assert P["dns-zone-transfer"].finds_names == P["dnsrecon"].finds_names == "dns-records"


def test_curl_checks_send_the_name_but_connect_to_the_target():
    ctx = {"address": "10.0.0.1", "port": "443", "scheme": "https", "host": "dev.box.htb"}
    for name in ("curl-headers", "curl-robots", "curl-security-txt"):
        argv = [tok.format_map(ctx) for tok in P[name].tokens]
        assert argv[argv.index("--connect-to") + 1] == "::10.0.0.1:443"
        assert argv[-1].startswith("https://dev.box.htb:443/")
