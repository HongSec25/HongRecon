"""Banner-guided notes: advice chosen from the product and version nmap reported. Nothing is run."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import hongrecon
from hongrecon.config import ConfigError, load
from hongrecon.models import Target
from hongrecon.report import write_reports
from hongrecon.scanner import Recon

SHIPPED = Path(hongrecon.__file__).parent / "data" / "plugins.json"
CFG = load(SHIPPED)


def recon_for(tmp_path):
    r = Recon.__new__(Recon)
    r.cfg, r._hint_logged, r.plugins = CFG, set(), []
    r.opts = SimpleNamespace(vhost_discovery=False, only=[], plugin_options={}, triggers=False)
    r.spawn = lambda t, coro: coro.close()
    return r, Target("10.0.0.5", tmp_path)


def svc(port, name, product, version):
    return {"proto": "tcp", "port": port, "name": name, "tunnel": "", "product": product, "version": version}


def test_matching_versions_get_a_note_and_others_do_not(tmp_path):
    r, t = recon_for(tmp_path)
    r.dispatch(t, [svc(21, "ftp", "ProFTPD", "1.3.5"), svc(22, "ssh", "OpenSSH", "8.2p1"),
                   svc(2121, "ftp", "vsftpd", "3.0.3"), svc(80, "http", "Apache httpd", "2.4.49")])
    ports = {p for p, _ in t.notes}
    assert ports == {"21/tcp", "80/tcp"}
    assert any("CVE-2015-3306" in n for _, n in t.notes)


def test_old_openssh_matches_but_7_7_and_later_do_not(tmp_path):
    r, t = recon_for(tmp_path)
    r.dispatch(t, [svc(22, "ssh", "OpenSSH", "7.6p1"), svc(2222, "ssh", "OpenSSH", "7.7p1"),
                   svc(2223, "ssh", "OpenSSH", "8.9p1")])
    assert [p for p, _ in t.notes] == ["22/tcp"]


def test_unidentified_service_has_no_note_and_nothing_is_duplicated(tmp_path):
    r, t = recon_for(tmp_path)
    r.dispatch(t, [svc(21, "ftp", "", ""), svc(21, "ftp", "ProFTPD", "1.3.3")])
    assert t.notes == []            # the second dispatch of the same port is ignored
    r.dispatch(t, [svc(2121, "ftp", "ProFTPD", "1.3.3")])
    r.dispatch(t, [svc(2121, "ftp", "ProFTPD", "1.3.3")])
    assert len(t.notes) == 1


def test_notes_reach_the_reports(tmp_path):
    r, t = recon_for(tmp_path)
    r.dispatch(t, [svc(21, "ftp", "ProFTPD", "1.3.5")])
    write_reports(t)
    data = json.loads((t.reportdir / "summary.json").read_text(encoding="utf-8"))
    assert data["version_notes"][0]["port"] == "21/tcp"
    assert "mod_copy" in (t.reportdir / "manual_commands.md").read_text(encoding="utf-8")
    assert "Notes from product and version" in (t.reportdir / "index.html").read_text(encoding="utf-8")


def _cfg(tmp_path, notes):
    d = json.loads(SHIPPED.read_text(encoding="utf-8"))
    d["version_notes"] = notes
    p = tmp_path / "c.json"
    p.write_text(json.dumps(d), encoding="utf-8")
    return load(p)


@pytest.mark.parametrize("bad", [
    [{"product": "x"}],                                  # no note
    [{"product": "(", "note": "n"}],                      # bad regex
    [{"product": "x", "note": "n" * 301}],                # too long
    [{"product": "x", "note": "n", "extra": 1}],          # unknown key
    {"product": "x", "note": "n"},                        # not a list
])
def test_bad_version_notes_are_refused(tmp_path, bad):
    with pytest.raises(ConfigError):
        _cfg(tmp_path, bad)


def test_custom_note_is_loaded(tmp_path):
    cfg = _cfg(tmp_path, [{"product": "foo", "version": "^1", "note": "look at foo"}])
    assert len(cfg.version_notes) == 1 and cfg.version_notes[0].version.search("1.2")


def test_manual_commands_are_labelled_and_hostnames_are_not_called_virtual_hosts(tmp_path):
    from hongrecon.report import manual_note
    assert "written authorization" in manual_note("hydra -L users.txt -P passwords.txt ssh://10.0.0.5")
    assert "empty" in manual_note("crackmapexec smb 10.0.0.5 -u '' -p '' --shares")
    assert manual_note("ftp 10.0.0.5 21") == ""

    r, t = recon_for(tmp_path)
    t.manual.append(("nmap-ssh", "tcp/22", "hydra -L users.txt -P passwords.txt ssh://10.0.0.5"))
    t.add_lead("inlanefreight.htb", "--hostname")
    t.vhosts.add("inlanefreight.htb")                 # given by the user; the host has no web service
    write_reports(t)
    html = (t.reportdir / "index.html").read_text(encoding="utf-8")
    assert "none of these was tested as a virtual host" in html and "virtual hosts</div>" not in html
    assert "Optional password guessing" in html
    md = (t.reportdir / "manual_commands.md").read_text(encoding="utf-8")
    assert "written authorization" in md
    assert "no web service was found" in (t.reportdir / "summary.md").read_text(encoding="utf-8")
