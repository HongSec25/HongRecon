import json
import shlex
import sys

import pytest

from hongrecon import cli
from hongrecon.console import OPTIONS, Console
from hongrecon.ui import log


@pytest.fixture()
def con(monkeypatch):
    # plain output, and no changes to the test process's signal handlers or global logger state
    monkeypatch.setattr(log, "tty", False)
    monkeypatch.setattr(log, "color", False)
    monkeypatch.setattr(log, "console", False)
    monkeypatch.setattr(Console, "_ignore_signals", staticmethod(lambda: None))
    return Console([])


def say(con, capsys, line):
    stop = con.onecmd(line)
    return stop, capsys.readouterr().out


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the CLI is Linux only")
@pytest.mark.parametrize("flag", ["--console", "--interactive"])
def test_console_flag_starts_the_console_with_the_remaining_arguments(monkeypatch, flag):
    import hongrecon.console as console_module
    seen = []
    monkeypatch.setattr(console_module, "run_console", lambda base: seen.append(base) or 0)
    assert cli.main([flag, "-c", "x.json"]) == 0
    assert seen == [["-c", "x.json"]]


# ---- options -----------------------------------------------------------------
def test_set_targets_and_prompt(con, capsys):
    _, out = say(con, capsys, "set targets 10.0.0.1 10.0.0.2")
    assert "targets => 10.0.0.1 10.0.0.2" in out
    assert con.v["targets"] == ["10.0.0.1", "10.0.0.2"]
    con.postcmd(False, "")
    assert "10.0.0.1 +1" in con.prompt


def test_aliases_and_dash_names(con, capsys):
    say(con, capsys, "set rhosts 10.0.0.5")
    say(con, capsys, "set no-udp true")
    assert con.v["targets"] == ["10.0.0.5"] and con.v["no_udp"] is True


def test_bool_without_value_means_true_and_unset_resets(con, capsys):
    say(con, capsys, "set dry_run")
    assert con.v["dry_run"] is True
    say(con, capsys, "unset dry_run")
    assert "dry_run" not in con.v
    say(con, capsys, "set no_full yes")
    say(con, capsys, "unset all")
    assert con.v == {}


@pytest.mark.parametrize("line", [
    "set timing 99",                 # out of range, rejected by the CLI's own parser
    "set timing abc",
    "set profile no-such-profile",
    "set only no-such-plugin",
    "set tags no-such-tag",
    "set bogus 1",
    "set targets -oN/tmp/x",         # a target can never look like a flag
    "set targets bad;rm",
    "set password_file /no/such/file",
])
def test_invalid_values_are_rejected_and_nothing_changes(con, capsys, line):
    _, out = say(con, capsys, line)
    assert "[-]" in out
    assert con.v == {}


def test_valid_option_values_are_accepted(con, capsys):
    say(con, capsys, "set timing 3")
    say(con, capsys, "set tags web+safe,smb")
    say(con, capsys, "set only whatweb")
    assert con.v == {"timing": "3", "tags": "web+safe,smb", "only": "whatweb"}


def test_show_options_lists_every_option(con, capsys):
    _, out = say(con, capsys, "show options")
    for name in OPTIONS:
        assert name in out
    assert "Required" in out


def test_plugin_options_can_be_set_shown_and_unset(con, capsys):
    _, out = say(con, capsys, "set dns-zone-transfer.domain box.htb")
    assert "dns-zone-transfer.domain => box.htb" in out
    assert "--dns-zone-transfer.domain=box.htb" in con.build_argv()
    args = cli.build_parser(con.cfg).parse_args(con.build_argv())
    assert getattr(args, "po::dns-zone-transfer::domain") == "box.htb"
    assert "dns-zone-transfer.domain" in say(con, capsys, "show options")[1]
    say(con, capsys, "unset dns-zone-transfer.domain")
    assert con.po == {}


@pytest.mark.parametrize("line", ["set nope.option x", "set feroxbuster.depth 99", "set feroxbuster.threads abc"])
def test_bad_plugin_options_are_rejected(con, capsys, line):
    assert "[-]" in say(con, capsys, line)[1]
    assert con.po == {}


# ---- the command line the console builds --------------------------------------------
def test_build_argv_is_safe_and_exact(con, capsys):
    say(con, capsys, "set targets 10.0.0.1")
    say(con, capsys, "set timing 3")
    say(con, capsys, "set no_udp true")
    say(con, capsys, "set hostname box.htb")
    argv = con.build_argv()
    assert "--timing=3" in argv and "--no-udp" in argv and "--hostname=box.htb" in argv
    assert argv[-2:] == ["--", "10.0.0.1"]


def test_a_target_that_looks_like_a_flag_cannot_be_set(con, capsys):
    say(con, capsys, "set targets --version")
    assert "targets" not in con.v


def test_built_command_line_parses_with_the_real_parser(con, capsys):
    say(con, capsys, "set targets 10.0.0.1")
    say(con, capsys, "set timing 2")
    say(con, capsys, "set exclude_tags dirbuster")
    args = cli.build_parser(con.cfg).parse_args(con.build_argv())
    assert args.targets == ["10.0.0.1"] and args.timing == 2 and args.exclude_tags == ["dirbuster"]


def test_run_needs_targets_and_hands_argv_to_cli(con, capsys, monkeypatch):
    calls = []
    monkeypatch.setattr(cli, "main", lambda argv: calls.append(argv) or 0)
    _, out = say(con, capsys, "run")
    assert "No targets" in out and calls == []
    say(con, capsys, "set targets 10.0.0.1")
    _, out = say(con, capsys, "run")
    assert calls and calls[0][-2:] == ["--", "10.0.0.1"] and "Scan finished" in out


def test_run_reports_interrupts_and_failures(con, capsys, monkeypatch):
    say(con, capsys, "set targets 10.0.0.1")
    monkeypatch.setattr(cli, "main", lambda argv: 130)
    assert "interrupted" in say(con, capsys, "run")[1]
    monkeypatch.setattr(cli, "main", lambda argv: 2)
    assert "did not run" in say(con, capsys, "run")[1]


def test_argparse_exit_does_not_kill_the_console(con, capsys, monkeypatch):
    def boom(argv):
        raise SystemExit(2)
    monkeypatch.setattr(cli, "main", boom)
    say(con, capsys, "set targets 10.0.0.1")
    stop, out = say(con, capsys, "run")
    assert not stop and "did not run" in out


def test_check_and_dryrun_pass_the_right_flags(con, capsys, monkeypatch):
    calls = []
    monkeypatch.setattr(cli, "main", lambda argv: calls.append(argv) or 0)
    say(con, capsys, "set targets 10.0.0.1")
    say(con, capsys, "check")
    say(con, capsys, "dryrun")
    assert "--check" in calls[0] and "--" not in calls[0]
    assert "--dry-run" in calls[1] and calls[1][-1] == "10.0.0.1"


# ---- plugins -------------------------------------------------------------------------
def test_search_filters_plugins(con, capsys):
    _, out = say(con, capsys, "search smb")
    assert "nmap-smb" in out and "onesixtyone" not in out
    _, out = say(con, capsys, "search zzzz-nothing")
    assert "nothing matches" in out


def test_info_shows_command_and_rejects_unknown(con, capsys):
    _, out = say(con, capsys, "info whatweb")
    assert "Command:" in out and "whatweb" in out and "Services:" in out
    _, out = say(con, capsys, "info nope")
    assert "[-]" in out


def test_profiles_can_be_used_and_unloaded(con, capsys):
    if not con.cfg.profiles:
        pytest.skip("no profiles in the shipped config")
    name = sorted(con.cfg.profiles)[0]
    say(con, capsys, f"use {name}")
    assert con.v["profile"] == name
    con.postcmd(False, "")
    assert name in con.prompt
    say(con, capsys, "back")
    assert "profile" not in con.v


# ---- core ----------------------------------------------------------------------------
def test_help_lists_groups_and_details(con, capsys):
    _, out = say(con, capsys, "help")
    for title in ("Core Commands", "Scan Commands", "Results Commands"):
        assert title in out
    _, out = say(con, capsys, "help set")
    assert "set <option> <value>" in out


def test_unknown_command_and_exit(con, capsys):
    _, out = say(con, capsys, "frobnicate now")
    assert 'Unknown command: frobnicate' in out
    assert con.onecmd("exit") is True and con.onecmd("quit") is True
    assert con.emptyline() is False


def test_banner_shows_the_interactive_panel(con, capsys):
    _, out = say(con, capsys, "banner")
    for needle in ("HONGRECON", "INTERACTIVE", "VERSION", "PLUGINS", "authorised"):
        assert needle in out


def test_tab_completion(con):
    assert "targets" in con.complete_set("tar", "set tar", 4, 7)
    assert con.complete_set("t", "set no_udp t", 11, 12) == ["true"]
    assert "whatweb" in con.complete_info("what", "info what", 5, 9)
    assert con.complete_show("pl", "show pl", 5, 7) == ["plugins"]


# ---- results -------------------------------------------------------------------------
def make_workspace(tmp_path):
    rep = tmp_path / "10.0.0.5" / "report"
    rep.mkdir(parents=True)
    (rep / "index.html").write_text("<html></html>", encoding="utf-8")
    (rep / "summary.json").write_text(json.dumps({
        "target": "10.0.0.5", "generated": "2026-12-09T11:00:00", "complete": True,
        "services": [{"proto": "tcp", "port": 21, "service": "ftp", "product": "vsftpd", "version": "3.0.3"},
                     {"proto": "tcp", "port": 80, "service": "http", "product": "Apache", "version": ""}],
        "findings": [
            {"severity": "info", "source": "tcp_80_curl-robots", "description": "robots.txt Disallow entry",
             "text": "Disallow: /secret"},
            {"severity": "high", "source": "tcp_21_nmap-ftp", "description": "Anonymous FTP login allowed",
             "text": "Anonymous FTP login allowed\x1b[31m"}]}), encoding="utf-8")
    return tmp_path


def test_results_commands_read_the_workspace(con, capsys, tmp_path):
    say(con, capsys, "set output " + shlex.quote(str(make_workspace(tmp_path))))
    _, out = say(con, capsys, "hosts")
    assert "10.0.0.5" in out and "Complete" in out
    _, out = say(con, capsys, "services")
    assert "21/tcp" in out and "vsftpd 3.0.3" in out
    _, out = say(con, capsys, "services 10.9.9.9")
    assert "No results for" in out


def test_findings_are_ranked_filtered_and_sanitised(con, capsys, tmp_path):
    say(con, capsys, "set output " + shlex.quote(str(make_workspace(tmp_path))))
    _, out = say(con, capsys, "findings")
    assert out.index("Anonymous FTP login allowed") < out.index("robots.txt Disallow entry")
    assert "\x1b" not in out
    _, out = say(con, capsys, "findings high")
    assert "Anonymous FTP" in out and "robots.txt" not in out
    _, out = say(con, capsys, "findings 10.0.0.5 medium")
    assert "No findings with severity medium" in out
    assert "21/tcp nmap-ftp" in say(con, capsys, "findings")[1]


def test_report_and_empty_workspace(con, capsys, tmp_path):
    say(con, capsys, "set output " + shlex.quote(str(tmp_path / "empty")))
    assert "No results" in say(con, capsys, "hosts")[1]
    say(con, capsys, "set output " + shlex.quote(str(make_workspace(tmp_path))))
    _, out = say(con, capsys, "report 10.0.0.5")
    assert "index.html" in out and "file://" in out


def test_corrupt_or_hostile_summary_is_skipped(con, capsys, tmp_path):
    bad = tmp_path / "bad" / "report"
    bad.mkdir(parents=True)
    (bad / "summary.json").write_text("{not json", encoding="utf-8")
    say(con, capsys, "set output " + shlex.quote(str(tmp_path)))
    assert "No results" in say(con, capsys, "hosts")[1]


def test_verify_goes_through_the_cli(con, capsys, tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(cli, "main", lambda argv: calls.append(argv) or 0)
    say(con, capsys, "set output " + shlex.quote(str(make_workspace(tmp_path))))
    say(con, capsys, "verify 10.0.0.5")
    assert calls and calls[0][0] == "--verify" and calls[0][1].endswith("10.0.0.5")
