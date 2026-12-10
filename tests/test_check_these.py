"""The "check these" list: commands that failed, never finished or returned nothing."""
import json
from pathlib import Path
from types import SimpleNamespace

import hongrecon
from hongrecon.config import load
from hongrecon.models import Target
from hongrecon.report import command_problems, write_reports
from hongrecon.runner import Result
from hongrecon.scanner import Recon

CFG = load(Path(hongrecon.__file__).parent / "data" / "plugins.json")


def add(t, name, status="ok", output="", rc=0, cmd="tool"):
    t.results.append(Result(name, rc, 1.0, cmd, status))
    (t.scandir / f"{name}.txt").write_text(f"# {cmd}\n\n{output}", encoding="utf-8")


def make(tmp_path):
    t = Target("10.0.0.1", tmp_path)
    add(t, "good", output="Apache 2.4\n")
    add(t, "silent")
    add(t, "wrote-a-file")
    (t.scandir / "wrote-a-file_results.log").write_text("/admin\n", encoding="utf-8")
    add(t, "nse-empty", output="80/tcp open http\n", cmd="nmap -p80 --script=+http-title 10.0.0.1")
    add(t, "nse-good", output="|_http-title: Home\n", cmd="nmap -p80 --script=+http-title 10.0.0.1")
    add(t, "broken", status="failed", rc=2, output="starting\nunknown option --nope\n")
    add(t, "slow", status="timeout", rc=None)
    return t


def test_only_real_problems_are_listed_failures_first(tmp_path):
    rows = command_problems(make(tmp_path))
    assert rows == [("broken", "failed (exit 2)", "unknown option --nope"),
                    ("slow", "timed out", ""),
                    ("silent", "no output", ""),
                    ("nse-empty", "no script results", "")]


def test_list_appears_in_reports_and_terminal(tmp_path, capsys):
    t = make(tmp_path)
    add(t, "hostile", status="failed", rc=1, output="<script>alert(1)</script>\x1b[31m\n")
    write_reports(t)
    assert "Check these" in (t.reportdir / "summary.md").read_text(encoding="utf-8")
    page = (t.reportdir / "index.html").read_text(encoding="utf-8")
    assert "Check these" in page and "<script>alert(1)" not in page
    data = json.loads((t.reportdir / "summary.json").read_text(encoding="utf-8"))
    assert data["check_these"][0]["name"] == "broken"

    recon = Recon.__new__(Recon)
    recon.cfg, recon.runner = CFG, SimpleNamespace(missing=set())
    recon.print_summary([t])
    out = capsys.readouterr().out
    assert "CHECK THESE  5 command(s)" in out and "\x1b[31m\n" not in out
    assert "unknown option --nope" in out
