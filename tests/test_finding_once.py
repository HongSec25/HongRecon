"""One problem, one finding. The MongoDB lines are from a real 4.4 server."""
from pathlib import Path
from types import SimpleNamespace

import hongrecon
from hongrecon.config import load
from hongrecon.models import Target
from hongrecon.scanner import Recon

CFG = load(Path(hongrecon.__file__).parent / "data" / "plugins.json")
MONGO = "MongoDB reachable without authentication"


def make(tmp_path):
    recon = Recon.__new__(Recon)
    recon.cfg, recon.opts = CFG, SimpleNamespace(triggers=False)
    return recon, Target("127.0.0.1", tmp_path)


def feed(check, *lines):
    for line in lines:
        check(line)


def test_mongodb_is_one_finding_across_lines_and_scans(tmp_path):
    recon, t = make(tmp_path)
    feed(recon.matcher(t, "tcp_ports_detail"),
         "27017/tcp open  mongodb MongoDB 4.4.30 4.4.30",
         "|       sizeOnDisk = 12288.0",
         "|       sizeOnDisk = 8192.0",
         "|_  totalSize = 28672.0")
    feed(recon.matcher(t, "tcp_27017_nmap-mongodb", ("tcp", 27017)), "|   totalSize = 28672.0")
    assert [d for _s, d, _x in t.findings] == [MONGO]


def test_same_problem_on_another_port_is_still_reported(tmp_path):
    recon, t = make(tmp_path)
    feed(recon.matcher(t, "detail"),
         "27017/tcp open mongodb", "|       sizeOnDisk = 1.0",
         "27018/tcp open mongodb", "|       sizeOnDisk = 2.0")
    assert len(t.findings) == 2


def test_distinct_items_are_all_kept(tmp_path):
    recon, t = make(tmp_path)
    check = recon.matcher(t, "tcp_445_smbmap", ("tcp", 445))
    feed(check, "share1   READ, WRITE", "share2   READ, WRITE")
    assert len(t.findings) == 2
