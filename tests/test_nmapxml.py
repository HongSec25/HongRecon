from hongrecon.nmapxml import clean, parse

SAMPLE = """<?xml version="1.0"?>
<nmaprun><host><ports>
  <port protocol="tcp" portid="80"><state state="open"/>
    <service name="HTTP" product="Apache; rm -rf" version="2.4 `id`" tunnel="ssl"/></port>
  <port protocol="tcp" portid="81"><state state="closed"/></port>
  <port protocol="udp" portid="161"><state state="open|filtered"/></port>
  <port protocol="tcp" portid="99999"><state state="open"/></port>
  <port protocol="tcp" portid="22"><state state="open"/>
    <service name="ssh" product="-evil" version=""/></port>
</ports></host></nmaprun>
"""


def write(tmp_path, text):
    path = tmp_path / "scan.xml"
    path.write_text(text, encoding="utf-8")
    return path


def test_only_open_valid_ports(tmp_path):
    ports = parse(write(tmp_path, SAMPLE), "tcp")
    assert sorted(p["port"] for p in ports) == [22, 80]


def test_filtered_udp_only_when_allowed(tmp_path):
    path = write(tmp_path, SAMPLE)
    assert 161 not in [p["port"] for p in parse(path, "udp")]
    assert 161 in [p["port"] for p in parse(path, "udp", allow_filtered=True)]


def test_service_fields_are_sanitised(tmp_path):
    by_port = {p["port"]: p for p in parse(write(tmp_path, SAMPLE), "tcp")}
    http = by_port[80]
    assert http["name"] == "http" and http["tunnel"] == "ssl"
    assert ";" not in http["product"] and "`" not in http["version"]
    assert not by_port[22]["product"].startswith("-")


def test_broken_xml_returns_empty(tmp_path):
    assert parse(write(tmp_path, "<nmaprun><host>"), "tcp") == []
    assert parse(tmp_path / "missing.xml", "tcp") == []


def test_clean_limits_length_and_charset():
    assert clean("a" * 500) == "a" * 80
    assert clean("--evil $x;rm") == "evil xrm"
