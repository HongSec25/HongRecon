import asyncio

import pytest

from hongrecon.targets import TargetError, _expand_one, parse_nets, prepare


def run(specs, **kw):
    args = dict(max_hosts=256, allow_public=False, scope=[], exclude=[])
    args.update(kw)
    return asyncio.run(prepare(specs, **args))


def test_single_ip():
    assert _expand_one("10.0.0.5", 256) == ["10.0.0.5"]


def test_cidr_excludes_network_and_broadcast():
    assert len(_expand_one("10.0.0.0/30", 256)) == 2


def test_hostname_lowercased():
    assert _expand_one("Example.COM", 256) == ["example.com"]


def test_cidr_too_large():
    with pytest.raises(TargetError):
        _expand_one("10.0.0.0/16", 256)


@pytest.mark.parametrize("bad", ["-iL", "-", "10.0.0", "999.1.1.1", "a b", "::1", "host_name"])
def test_invalid_targets_rejected(bad):
    with pytest.raises(TargetError):
        _expand_one(bad, 256)


def test_private_ip_allowed():
    assert run(["10.1.1.1"]) == ["10.1.1.1"]


def test_public_ip_refused_by_default():
    with pytest.raises(TargetError):
        run(["8.8.8.8"])


def test_public_ip_allowed_with_flag():
    assert run(["8.8.8.8"], allow_public=True) == ["8.8.8.8"]


def test_multicast_refused():
    with pytest.raises(TargetError):
        run(["224.0.0.1"])


def test_scope_allowlist():
    scope = parse_nets(["10.0.0.0/24"], "--scope")
    assert run(["10.0.0.9"], scope=scope) == ["10.0.0.9"]
    with pytest.raises(TargetError):
        run(["10.0.1.9"], scope=scope)


def test_exclude_skips_host():
    exclude = parse_nets(["10.0.0.2"], "--exclude")
    assert run(["10.0.0.1", "10.0.0.2"], exclude=exclude) == ["10.0.0.1"]


def test_comments_and_blank_lines_ignored():
    assert run(["# comment", "", "10.0.0.1  # trailing"]) == ["10.0.0.1"]
