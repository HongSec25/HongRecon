import json
import os
from pathlib import Path

import pytest

import hongrecon
from hongrecon.config import ConfigError, load, validate_option_value

SHIPPED = Path(hongrecon.__file__).parent / "data" / "plugins.json"


def write(tmp_path, data, name="p.json"):
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def one(**kw):
    plugin = {"name": "x", "services": ["^http$"], "command": "curl {address}"}
    plugin.update(kw)
    return {"plugins": [plugin]}


def test_shipped_config_is_valid():
    cfg = load(SHIPPED)
    assert cfg.plugins and cfg.patterns


def test_minimal_plugin_ok(tmp_path):
    cfg = load(write(tmp_path, one()))
    assert cfg.plugins[0].tokens == ("curl", "{address}")


@pytest.mark.parametrize("command", ["curl {evil}", "curl {address.__class__}", "curl {address:>5}",
                                     "curl {address!r}", "curl {"])
def test_bad_templates_rejected(tmp_path, command):
    with pytest.raises(ConfigError):
        load(write(tmp_path, one(command=command)))


def test_unknown_key_rejected(tmp_path):
    with pytest.raises(ConfigError):
        load(write(tmp_path, one(surprise=True)))


@pytest.mark.parametrize("name", ["../x", "A", "", "a b"])
def test_bad_plugin_name_rejected(tmp_path, name):
    with pytest.raises(ConfigError):
        load(write(tmp_path, one(name=name)))


def test_plugin_that_never_matches_rejected(tmp_path):
    data = one()
    del data["plugins"][0]["services"]
    with pytest.raises(ConfigError):
        load(write(tmp_path, data))


def test_shell_plugin_needs_flag(tmp_path):
    path = write(tmp_path, one(shell=True, command="echo {address} | cat"))
    with pytest.raises(ConfigError):
        load(path)
    assert load(path, allow_shell=True).plugins[0].shell


def test_option_placeholder_requires_option(tmp_path):
    with pytest.raises(ConfigError):
        load(write(tmp_path, one(command="curl {opt_p}")))
    data = one(command="curl {opt_p}", options={"p": {"type": "str", "default": "a"}})
    assert load(write(tmp_path, data, "ok.json")).plugins[0].options[0].name == "p"


def test_requires_must_name_own_option(tmp_path):
    with pytest.raises(ConfigError):
        load(write(tmp_path, one(requires=["nope"])))


def test_option_default_cannot_start_with_dash(tmp_path):
    data = one(options={"p": {"type": "str", "default": "-x"}})
    with pytest.raises(ConfigError):
        load(write(tmp_path, data))


def test_bad_regex_rejected(tmp_path):
    with pytest.raises(ConfigError):
        load(write(tmp_path, one(services=["("])))


def test_later_layer_overrides_plugin_by_name(tmp_path):
    base = write(tmp_path, one(command="curl {address}"), "base.json")
    extra = write(tmp_path, one(command="wget {address}"), "extra.json")
    cfg = load(base, extra_files=[extra])
    assert len(cfg.plugins) == 1 and cfg.plugins[0].tokens[0] == "wget"


def test_duplicate_name_in_one_file_rejected(tmp_path):
    data = {"plugins": one()["plugins"] * 2}
    with pytest.raises(ConfigError):
        load(write(tmp_path, data))


@pytest.mark.skipif(not hasattr(os, "chmod") or os.name != "posix", reason="posix only")
def test_world_writable_config_refused(tmp_path):
    base = write(tmp_path, one())
    extra = tmp_path / "extra.json"
    extra.write_text(json.dumps(one()), encoding="utf-8")
    os.chmod(extra, 0o666)
    with pytest.raises(ConfigError):          # extra/user configs are always strict
        load(base, extra_files=[extra])


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="non-root posix only")
def test_base_config_world_writable_ok_for_owner(tmp_path):
    base = write(tmp_path, one())
    os.chmod(base, 0o666)                      # e.g. CI runner install dir
    load(base)


def test_pattern_severity_validated(tmp_path):
    good = {"plugins": one()["plugins"], "patterns": [{"description": "d", "regex": "x", "severity": "high"}]}
    assert load(write(tmp_path, good)).patterns[0].severity == "high"
    default = {"plugins": one()["plugins"], "patterns": [{"description": "d", "regex": "x"}]}
    assert load(write(tmp_path, default, "d.json")).patterns[0].severity == "info"
    bad = {"plugins": one()["plugins"], "patterns": [{"description": "d", "regex": "x", "severity": "critical"}]}
    with pytest.raises(ConfigError):
        load(write(tmp_path, bad, "b.json"))


def test_option_value_rules():
    assert validate_option_value("php,txt") is None
    assert validate_option_value("-x") is not None
    assert validate_option_value("a\x1bb") is not None
    assert validate_option_value("a" * 501) is not None
