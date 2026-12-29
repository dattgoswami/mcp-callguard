"""`init` must always write a policy that this same install can read back."""

import importlib.util
import json
import sys

import pytest
import yaml

from mcp_callguard._json_profiles import JSON_PROFILES
from mcp_callguard.cli import PROFILES, main

NAMES = sorted(PROFILES)


@pytest.fixture
def workdir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.fixture
def no_pyyaml(monkeypatch):
    """Make pyyaml look uninstalled, both to `init` and to the policy loader."""
    real = importlib.util.find_spec
    monkeypatch.setattr(
        importlib.util, "find_spec",
        lambda name, *a: None if name == "yaml" else real(name, *a),
    )
    monkeypatch.setitem(sys.modules, "yaml", None)


def test_json_profiles_match_yaml_profiles():
    assert {k: yaml.safe_load(v) for k, v in PROFILES.items()} == JSON_PROFILES


@pytest.mark.parametrize("profile", NAMES)
def test_init_then_check_with_pyyaml(workdir, profile):
    assert main(["init", "--profile", profile]) == 0
    assert [p.name for p in workdir.iterdir()] == ["mcp-callguard.yaml"]
    assert main(["check", "--policy", "mcp-callguard.yaml"]) == 0


@pytest.mark.parametrize("profile", NAMES)
def test_init_then_check_without_pyyaml(workdir, no_pyyaml, profile):
    assert main(["init", "--profile", profile]) == 0
    assert [p.name for p in workdir.iterdir()] == ["mcp-callguard.json"]
    assert main(["check", "--policy", "mcp-callguard.json"]) == 0


def test_out_json_writes_json(workdir):
    assert main(["init", "--out", "p.json"]) == 0
    assert json.loads((workdir / "p.json").read_text())["mode"] == "enforce"


def test_explicit_yaml_without_pyyaml_warns(workdir, no_pyyaml, capsys):
    assert main(["init", "--out", "p.yaml"]) == 0
    assert "callguard-mcp[yaml]" in capsys.readouterr().err


def test_unknown_extension_is_refused(workdir):
    assert main(["init", "--out", "p.toml"]) == 1
    assert not (workdir / "p.toml").exists()
