"""Tests for config loading."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from utils.config import DEFAULTS, _deep_merge, load_config


def test_deep_merge_partial_override():
    base = {"a": {"b": 1, "c": 2}, "d": 3}
    override = {"a": {"c": 9}}
    merged = _deep_merge(base, override)
    assert merged["a"]["b"] == 1
    assert merged["a"]["c"] == 9
    assert merged["d"] == 3


def test_defaults_contain_core_keys():
    assert "search_api" in DEFAULTS
    assert "api_key" in DEFAULTS["search_api"]
    assert DEFAULTS["modules"]["subdomain_enum"]["crt_sh_timeout"] == 40


def test_load_config_missing_file_exits(capsys):
    import pytest
    with pytest.raises(SystemExit) as e:
        load_config("/nonexistent/config.yaml")
    assert e.value.code == 1
    assert "not found" in capsys.readouterr().err
