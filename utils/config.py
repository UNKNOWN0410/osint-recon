"""Configuration loading with graceful errors."""

from __future__ import annotations

import os
import sys
from typing import Any, Dict

import yaml

DEFAULTS: Dict[str, Any] = {
    "search_api": {"provider": "serper", "api_key": "", "rate_limit_delay": 1.0, "max_results_per_query": 10},
    "database": {"path": "osint_recon.db"},
    "logging": {"level": "INFO", "log_to_file": True, "log_file": "osint_recon.log"},
    "modules": {
        "google_dorks": {"enabled": True, "file_types": ["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx"],
                          "search_configs": True, "search_backups": True, "search_admin_panels": True},
        "subdomain_enum": {"enabled": True, "crt_sh_timeout": 40, "resolve_dns": True, "wordlist": ""},
        "wayback": {"enabled": True, "max_urls": 5000, "collapse": True},
    },
    "risk_scoring": {"enabled": True},
    "reporting": {"output_dir": "reports"},
}


def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    """Recursively merge override into base (override wins)."""
    out = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def load_config(path: str = "config.yaml") -> Dict[str, Any]:
    """Load config from YAML, merging over defaults.

    Raises SystemExit with a helpful message if the file is missing or invalid.
    """
    if not os.path.exists(path):
        print(
            f"[ERROR] Config file '{path}' not found.\n"
            "  Copy the template and add your settings:\n"
            "    cp config.yaml.example config.yaml\n"
            "  Then add your Serper.dev API key (https://serper.dev).",
            file=sys.stderr,
        )
        sys.exit(1)

    try:
        with open(path, "r") as f:
            user_cfg = yaml.safe_load(f) or {}
    except yaml.YAMLError as e:
        print(f"[ERROR] Invalid YAML in '{path}': {e}", file=sys.stderr)
        sys.exit(1)

    if not isinstance(user_cfg, dict):
        print(f"[ERROR] Config '{path}' must be a mapping.", file=sys.stderr)
        sys.exit(1)

    return _deep_merge(DEFAULTS, user_cfg)
