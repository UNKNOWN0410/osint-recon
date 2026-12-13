"""Configuration loading with graceful errors."""

from __future__ import annotations

import os
import sys
from typing import Any, Dict, Optional

import yaml

DEFAULTS: Dict[str, Any] = {
    "search_api": {"provider": "serper", "api_key": "", "rate_limit_delay": 1.0, "max_results_per_query": 10},
    "database": {"path": "osint_recon.db"},
    "logging": {"level": "INFO", "log_to_file": True, "log_file": "osint_recon.log"},
    "modules": {
        "google_dorks": {"enabled": True, "file_types": ["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx"],
                          "search_configs": True, "search_backups": True, "search_admin_panels": True},
        "subdomain_enum": {"enabled": True, "crt_sh_timeout": 40, "resolve_dns": True, "wordlist": "",
                           "takeover_check": True},
        "wayback": {"enabled": True, "max_urls": 5000, "collapse": True},
        "dnsintel": {"enabled": True},
        "lookalike": {"max_candidates": 400, "workers": 16, "rdap_lookups": 15},
        "ports": {"enabled": True, "max_ips": 256, "max_cves": 15, "workers": 8, "kev_cache": "~/.cache/osint-recon/kev.json"},
    },
    "api_keys": {"virustotal": "", "otx": ""},
    # active stage (httpx / nuclei): only ever run against targets you are authorized to test
    "active": {"httpx_bin": "httpx-toolkit", "nuclei_bin": "nuclei", "rate_limit": 10, "concurrency": 5,
               "headers": [], "templates": [], "severity": "low,medium,high,critical",
               "exclude_tags": "dos,fuzz,intrusive", "exclude": {}, "timeout": 3600},
    "telegram": {"bot_token": "", "chat_id": ""},
    "risk_scoring": {"enabled": True},
    "reporting": {"output_dir": "reports"},
}

# environment variables win over the config file, so keys never have to live on disk
ENV_KEYS = {
    "SERPER_API_KEY": ("search_api", "api_key"),
    "VT_API_KEY": ("api_keys", "virustotal"),
    "OTX_API_KEY": ("api_keys", "otx"),
    "TELEGRAM_BOT_TOKEN": ("telegram", "bot_token"),
    "TELEGRAM_CHAT_ID": ("telegram", "chat_id"),
}

DEFAULT_PATH = "config.yaml"


def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    """Recursively merge override into base (override wins)."""
    out = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def load_config(path: Optional[str] = None) -> Dict[str, Any]:
    """Load config from YAML, merged over defaults, then apply env-var API keys.

    With no path, ./config.yaml is used if present, otherwise defaults + env only
    (so a pipx-installed tool works from any directory). An explicit path that is
    missing or invalid raises SystemExit with a helpful message.
    """
    user_cfg: Dict[str, Any] = {}
    if path is not None or os.path.exists(DEFAULT_PATH):
        path = path or DEFAULT_PATH
        if not os.path.exists(path):
            print(
                f"[ERROR] Config file '{path}' not found.\n"
                "  Copy the template and add your settings:\n"
                "    cp config.yaml.example config.yaml\n"
                "  Or skip the file and set SERPER_API_KEY / VT_API_KEY / OTX_API_KEY.",
                file=sys.stderr,
            )
            sys.exit(1)
        try:
            with open(path, "r", encoding="utf-8") as f:
                user_cfg = yaml.safe_load(f) or {}
        except yaml.YAMLError as e:
            print(f"[ERROR] Invalid YAML in '{path}': {e}", file=sys.stderr)
            sys.exit(1)
        if not isinstance(user_cfg, dict):
            print(f"[ERROR] Config '{path}' must be a mapping.", file=sys.stderr)
            sys.exit(1)

    cfg = _deep_merge(DEFAULTS, user_cfg)
    for env, (section, key) in ENV_KEYS.items():
        if os.environ.get(env):
            cfg[section] = {**cfg.get(section, {}), key: os.environ[env]}
    return cfg
