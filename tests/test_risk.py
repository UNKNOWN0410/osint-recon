"""Tests for the risk scoring engine."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.risk import score_finding


def test_env_file_scores_critical():
    result = score_finding("exposed_config", {"url": "https://x.com/.env"})
    assert result["score"] >= 85
    assert result["risk_level"] == "critical"
    assert "env file" in result["reasons"]


def test_plain_pdf_is_medium():
    result = score_finding("exposed_file", {"url": "https://x.com/report.pdf", "file_type": "pdf"})
    assert 40 <= result["score"] < 65
    assert result["risk_level"] in ("medium",)


def test_backup_sql_is_high():
    result = score_finding("backup_file", {"url": "https://x.com/db_backup.sql"})
    assert result["score"] >= 65
    assert result["risk_level"] in ("high", "critical")


def test_git_metadata_flag():
    result = score_finding("exposed_file", {"url": "https://x.com/.git/config"})
    assert result["risk_level"] in ("high", "critical")
    assert "git metadata" in result["reasons"]


def test_private_key_pattern():
    result = score_finding("exposed_config", {"url": "https://x.com/id_rsa"})
    assert result["risk_level"] == "critical"
    assert "private key/cloud" in result["reasons"]


def test_score_clamped_to_100():
    result = score_finding("exposed_config", {"url": "https://x.com/.env?key=secret&token=abc&password=x"})
    assert 0 <= result["score"] <= 100


def test_admin_panel_base():
    result = score_finding("admin_panel", {"url": "https://x.com/admin/login"})
    assert result["risk_level"] in ("high", "medium")
