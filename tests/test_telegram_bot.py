"""Telegram commands: passive scans only, input validated by the same Jobs rules."""

import sys
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from database.handler import DatabaseHandler  # noqa: E402
from web.jobs import JobError  # noqa: E402
from web.telegram_bot import handle  # noqa: E402


def test_scan_starts_passive_job(tmp_path):
    jobs = MagicMock()
    jobs.start.return_value = 7
    assert "Scan #7 started: x.com (dns)" in handle("/scan X.com dns", jobs, DatabaseHandler(str(tmp_path / "t.db")))
    jobs.start.assert_called_once_with("scan", "X.com", {"type": "dns"})


def test_scan_rejections_are_reported(tmp_path):
    jobs = MagicMock()
    jobs.start.side_effect = JobError("unknown scan type 'nuclei'")
    assert handle("/scan x.com nuclei", jobs, None).startswith("Not started")
    assert handle("/scan", jobs, None).startswith("Usage")


def test_findings_sorted_and_unknown_gets_help(tmp_path):
    db = DatabaseHandler(str(tmp_path / "t.db"))
    db.save_finding("x.com", "t", "m", "low one", {}, risk_level="low", risk_score=10, key="a")
    db.save_finding("x.com", "t", "m", "high one", {}, risk_level="high", risk_score=70, key="b")
    out = handle("/findings x.com", MagicMock(), db)
    assert out.index("high one") < out.index("low one")
    assert "/scan" in handle("hello", MagicMock(), db)
