"""Tests for the database handler."""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from database.handler import DatabaseHandler


def make_db():
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp.close()
    return DatabaseHandler(tmp.name), tmp.name


def test_save_and_get_finding():
    db, path = make_db()
    try:
        fid = db.save_finding("example.com", "exposed_file", "core.google_dorks",
                              "Found exposed PDF", {"url": "https://example.com/a.pdf"},
                              risk_level="medium", risk_score=40, key="exposed_file:https://example.com/a.pdf")
        assert fid is not None
        findings = db.get_findings(target_domain="example.com")
        assert len(findings) == 1
        assert findings[0]["risk_score"] == 40
        details = db.get_finding_details(fid)
        assert details["url"] == "https://example.com/a.pdf"
    finally:
        db._get_connection().close()
        import os
        os.unlink(path)


def test_dedupe_by_key():
    db, path = make_db()
    try:
        kwargs = dict(target_domain="example.com", finding_type="exposed_file",
                      source_module="core.google_dorks", summary="dup",
                      details={"url": "https://example.com/x"}, key="k1")
        first = db.save_finding(**kwargs)
        second = db.save_finding(**kwargs)
        assert first == second
        assert len(db.get_findings(target_domain="example.com")) == 1
    finally:
        db._get_connection().close()
        import os
        os.unlink(path)


def test_subdomain_dedupe():
    db, path = make_db()
    try:
        db.save_subdomain("example.com", "api.example.com", "1.2.3.4")
        db.save_subdomain("example.com", "api.example.com", "1.2.3.4")
        subs = db.get_subdomains("example.com")
        assert len(subs) == 1
        assert subs[0]["resolved_ips"] == "1.2.3.4"
    finally:
        db._get_connection().close()
        import os
        os.unlink(path)


def test_archived_url_interesting_filter():
    db, path = make_db()
    try:
        db.save_archived_url("example.com", "https://example.com/admin", interesting=True)
        db.save_archived_url("example.com", "https://example.com/home", interesting=False)
        interesting = db.get_archived_urls("example.com", interesting_only=True)
        assert len(interesting) == 1
        assert "admin" in interesting[0]["url"]
    finally:
        db._get_connection().close()
        import os
        os.unlink(path)


def test_stats():
    db, path = make_db()
    try:
        db.save_finding("example.com", "exposed_file", "m", "s", {"url": "u"}, risk_level="medium", risk_score=40, key="a")
        db.save_finding("example.com", "exposed_config", "m", "s", {"url": "v"}, risk_level="critical", risk_score=90, key="b")
        db.save_subdomain("example.com", "www.example.com")
        stats = db.get_stats(target_domain="example.com")
        assert stats["total"] == 2
        assert stats["by_risk"]["critical"] == 1
        assert stats["subdomains"] == 1
    finally:
        db._get_connection().close()
        import os
        os.unlink(path)


def test_rerun_refreshes_score_but_keeps_id(tmp_path):
    # a scoring change (e.g. /ftp became sensitive) must reach findings already stored
    db = DatabaseHandler(str(tmp_path / "r.db"))
    kw = dict(target_domain="x.com", finding_type="ffuf", source_module="core.active", key="ffuf::u")
    first = db.save_finding(summary="/ftp reachable", details={"url": "u", "length": 1},
                            risk_level="low", risk_score=25, **kw)
    second = db.save_finding(summary="/ftp reachable (sensitive path)", details={"url": "u", "length": 2},
                             risk_level="high", risk_score=75, **kw)
    rows = db.get_findings(target_domain="x.com")
    assert first == second and len(rows) == 1
    assert rows[0]["risk_score"] == 75 and rows[0]["risk_level"] == "high"
    assert "sensitive" in rows[0]["summary"]
