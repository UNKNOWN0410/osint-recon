"""Tests for v2.2: scan diff, migration, source attribution, evidence rules, machine output."""

import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.evidence import host_evidence, takeover_evidence, url_evidence
from core.subdomain_enum import SubdomainEnumerator
from database.handler import DatabaseHandler
from utils.config import load_config

V21_SCHEMA = """
CREATE TABLE subdomains (id INTEGER PRIMARY KEY AUTOINCREMENT, target_domain TEXT NOT NULL,
  subdomain TEXT NOT NULL, resolved_ips TEXT DEFAULT '', first_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
  UNIQUE (target_domain, subdomain));
CREATE TABLE archived_urls (id INTEGER PRIMARY KEY AUTOINCREMENT, target_domain TEXT NOT NULL,
  url TEXT NOT NULL, interesting INTEGER DEFAULT 0, first_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
  UNIQUE (target_domain, url));
INSERT INTO subdomains (target_domain, subdomain) VALUES ('x.com', 'old.x.com');
"""


def types(findings):
    return [f["finding_type"] for f in findings]


# ---- diff + migration ----------------------------------------------------- #
def test_diff_reports_only_new_items(tmp_path):
    db = DatabaseHandler(str(tmp_path / "t.db"))
    s1, had = db.start_scan("x.com")
    assert had is False
    db.save_subdomain("x.com", "a.x.com", "", sources="crtsh", scan_id=s1)
    db.save_archived_url("x.com", "https://x.com/1", scan_id=s1)

    s2, had = db.start_scan("x.com")
    assert had is True
    db.save_subdomain("x.com", "a.x.com", "", sources="certspotter", scan_id=s2)  # seen before
    db.save_subdomain("x.com", "b.x.com", "", sources="hackertarget", scan_id=s2)
    new = db.get_new_items("x.com", s2)
    assert [r["subdomain"] for r in new["subdomains"]] == ["b.x.com"]
    assert new["urls"] == []
    # second source merged, first_scan_id kept
    a = next(r for r in db.get_subdomains("x.com") if r["subdomain"] == "a.x.com")
    assert a["sources"] == "certspotter,crtsh" and a["first_scan_id"] == s1


def test_v21_database_is_migrated_in_place(tmp_path):
    path = tmp_path / "old.db"
    conn = sqlite3.connect(path)
    conn.executescript(V21_SCHEMA)
    conn.close()
    db = DatabaseHandler(str(path))
    rows = db.get_subdomains("x.com")
    assert rows[0]["subdomain"] == "old.x.com" and "sources" in rows[0]
    _, had = db.start_scan("x.com")
    assert had is True  # pre-upgrade rows count as a baseline


# ---- sources -------------------------------------------------------------- #
def _resp(status=200, json_body=None, text=""):
    r = MagicMock(status_code=status, text=text)
    r.json.return_value = json_body
    return r


def test_certspotter_parsing_rejects_lookalikes():
    body = [{"id": "1", "dns_names": ["*.example.com", "api.example.com", "evilexample.com"]}]
    with patch("core.subdomain_enum.requests.get", return_value=_resp(json_body=body)):
        assert SubdomainEnumerator({}, None)._query_certspotter("example.com") == ["api.example.com"]


def test_hackertarget_parsing_and_plaintext_error():
    ok = _resp(text="example.com,1.1.1.1\nwww.example.com,2.2.2.2\n")
    with patch("core.subdomain_enum.requests.get", return_value=ok):
        assert SubdomainEnumerator({}, None)._query_hackertarget("example.com") == ["www.example.com"]
    err = _resp(text="API count exceeded - Increase Quota with Membership")
    with patch("core.subdomain_enum.requests.get", return_value=err):
        assert SubdomainEnumerator({}, None)._query_hackertarget("example.com") == []


def test_keyed_sources_skip_without_key():
    with patch("core.subdomain_enum.requests.get") as get:
        enum = SubdomainEnumerator({}, None)
        assert enum._query_otx("example.com") == [] and enum._query_virustotal("example.com") == []
        get.assert_not_called()


def test_collect_records_every_source():
    enum = SubdomainEnumerator({}, None)
    enum.sources = {"a": lambda d: ["x.example.com"], "b": lambda d: ["x.example.com", "y.example.com"]}
    assert enum.collect("example.com") == {"x.example.com": {"a", "b"}, "y.example.com": {"b"}}


# ---- evidence rules ------------------------------------------------------- #
def test_sensitive_extensions_match_path_only():
    for url in ("https://x.com/.env", "https://x.com/db.sql", "https://x.com/site.bak",
                "https://x.com/.git/config", "https://x.com/repo.git"):
        assert "sensitive_file" in types(url_evidence(url)), url
    for url in ("https://x.com/?x=.env", "https://x.com/x.envoy", "https://x.com/.github/a"):
        assert "sensitive_file" not in types(url_evidence(url)), url


def test_params_match_exact_names():
    f = url_evidence("https://x.com/go?redirect=https://evil.com")
    assert types(f) == ["redirect_param"] and f[0]["risk_level"] == "high"
    assert url_evidence("https://x.com/login?next=/home")[0]["risk_level"] == "low"
    assert types(url_evidence("https://x.com/dl?file=a.pdf")) == ["file_param"]
    assert types(url_evidence("https://x.com/dl?path=../../etc/passwd")) == ["file_param"]
    assert url_evidence("https://x.com/?curl=1&profile=2&page=3") == []
    assert url_evidence("https://x.com/?callback=jsonp_cb&download=1&read=true") == []


def test_one_finding_per_endpoint(tmp_path):
    from core.evidence import analyze_urls
    db = DatabaseHandler(str(tmp_path / "t.db"))
    analyze_urls(db, "x.com", ["https://x.com/go?url=https://a.com", "https://x.com/go?url=https://b.com",
                               "https://x.com/go?url=foo"])
    rows = db.get_findings(target_domain="x.com")
    assert len(rows) == 1 and rows[0]["risk_level"] == "high"


def test_host_labels_are_whole_words():
    assert types(host_evidence("staging-api.x.com", "x.com")) == ["dev_admin_host"]
    assert types(host_evidence("admin.eu.x.com", "x.com")) == ["dev_admin_host"]
    assert host_evidence("device.x.com", "x.com") == []
    assert host_evidence("contest.x.com", "x.com") == []


def test_takeover_needs_cname_nxdomain_and_known_service():
    s = MagicMock()
    s.get.return_value = _resp(json_body={"Status": 3, "Answer": [
        {"name": "blog.x.com", "type": 5, "data": "gone-bucket.s3.amazonaws.com."}]})
    f = takeover_evidence("blog.x.com", s)
    assert types(f) == ["takeover_candidate"] and f[0]["details"]["cname"] == "gone-bucket.s3.amazonaws.com"
    # resolves fine -> nothing
    s.get.return_value = _resp(json_body={"Status": 0, "Answer": [
        {"type": 5, "data": "x.github.io."}, {"type": 1, "data": "1.2.3.4"}]})
    assert takeover_evidence("www.x.com", s) == []
    # NXDOMAIN but CNAME to a service you can't claim -> nothing
    s.get.return_value = _resp(json_body={"Status": 3, "Answer": [{"type": 5, "data": "old.corp.net."}]})
    assert takeover_evidence("vpn.x.com", s) == []


# ---- config --------------------------------------------------------------- #
def test_env_keys_override_and_config_optional(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # no ./config.yaml here
    monkeypatch.setenv("VT_API_KEY", "vt123")
    monkeypatch.setenv("SERPER_API_KEY", "s456")
    cfg = load_config()
    assert cfg["api_keys"]["virustotal"] == "vt123" and cfg["search_api"]["api_key"] == "s456"
    assert cfg["search_api"]["rate_limit_delay"] == 1.0  # defaults kept


# ---- machine output ------------------------------------------------------- #
def _cli(tmp_path, *args):
    cfg = tmp_path / "c.yaml"
    cfg.write_text(f"database: {{path: '{(tmp_path / 'c.db').as_posix()}'}}\nlogging: {{log_to_file: false}}\n")
    return subprocess.run([sys.executable, str(ROOT / "cli.py"), "--config", str(cfg), *args],
                          capture_output=True, text=True, encoding="utf-8", cwd=tmp_path)


def test_txt_and_json_output_are_clean(tmp_path):
    _cli(tmp_path, "stats")  # create the DB
    db = DatabaseHandler(str(tmp_path / "c.db"))
    for i in range(600):  # more than the 500 table default
        db.save_subdomain("x.com", f"h{i}.x.com", sources="crtsh")
    txt = _cli(tmp_path, "subdomains", "x.com", "--txt").stdout.splitlines()
    assert len(txt) == 600 and all(line.endswith(".x.com") for line in txt)
    rows = json.loads(_cli(tmp_path, "subdomains", "x.com", "--json").stdout)
    assert rows[0]["sources"] == "crtsh"
    assert _cli(tmp_path, "subdomains", "x.com", "--json", "--txt").returncode != 0
