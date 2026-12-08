"""Regression tests for bugs fixed in v2.1."""

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.risk import score_finding
from core.subdomain_enum import SubdomainEnumerator
from intelligence.report import correlate, generate_markdown_report


def test_correlate_handles_many_urls_without_crashing():
    # used to raise TypeError: sorted() on dicts
    urls = [{"url": "https://a.x.com/2"}, {"url": "https://a.x.com/1"}]
    out = correlate("x.com", [], [{"subdomain": "a.x.com"}], urls)
    assert [u["url"] for u in out["subdomains_in_urls"]] == ["https://a.x.com/1", "https://a.x.com/2"]


def test_correlate_matches_hostname_not_substring():
    urls = [{"url": "https://data.x.com/"}, {"url": "https://a.x.com/"}]
    out = correlate("x.com", [], [{"subdomain": "a.x.com"}], urls)
    assert [u["url"] for u in out["subdomains_in_urls"]] == ["https://a.x.com/"]


def test_crtsh_rejects_lookalike_domains():
    resp = MagicMock(status_code=200)
    resp.json.return_value = [{"name_value": "*.Example.com\nwww.example.com\nevilexample.com\nexample.com"}]
    with patch("core.subdomain_enum.requests.get", return_value=resp):
        subs = SubdomainEnumerator({}, db=None)._query_crtsh("example.com")
    assert subs == ["www.example.com"]


def test_bruteforce_uses_wordlist(tmp_path):
    wl = tmp_path / "words.txt"
    wl.write_text("www\nnope\nwww\n")
    enum = SubdomainEnumerator({"wordlist": str(wl)}, db=None)
    with patch.object(enum, "_resolve", side_effect=lambda h: ["1.2.3.4"] if h.startswith("www.") else []):
        assert enum._bruteforce("example.com") == ["www.example.com"]


def test_stale_keyword_needs_word_edges():
    assert "stale/dev asset" in score_finding("archived_url", {"url": "https://x.com/db_backup.sql"})["reasons"]
    for url in ("https://x.com/device", "https://x.com/golden", "https://x.com/contest"):
        assert "stale/dev asset" not in score_finding("archived_url", {"url": url})["reasons"]


def test_report_writes_utf8(tmp_path):
    path = generate_markdown_report("x.com", [], [{"subdomain": "a.x.com"}], [], str(tmp_path))
    assert "—" in Path(path).read_text(encoding="utf-8")


def test_dork_full_scan_does_not_shadow_methods():
    # config flags used to overwrite search_backups()/search_admin_panels() with bools
    from core.google_dorks import GoogleDorks
    dorks = GoogleDorks({}, db=None)
    with patch.object(dorks, "_execute_search", return_value=[]):
        assert set(dorks.full_scan("x.com")) == {"files", "configs", "backups", "admin_panels"}
