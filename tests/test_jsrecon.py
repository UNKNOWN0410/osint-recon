"""JS recon. juice-index.html / juice-main-excerpt.js are real Juice Shop output (2026-12-12);
secret test values are the vendors' documented example keys, not live credentials."""

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import jsrecon  # noqa: E402
from database.handler import DatabaseHandler  # noqa: E402

FIX = Path(__file__).parent / "fixtures"
INDEX = (FIX / "juice-index.html").read_text(encoding="utf-8")
MAIN = (FIX / "juice-main-excerpt.js").read_text(encoding="utf-8")


def test_endpoints_from_real_juice_shop_bundle():
    eps = jsrecon.endpoints(MAIN)
    for e in ("/api/Users", "/api/Products", "/rest/admin", "/rest/2fa/verify", "/rest/basket/{t}/checkout"):
        assert any(x.endswith(e) or x == e for x in eps), e
    assert any("/rest/products/search?q={t}" in x for x in eps)
    assert not any(jsrecon.STATIC.search(x) for x in eps)


def test_endpoint_filters():
    js = '''a="/assets/logo.png"; b="/"; c="/api/v2/users"; d='//cdn.x.com/lib.js'; e=`${base}/internal/debug`; f="text/html"'''
    eps = jsrecon.endpoints(js)
    assert "/api/v2/users" in eps and "{base}/internal/debug" not in eps  # placeholder before / is fine either way
    assert any(x.endswith("/internal/debug") for x in eps)
    assert not any("logo.png" in x or x == "/" or "cdn.x.com" in x for x in eps)


def test_secret_patterns_and_masking():
    js = '''
      const aws = "AKIAIOSFODNN7EXAMPLE";
      var gh = "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB";
      cfg = {"api_key": "your_api_key_here_ok", client_secret: "x9F3kQ2mZ8vL1pR7tW4yB6nH0cJ5"};
      // -----BEGIN RSA PRIVATE KEY-----
    '''
    found = {s["name"]: s for s in jsrecon.secrets(js)}
    assert set(found) == {"AWS access key ID", "GitHub token", "Generic secret assignment", "Private key"}
    assert found["AWS access key ID"]["value"] == "AKIAIOSFODNN7EXAMPLE"  # whole key, not a regex group
    assert found["Generic secret assignment"]["value"].startswith("x9F3")  # low-entropy placeholder skipped
    assert jsrecon.mask("AKIAIOSFODNN7EXAMPLE") == "AKIA…MPLE (20 chars)"
    assert jsrecon.secrets(MAIN) == []  # nothing in the real bundle excerpt


def test_scope_skips_third_party_scripts():
    assert jsrecon.in_scope("http://127.0.0.1:3000/main.js", "127.0.0.1", "juice.lab")
    assert jsrecon.in_scope("https://static.x.com/a.js", "www.x.com", "x.com")
    assert not jsrecon.in_scope("https://cdnjs.cloudflare.com/a.js", "www.x.com", "x.com")
    assert not jsrecon.in_scope("https://evilx.com/a.js", "www.x.com", "x.com")


def test_run_end_to_end_with_juice_shop_pages(tmp_path):
    db = DatabaseHandler(str(tmp_path / "j.db"))
    db.save_live_host("juice.lab", {"url": "http://127.0.0.1:3000", "host": "127.0.0.1:3000"})
    page = INDEX.replace("</body>", '<script src="https://cdn.example.net/x.js"></script></body>')
    bodies = {"http://127.0.0.1:3000": page, "http://127.0.0.1:3000/main.js": MAIN + '\nk="AKIAIOSFODNN7EXAMPLE"',
              "http://127.0.0.1:3000/polyfills.js": "", "http://127.0.0.1:3000/scripts.js": ""}
    fetched = []

    def get(self, url):
        fetched.append(url)
        return bodies.get(url)

    with patch.object(jsrecon.Fetcher, "get", get):
        found = jsrecon.run(db, "juice.lab", {"rate_limit": 1000}, session=MagicMock())
        jsrecon.run(db, "juice.lab", {"rate_limit": 1000}, session=MagicMock())  # re-run dedupes
    assert "https://cdn.example.net/x.js" not in fetched and "http://127.0.0.1:3000/main.js" in fetched
    kinds = {f["finding_type"]: f for f in found}
    ep = kinds["js_endpoints"]
    assert "/rest/admin" in ep["details"]["interesting"] and ep["risk_level"] == "low"
    assert "1 third-party script(s) not fetched" in ep["details"]["evidence"]
    sec = kinds["js_secret"]
    assert sec["details"]["match"] == "AKIA…MPLE (20 chars)" and sec["risk_level"] == "high"
    rows = db.get_findings("juice.lab")
    assert len(rows) == 2 and "AKIAIOSFODNN7EXAMPLE" not in str(db.get_finding_with_details(rows[0]["id"]))
    assert all("AKIAIOSFODNN7EXAMPLE" not in str(db.get_finding_with_details(r["id"])) for r in rows)


def test_fetcher_caps_size_and_handles_errors():
    raw = MagicMock()
    raw.read.return_value = b"x" * 11
    r = MagicMock(status_code=200, raw=raw, encoding="utf-8")
    r.__enter__ = lambda s: r
    r.__exit__ = lambda *a: False
    s = MagicMock()
    s.get.return_value = r
    assert jsrecon.Fetcher(s, 1000, 10).get("http://a") == "x" * 10
    s.get.side_effect = jsrecon.requests.ConnectionError("down")
    assert jsrecon.Fetcher(s, 1000, 10).get("http://a") is None
