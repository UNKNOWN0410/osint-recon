"""Active stage (httpx / nuclei): parsing real fixtures and the scope guard rails. Offline."""

import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import active  # noqa: E402

FIX = ROOT / "tests" / "fixtures"


def test_parse_real_httpx_line():
    row = active.parse_httpx(json.loads((FIX / "httpx.jsonl").read_text().splitlines()[0]))
    assert row["url"] == "http://127.0.0.1:3000" and row["status_code"] == 200
    assert row["title"] == "OWASP Juice Shop"


def test_parse_real_nuclei_line():
    f = active.parse_nuclei(json.loads((FIX / "nuclei.jsonl").read_text().splitlines()[0]))
    assert f["risk_level"] == "medium" and f["details"]["template"] == "lab-juice-shop-detect"
    assert f["details"]["url"] == "http://127.0.0.1:3000/"


def test_private_addresses_are_dropped():
    def fake(host, _):
        return [(0, 0, 0, "", ({"pub.x.com": "93.184.216.34", "int.x.com": "10.0.0.5",
                                "cg.x.com": "100.64.1.1"}[host], 0))]
    with patch("core.active.socket.getaddrinfo", side_effect=fake):
        assert active.public_only(["pub.x.com", "int.x.com", "cg.x.com"]) == ["pub.x.com"]
        assert len(active.public_only(["int.x.com"], allow_private=True)) == 1


def test_exclude_patterns():
    assert active.excluded("Admin.x.com", ["admin.*"])
    assert not active.excluded("www.x.com", ["admin.*"])


def test_wrong_httpx_binary_rejected():
    out = MagicMock(stdout="Usage: httpx [OPTIONS] URL", stderr="")
    with patch("core.active.shutil.which", return_value="/usr/bin/httpx"), \
            patch("core.active.subprocess.run", return_value=out):
        with pytest.raises(active.ActiveError):
            active.find_tool("httpx")


def test_run_httpx_feeds_stdin_and_parses():
    line = (FIX / "httpx.jsonl").read_text()
    with patch("core.active.find_tool", return_value="httpx-toolkit"), \
            patch("core.active.subprocess.run", return_value=MagicMock(stdout="noise\n" + line)) as run:
        rows = active.run_httpx(["127.0.0.1:3000"], {"headers": ["X-Bug-Bounty: me"]})
    assert rows[0]["title"] == "OWASP Juice Shop"
    cmd = run.call_args[0][0]
    assert "-H" in cmd and run.call_args[1]["input"] == "127.0.0.1:3000\n"


# ---- monitor --------------------------------------------------------------- #
import logging  # noqa: E402
import subprocess  # noqa: E402

import requests  # noqa: E402

from core import monitor  # noqa: E402
from database.handler import DatabaseHandler  # noqa: E402


def test_watchlist_parsing():
    wl = monitor.parse_watchlist("# comment\nExample.com\n\ntarget.com active  # in scope\n")
    assert wl == [("example.com", False), ("target.com", True)]


def test_telegram_token_never_logged(caplog):
    cfg = {"telegram": {"bot_token": "123:SECRET", "chat_id": "42"}}
    err = requests.ConnectionError("HTTPSConnectionPool(host='api.telegram.org'): /bot123:SECRET/sendMessage")
    with patch("core.monitor.requests.post", side_effect=err), caplog.at_level(logging.WARNING):
        assert monitor.telegram_send(cfg, "hi") is False
    assert "SECRET" not in caplog.text and "<token>" in caplog.text


def test_telegram_message_truncated():
    cfg = {"telegram": {"bot_token": "t", "chat_id": "1"}}
    with patch("core.monitor.requests.post", return_value=MagicMock(status_code=200)) as post:
        monitor.telegram_send(cfg, "x" * 10_000)
    assert len(post.call_args[1]["data"]["text"]) <= 4096


def test_monitor_baseline_then_changes(tmp_path):
    db = DatabaseHandler(str(tmp_path / "m.db"))
    calls = []

    def fake_scan(domain):
        scan_id, had = db.start_scan(domain)
        db.save_subdomain(domain, "www." + domain, scan_id=scan_id)
        if had:  # second run finds a new host and a leaked .env
            db.save_subdomain(domain, "staging." + domain, scan_id=scan_id)
            db.save_archived_url(domain, f"https://{domain}/.env", scan_id=scan_id)
        calls.append(domain)
        return scan_id, had

    with patch("core.monitor.telegram_send", return_value=True):
        first = monitor.run({}, db, [("x.com", False)], fake_scan)
        second = monitor.run({}, db, [("x.com", False)], fake_scan)
        third = monitor.run({}, db, [("x.com", False)], fake_scan)
    assert "baseline" in first[0]
    assert "staging.x.com" in second[0] and ".env" in second[0]
    assert third == []  # nothing new -> no alert


def test_passive_watch_entry_never_probes(tmp_path):
    db = DatabaseHandler(str(tmp_path / "m.db"))
    db.start_scan("x.com")

    def fake_scan(domain):
        scan_id, had = db.start_scan(domain)
        db.save_subdomain(domain, "new." + domain, scan_id=scan_id)
        return scan_id, had

    with patch("core.monitor.telegram_send"), patch("core.active.probe") as probe:
        monitor.run({}, db, [("x.com", False)], fake_scan)
    probe.assert_not_called()


def test_active_commands_refuse_without_flag(tmp_path):
    cfg = tmp_path / "c.yaml"
    cfg.write_text(f"database: {{path: '{(tmp_path / 'c.db').as_posix()}'}}\nlogging: {{log_to_file: false}}\n")
    for cmd in ("probe", "nuclei"):
        r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "--config", str(cfg), cmd, "x.com"],
                           capture_output=True, text=True, encoding="utf-8")
        assert r.returncode == 2, cmd


def test_real_projectdiscovery_version_strings_accepted():
    for text in ("[INF] Current Version: v1.9.0", "[INF] Nuclei Engine Version: v3.11.1"):
        with patch("core.active.shutil.which", return_value="/usr/bin/x"), \
                patch("core.active.subprocess.run", return_value=MagicMock(stdout="", stderr=text)):
            assert active.find_tool("x") == "/usr/bin/x"
