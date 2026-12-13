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
    for cmd in ("probe", "nuclei", "fuzz"):
        r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "--config", str(cfg), cmd, "x.com"],
                           capture_output=True, text=True, encoding="utf-8")
        assert r.returncode == 2, cmd


def test_real_projectdiscovery_version_strings_accepted():
    for text in ("[INF] Current Version: v1.9.0", "[INF] Nuclei Engine Version: v3.11.1"):
        with patch("core.active.shutil.which", return_value="/usr/bin/x"), \
                patch("core.active.subprocess.run", return_value=MagicMock(stdout="", stderr=text)):
            assert active.find_tool("x") == "/usr/bin/x"


# ---- ffuf + screenshots ----------------------------------------------------- #
# ffuf.jsonl: real ffuf 2.3.0 output from the Pi's Juice Shop lab (2026-12-12)

def test_parse_ffuf_scores_sensitive_paths_higher():
    rows = [active.parse_ffuf(json.loads(l)) for l in (FIX / "ffuf.jsonl").read_text().splitlines()]
    sec, assets, ftp, robots = rows
    assert ftp["score"] == 75 and ftp["details"]["url"] == "http://127.0.0.1:3000/ftp"  # Juice Shop's open file listing
    assert assets["score"] == 15 and "-> /assets/" in assets["details"]["evidence"]
    assert sec["score"] == robots["score"] == 25
    backup = active.parse_ffuf({"url": "http://x.com/backup", "status": 403})
    assert backup["score"] == 40 and "sensitive" in backup["summary"]  # 403: exists but blocked
    env = active.parse_ffuf({"url": "http://x.com/.env", "status": 200, "length": 90})
    assert env["score"] == 75 and env["risk_level"] in ("high", "critical")
    assert active.parse_ffuf({"url": "http://x.com/administrator-guide", "status": 200})["score"] == 75
    assert active.parse_ffuf({"url": "http://x.com/blog", "status": 200})["score"] == 25


def test_run_ffuf_one_run_per_url_rate_limited(tmp_path):
    wl = tmp_path / "w.txt"
    wl.write_text("admin\n")
    lines = (FIX / "ffuf.jsonl").read_text()
    with patch("core.active.find_tool", return_value="ffuf") as ft, \
            patch("core.active.subprocess.run", return_value=MagicMock(stdout=lines)) as run:
        rows = active.run_ffuf(["http://a.x.com/", "http://b.x.com"], {"ffuf_wordlist": str(wl), "rate_limit": 7})
    assert ft.call_args[1]["version_flag"] == "-V"
    assert run.call_count == 2 and len(rows) == 8
    cmd = run.call_args_list[0][0][0]
    assert cmd[cmd.index("-u") + 1] == "http://a.x.com/FUZZ"
    assert cmd[cmd.index("-rate") + 1] == "7" and "-ac" in cmd and "-maxtime" in cmd


def test_run_ffuf_missing_wordlist_is_clear_error():
    with patch("core.active.find_tool", return_value="ffuf"):
        with pytest.raises(active.ActiveError, match="wordlist"):
            active.run_ffuf(["http://a.x.com"], {"ffuf_wordlist": "/no/such/list.txt"})


def test_ffuf_version_string_accepted():
    with patch("core.active.shutil.which", return_value="/usr/bin/ffuf"), \
            patch("core.active.subprocess.run", return_value=MagicMock(stdout="ffuf version: 2.1.0-dev\n", stderr="")):
        assert active.find_tool("ffuf", version_flag="-V") == "/usr/bin/ffuf"


def test_httpx_screenshot_flags_and_path(tmp_path):
    line = json.loads((FIX / "httpx.jsonl").read_text().splitlines()[0])
    png = tmp_path / "x.png"
    png.write_bytes(b"\x89PNG")
    line["screenshot_path"] = str(png)
    with patch("core.active.find_tool", return_value="httpx-toolkit"), \
            patch("core.active.subprocess.run", return_value=MagicMock(stdout=json.dumps(line))) as run:
        rows = active.run_httpx(["127.0.0.1:3000"], {"screenshot_dir": "shots"}, screenshots=True)
    cmd = run.call_args[0][0]
    assert "-screenshot" in cmd and "-system-chrome" in cmd and cmd[cmd.index("-srd") + 1].endswith("shots")
    assert cmd[cmd.index("-st") + 1] == "30"
    assert rows[0]["screenshot"].endswith("x.png")
    png.write_bytes(b"")  # Chrome timed out: httpx still reports the path
    assert active.parse_httpx(line)["screenshot"] == ""
    with patch("core.active.find_tool", return_value="httpx-toolkit"), \
            patch("core.active.subprocess.run", return_value=MagicMock(stdout="")) as run:
        active.run_httpx(["a"], {})
    assert "-screenshot" not in run.call_args[0][0]


def test_screenshot_kept_on_reprobe_and_embedded_in_report(tmp_path):
    from intelligence.report import generate_markdown_report
    db = DatabaseHandler(str(tmp_path / "s.db"))
    png = tmp_path / "shots" / "a.png"
    png.parent.mkdir()
    png.write_bytes(b"\x89PNG")
    row = {"url": "http://a.x.com", "host": "a.x.com", "status_code": 200, "title": "A", "screenshot": str(png)}
    db.save_live_host("x.com", row)
    db.save_live_host("x.com", {**row, "screenshot": "", "title": "A2"})  # later probe without --screenshots
    live = db.get_live_hosts("x.com")
    assert live[0]["screenshot"] == str(png) and live[0]["title"] == "A2"
    out = tmp_path / "reports"
    text = open(generate_markdown_report("x.com", [], [], [], str(out), live=live), encoding="utf-8").read()
    assert "### Screenshots" in text and "](../shots/a.png)" in text


def test_ffuf_findings_saved_and_deduped(tmp_path):
    db = DatabaseHandler(str(tmp_path / "f.db"))
    rows = [active.parse_ffuf(json.loads(l)) for l in (FIX / "ffuf.jsonl").read_text().splitlines()]
    active.save_findings(db, "x.com", rows)
    active.save_findings(db, "x.com", rows)
    found = db.get_findings(target_domain="x.com", limit=50)
    assert len(found) == 4 and {f["finding_type"] for f in found} == {"ffuf"}
