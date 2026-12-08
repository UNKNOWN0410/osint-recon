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
