"""Lookalike domains: permutation generation, scoring and the passive DNS check (mocked)."""

import sys
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import lookalike  # noqa: E402
from database.handler import DatabaseHandler  # noqa: E402


def test_permutations_cover_techniques_and_exclude_target():
    p = lookalike.permutations("nmap.org")
    assert "nmap.org" not in p
    assert p["nmap.com"] == "TLD swap"  # regression: same label on another TLD was dropped
    assert p["nap.org"] == "omission" and p["mnap.org"] == "transposition" and p["nnmap.org"] == "repetition"
    assert p["n-map.org"] == "hyphenation" and p["nmap-login.org"] == "keyword"
    assert any(v == "homoglyph (IDN)" and k.startswith("xn--") for k, v in p.items())
    assert all(not k.split(".")[0].startswith("-") for k in p)
    g = lookalike.permutations("google.com")
    assert g["g0ogle.com"] == "lookalike characters" and g["googel.com"] == "transposition"
    assert lookalike.permutations("modern.com")["modem.com"] == "lookalike characters"  # rn -> m


def test_split_handles_second_level_country_tlds():
    assert lookalike.split("shop.example.co.in") == ("example", "co.in")
    assert lookalike.split("www.example.com") == ("example", "com")
    assert "examp1e.co.in" in lookalike.permutations("example.co.in")


def test_scoring():
    base = {"ns": ["ns1.parking.net"], "a": [], "mx": []}
    assert lookalike.score(base, {"ns1.target.net"}, None)[0] == 25
    assert lookalike.score({**base, "a": ["1.2.3.4"]}, set(), None)[0] == 40
    sc, why = lookalike.score({**base, "a": ["1.2.3.4"], "mx": ["10 mail.x."]}, set(), 12)
    assert sc == 70 and "mail servers" in why and "12 days ago" in why
    sc, why = lookalike.score({"ns": ["ns1.target.net"], "a": ["1.2.3.4"], "mx": ["10 m."]}, {"ns1.target.net"}, 5)
    assert sc == 10 and "defensive" in why


def test_analyze_saves_registered_only(tmp_path):
    db = DatabaseHandler(str(tmp_path / "l.db"))
    answers = {
        ("nmap.org", "NS"): ["ns1.linode.com."],
        ("nmap.com", "NS"): ["ns1.parkingcrew.net."], ("nmap.com", "A"): ["185.53.177.50"],
        ("nmap.com", "MX"): ["10 mail.nmap.com."],
        ("nmap.net", "NS"): ["ns1.linode.com."], ("nmap.net", "A"): ["50.116.1.184"], ("nmap.net", "MX"): [],
        ("mnap.org", "NS"): None, ("mnap.org", "A"): None,  # lookup failed: not reported
    }

    def fake_doh(name, rtype, session):
        return answers.get((name, rtype), [])

    rdap = MagicMock(return_value={"registrar": "X", "created": "2026-12-01T00:00:00Z"})
    with patch("core.lookalike.doh", fake_doh), patch("core.lookalike.rdap", rdap):
        n = lookalike.analyze(db, "nmap.org", {"workers": 4}, session=MagicMock(),
                              now=datetime(2026, 12, 12, tzinfo=timezone.utc))
    rows = {r["summary"].split()[1]: r for r in db.get_findings("nmap.org", limit=50)}
    assert n == 2 and set(rows) == {"nmap.com:", "nmap.net:"}
    assert rows["nmap.com:"]["risk_score"] == 70  # A + MX + registered 11 days ago
    assert rows["nmap.net:"]["risk_score"] == 10  # same NS as nmap.org
    rdap.assert_called_once()  # no RDAP spent on the defensive one
