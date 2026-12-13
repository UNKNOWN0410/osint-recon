"""Passive ports + CVE intel. Fixtures are real responses (InternetDB for scanme.nmap.org,
FIRST EPSS, a trimmed CISA KEV catalog), fetched 2026-12-12."""

import json
import os
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import ports  # noqa: E402
from database.handler import DatabaseHandler  # noqa: E402

FIX = Path(__file__).parent / "fixtures"
IDB = json.loads((FIX / "internetdb_scanme.json").read_text())
EPSS = json.loads((FIX / "epss.json").read_text())
KEV = json.loads((FIX / "kev_sample.json").read_text())


def resp(status=200, body=None):
    r = MagicMock(status_code=status)
    r.json.return_value = body
    r.raise_for_status = MagicMock(side_effect=None if status < 400 else Exception(status))
    return r


def fake_session():
    def get(url, params=None, **kw):
        if "internetdb" in url:
            return resp(200, IDB) if url.endswith("45.33.32.156") else resp(404, {"detail": "No information available"})
        if "first.org" in url:
            asked = set(params["cve"].split(","))
            return resp(200, {**EPSS, "data": [d for d in EPSS["data"] if d["cve"] in asked]})
        if "cisa.gov" in url:
            return resp(200, KEV)
        raise AssertionError(url)
    s = MagicMock()
    s.get.side_effect = get
    return s


def test_findings_prioritise_kev_and_epss_over_raw_cve_count():
    scores = {d["cve"]: float(d["epss"]) for d in EPSS["data"]}
    kev_map = {v["cveID"]: v for v in KEV["vulnerabilities"]}
    port_f = ports.port_finding("45.33.32.156", {"scanme.nmap.org"}, IDB, kev_map)
    assert port_f["finding_type"] == "open_ports" and port_f["risk_level"] == "low"
    assert port_f["details"]["ports"] == "22, 80, 123, 9929, 31337"
    assert port_f["details"]["cves"] == f"{len(IDB['vulns'])} candidate CVE(s), 1 in CISA KEV"
    # the same server on IPv4 + IPv6: one finding per CVE listing both IPs
    infos = {"45.33.32.156": IDB, "2600:3c01::1": IDB}
    hosts = {"45.33.32.156": {"scanme.nmap.org"}, "2600:3c01::1": {"scanme.nmap.org"}}
    cves = ports.cve_findings(infos, hosts, scores, kev_map)
    # 147 candidates -> only KEV / EPSS >= 0.1 become findings, KEV first, then EPSS 0.93 / 0.36 / 0.13
    assert [c["details"]["cve"] for c in cves] == ["CVE-2021-40438", "CVE-2017-9798", "CVE-2024-38476", "CVE-2013-4365"]
    assert [c["score"] for c in cves] == [80, 60, 45, 45]
    assert cves[0]["risk_level"] == "high" and "KEV" in cves[0]["summary"] and "on 2 IPs" in cves[0]["summary"]
    assert cves[0]["details"]["ips"] == "2600:3c01::1, 45.33.32.156" and cves[0]["details"]["hosts"] == "scanme.nmap.org"
    assert "confirm the version" in cves[0]["details"]["evidence"]
    assert len(ports.cve_findings(infos, hosts, scores, kev_map, max_cves=2)) == 2


def test_risky_port_is_exposed_service():
    f = ports.port_finding("1.2.3.4", {"db.x.com"}, {"ports": [443, 3306], "vulns": []}, {})
    assert f["finding_type"] == "exposed_service" and "3306/MySQL" in f["summary"] and f["risk_level"] == "medium"


def test_private_and_bad_ips_skipped(tmp_path):
    db = DatabaseHandler(str(tmp_path / "p.db"))
    db.save_subdomain("x.com", "a.x.com", "45.33.32.156,10.0.0.5,127.0.0.1")
    db.save_subdomain("x.com", "b.x.com", "45.33.32.156,not-an-ip")
    with patch("core.ports.socket.getaddrinfo", side_effect=OSError):
        ips = ports.ips_for(db, "x.com")
    assert ips == {"45.33.32.156": {"a.x.com", "b.x.com"}}


def test_analyze_end_to_end_saves_and_dedupes(tmp_path):
    db = DatabaseHandler(str(tmp_path / "p.db"))
    db.save_subdomain("x.com", "scanme.x.com", "45.33.32.156")
    db.save_subdomain("x.com", "quiet.x.com", "8.8.4.4")  # InternetDB 404 -> nothing
    cfg = {"kev_cache": str(tmp_path / "kev.json")}
    s = fake_session()
    with patch("core.ports.socket.getaddrinfo", side_effect=OSError):
        assert ports.analyze(db, "x.com", cfg, session=s) == 5
        ports.analyze(db, "x.com", cfg, session=s)
    rows = db.get_findings("x.com")
    assert len(rows) == 5 and {r["finding_type"] for r in rows} == {"open_ports", "cve_candidate"}
    epss_calls = [c for c in s.get.call_args_list if "first.org" in c[0][0]]
    assert len(epss_calls) == 4  # 147 CVEs -> 2 batched calls of <=100, per run


def test_kev_cached_and_stale_used_when_offline(tmp_path):
    cache = tmp_path / "kev.json"
    s = fake_session()
    assert "CVE-2021-44228" in ports.kev(s, str(cache))
    assert cache.exists()
    s.get.reset_mock()
    ports.kev(s, str(cache))
    s.get.assert_not_called()  # fresh cache
    old = time.time() - 3 * 86400
    os.utime(cache, (old, old))
    s.get.side_effect = ports.requests.RequestException("offline")
    assert "CVE-2021-40438" in ports.kev(s, str(cache))  # stale beats nothing


def test_no_ips_is_a_noop(tmp_path):
    db = DatabaseHandler(str(tmp_path / "p.db"))
    s = MagicMock()
    with patch("core.ports.socket.getaddrinfo", side_effect=OSError):
        assert ports.analyze(db, "x.com", {}, session=s) == 0
    s.get.assert_not_called()
