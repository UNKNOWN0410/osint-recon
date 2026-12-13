"""DNS / email / RDAP intel. dns_rdap.json holds real DoH answers for nmap.org, example.com
and github.com plus nmap.org's RDAP record, captured 2026-12-12."""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import dnsintel  # noqa: E402
from database.handler import DatabaseHandler  # noqa: E402

FIX = json.loads((Path(__file__).parent / "fixtures" / "dns_rdap.json").read_text())
NOW = datetime(2026, 12, 12, tzinfo=timezone.utc)


def resp(status, body):
    r = MagicMock(status_code=status)
    r.json.return_value = body
    r.raise_for_status = MagicMock(side_effect=None if status < 400 else dnsintel.requests.HTTPError(status))
    return r


def fake_session(rdap_status=200, doh_down=False, cf_down=False):
    def get(url, params=None, **kw):
        if "rdap" in url:
            return resp(rdap_status, FIX["rdap"])
        if doh_down or (cf_down and "cloudflare" in url):
            raise dnsintel.requests.ConnectionError("down")
        ans = FIX["doh"].get(f"{params['name']} {params['type']}", {"Status": 3})  # unknown: NXDOMAIN
        return resp(200, ans)
    s = MagicMock()
    s.get.side_effect = get
    return s


def kinds(db, domain):
    return {f["finding_type"]: f for f in db.get_findings(domain, limit=50)}


def test_txt_joins_quoted_chunks():
    assert dnsintel.txt('"v=spf1 include:a.com " "-all"') == "v=spf1 include:a.com -all"
    assert dnsintel.txt('"say \\"hi\\""') == 'say \\"hi\\"'


def test_nmap_org_no_dmarc_is_spoofable(tmp_path):
    db = DatabaseHandler(str(tmp_path / "d.db"))
    n = dnsintel.analyze(db, "nmap.org", {}, session=fake_session(), now=NOW)
    f = kinds(db, "nmap.org")
    assert f["email_dmarc"]["risk_level"] == "medium" and "no DMARC" in f["email_dmarc"]["summary"]
    assert "email_spf" not in f  # nmap.org's SPF ends in a proper all mechanism
    prof = db.get_finding_with_details(f["dns_profile"]["id"])["details"]
    assert "ASPMX.L.GOOGLE.COM." in prof["mx"] and prof["spf"].startswith("v=spf1")
    assert prof["rdap_registrar"] == "Dynadot Inc" and prof["rdap_expires"].startswith("2032-01-18")
    assert prof["rdap_dnssec"] == "False" and "ns1.linode.com" in prof["rdap_nameservers"]
    assert "domain_expiry" not in f and n == len(f) - 1


def test_example_com_locked_down_has_no_email_findings(tmp_path):
    db = DatabaseHandler(str(tmp_path / "d.db"))
    dnsintel.analyze(db, "example.com", {}, session=fake_session(rdap_status=404), now=NOW)
    f = kinds(db, "example.com")
    assert "email_spf" not in f and "email_dmarc" not in f  # null MX + -all + p=reject
    prof = db.get_finding_with_details(f["dns_profile"]["id"])["details"]
    assert prof["rdap"] == "unavailable" and "p=reject" in prof["dmarc"]


def test_github_quarantine_ok_and_caa_present(tmp_path):
    db = DatabaseHandler(str(tmp_path / "d.db"))
    dnsintel.analyze(db, "github.com", {}, session=fake_session(rdap_status=429), now=NOW)
    f = kinds(db, "github.com")
    assert "email_dmarc" not in f and "dns_caa" not in f


def test_failed_lookups_are_never_reported_as_missing(tmp_path):
    db = DatabaseHandler(str(tmp_path / "d.db"))
    assert dnsintel.analyze(db, "nmap.org", {}, session=fake_session(doh_down=True, rdap_status=403), now=NOW) == 0
    f = kinds(db, "nmap.org")
    assert set(f) == {"dns_profile"}
    prof = db.get_finding_with_details(f["dns_profile"]["id"])["details"]
    assert prof["spf"] == "lookup failed" and prof["dmarc"] == "lookup failed"


def test_google_fallback_when_cloudflare_down(tmp_path):
    db = DatabaseHandler(str(tmp_path / "d.db"))
    dnsintel.analyze(db, "nmap.org", {}, session=fake_session(cf_down=True), now=NOW)
    assert "email_dmarc" in kinds(db, "nmap.org")


def test_spf_and_dmarc_rules():
    def types(spf, dmarc, mx=("10 mx.x.com.",)):
        return {f["key"]: f["score"] for f in dnsintel.email_findings("x.com", spf, dmarc, list(mx))}
    assert types(["v=spf1 +all"], ["v=DMARC1; p=reject"]) == {"email:spf": 75}
    assert types(["v=spf1 include:a.com"], ["v=DMARC1; p=reject"]) == {"email:spf": 40}
    assert types(["v=spf1 ?all"], ["v=DMARC1; p=reject"]) == {"email:spf": 40}
    assert types(["v=spf1 -all", "v=spf1 ~all"], ["v=DMARC1; p=reject"]) == {"email:spf": 45}
    assert types([], ["v=DMARC1; p=reject"]) == {"email:spf": 50}
    assert types([], ["v=DMARC1; p=reject"], mx=("0 .",)) == {"email:spf": 30}  # null MX: no mail, lower
    assert types(["v=spf1 ~all"], ["v=DMARC1; p=none; rua=mailto:a@x.com"]) == {"email:dmarc": 45}
    assert types(["v=spf1 -all"], ["v=DMARC1; p=quarantine; pct=20"]) == {"email:dmarc": 30}
    assert types(["v=spf1 -all"], []) == {"email:dmarc": 55}


def test_expiring_domain_flagged(tmp_path):
    db = DatabaseHandler(str(tmp_path / "d.db"))
    dnsintel.analyze(db, "nmap.org", {}, session=fake_session(), now=datetime(2032, 1, 1, tzinfo=timezone.utc))
    exp = kinds(db, "nmap.org")["domain_expiry"]
    assert exp["risk_level"] == "high" and "expires in 17 days" in exp["summary"]
