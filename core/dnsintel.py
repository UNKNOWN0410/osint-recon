"""Passive DNS + email-security + registration intel for a domain.

Records come from public DNS-over-HTTPS resolvers (Cloudflare, Google as fallback) and
registration data from RDAP, so nothing is sent to the target's own servers. Findings:
  - email spoofing: missing/weak SPF, missing DMARC or DMARC p=none
  - domain expiring soon (a lapsed domain can be re-registered by anyone)
  - no CAA record (any certificate authority may issue for the domain)
A lookup that fails is never reported as a missing record.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import requests

from core.risk import level_for

log = logging.getLogger("osint_recon.dnsintel")

DOH = ("https://cloudflare-dns.com/dns-query", "https://dns.google/resolve")
RDAP = "https://rdap.org/domain/{}"
UA = {"User-Agent": "osint-recon (passive recon)"}
TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}
DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "k2", "mail", "dkim", "s1", "s2", "smtp", "mx")


def doh(name: str, rtype: str, session: requests.Session) -> Optional[List[str]]:
    """Record data for name/type: [] when the name has none, None when every resolver failed."""
    for base in DOH:
        try:
            r = session.get(base, params={"name": name, "type": rtype},
                            headers={**UA, "accept": "application/dns-json"}, timeout=15)
            r.raise_for_status()
            data = r.json()
        except (requests.RequestException, ValueError) as e:
            log.debug("DoH %s %s via %s failed: %s", name, rtype, base, e)
            continue
        if data.get("Status") not in (0, 3):  # NOERROR / NXDOMAIN are answers; SERVFAIL etc. are not
            continue
        return [a["data"] for a in data.get("Answer", []) if a.get("type") == TYPES[rtype]]
    log.warning("DNS lookup failed for %s %s", name, rtype)
    return None


def txt(record: str) -> str:
    """'"v=spf1 a" " -all"' -> 'v=spf1 a -all' (TXT data arrives quoted and split in 255-byte chunks)."""
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', record)
    return "".join(parts) if parts else record


def rdap(domain: str, session: requests.Session) -> Optional[Dict[str, Any]]:
    try:
        r = session.get(RDAP.format(domain), headers={**UA, "accept": "application/rdap+json"}, timeout=30)
    except requests.RequestException as e:
        log.warning("RDAP %s: %s", domain, e)
        return None
    if r.status_code != 200:  # registries rate-limit RDAP (403/429); not every TLD has it (404)
        log.warning("RDAP %s: HTTP %s", domain, r.status_code)
        return None
    try:
        d = r.json()
    except ValueError:
        return None
    events = {e.get("eventAction"): e.get("eventDate", "") for e in d.get("events", [])}
    registrar = next((v[3] for e in d.get("entities", []) if "registrar" in e.get("roles", [])
                      for v in (e.get("vcardArray") or [None, []])[1] if v and v[0] == "fn"), "")
    return {"registrar": registrar, "created": events.get("registration", ""),
            "expires": events.get("expiration", ""), "status": ", ".join(d.get("status", [])),
            "dnssec": bool((d.get("secureDNS") or {}).get("delegationSigned")),
            "nameservers": ", ".join(n.get("ldhName", "").lower() for n in d.get("nameservers", []))}


def _days_until(iso: str, now: datetime) -> Optional[int]:
    try:
        return (datetime.fromisoformat(iso.replace("Z", "+00:00")) - now).days
    except ValueError:
        return None


def _f(ftype: str, score: int, summary: str, key: str, **details) -> Dict[str, Any]:
    return {"finding_type": ftype, "score": score, "risk_level": level_for(score), "summary": summary,
            "key": key, "details": {k: str(v) for k, v in details.items() if v not in (None, "", [])}}


def email_findings(domain: str, spf: Optional[List[str]], dmarc: Optional[List[str]],
                   mx: Optional[List[str]]) -> List[Dict[str, Any]]:
    out = []
    null_mx = mx is not None and all(m.split()[-1] == "." for m in mx) and bool(mx)
    receives_mail = bool(mx) and not null_mx
    if spf is not None:
        if not spf:
            out.append(_f("email_spf", 50 if receives_mail else 30, f"{domain}: no SPF record",
                          "email:spf", evidence="no TXT record starting v=spf1",
                          fix='publish "v=spf1 -all" if the domain sends no mail, else list its senders and end with -all'))
        elif len(spf) > 1:
            out.append(_f("email_spf", 45, f"{domain}: {len(spf)} SPF records (SPF permerror)", "email:spf",
                          evidence=" | ".join(spf), fix="merge into a single v=spf1 record"))
        else:
            rec = spf[0]
            alls = re.findall(r"(?:^|\s)([+?~-]?)all(?:\s|$)", rec)
            if not alls:
                out.append(_f("email_spf", 40, f"{domain}: SPF has no 'all' mechanism (defaults to neutral)",
                              "email:spf", evidence=rec, fix="end the record with -all or ~all"))
            elif alls[-1] in ("", "+"):
                out.append(_f("email_spf", 75, f"{domain}: SPF '+all' lets any server send as the domain",
                              "email:spf", evidence=rec, fix="replace +all with -all"))
            elif alls[-1] == "?":
                out.append(_f("email_spf", 40, f"{domain}: SPF '?all' (neutral) does not stop spoofing",
                              "email:spf", evidence=rec, fix="use -all or ~all"))
    if dmarc is not None:
        if not dmarc:
            out.append(_f("email_dmarc", 55 if receives_mail or spf else 40,
                          f"{domain}: no DMARC record, so mail spoofing the domain is not rejected",
                          "email:dmarc", evidence=f"no v=DMARC1 TXT record at _dmarc.{domain}",
                          fix='start with "v=DMARC1; p=none; rua=mailto:..." to collect reports, then move to p=reject'))
        else:
            tags = dict(t.strip().split("=", 1) for t in dmarc[0].split(";") if "=" in t)
            policy, pct = tags.get("p", "").strip().lower(), tags.get("pct", "100").strip()
            if policy in ("", "none"):
                out.append(_f("email_dmarc", 45, f"{domain}: DMARC p=none (monitoring only, spoofed mail still delivered)",
                              "email:dmarc", evidence=dmarc[0], fix="move to p=quarantine, then p=reject"))
            elif pct.isdigit() and int(pct) < 100:
                out.append(_f("email_dmarc", 30, f"{domain}: DMARC p={policy} applies to only {pct}% of mail",
                              "email:dmarc", evidence=dmarc[0], fix="raise pct to 100"))
    return out


def analyze(db, domain: str, cfg: Dict[str, Any], session: Optional[requests.Session] = None,
            now: Optional[datetime] = None) -> int:
    s = session or requests.Session()
    now = now or datetime.now(timezone.utc)
    q = {t: doh(domain, t, s) for t in ("A", "AAAA", "MX", "NS", "TXT", "CAA", "SOA")}
    txts = None if q["TXT"] is None else [txt(r) for r in q["TXT"]]
    spf = None if txts is None else [t for t in txts if t.lower().startswith("v=spf1")]
    dm = doh(f"_dmarc.{domain}", "TXT", s)
    dmarc = None if dm is None else [t for t in map(txt, dm) if t.lower().startswith("v=dmarc1")]
    dkim = [sel for sel in cfg.get("dkim_selectors", DKIM_SELECTORS)
            if any("p=" in txt(r) for r in (doh(f"{sel}._domainkey.{domain}", "TXT", s) or []))]
    reg = rdap(domain, s)

    findings = email_findings(domain, spf, dmarc, q["MX"])
    if q["CAA"] == [] and (q["A"] or q["AAAA"]):
        findings.append(_f("dns_caa", 20, f"{domain}: no CAA record (any certificate authority may issue)",
                           "dns:caa", evidence="no CAA record at the apex",
                           fix='add e.g. 0 issue "letsencrypt.org" for the CAs you use'))
    days = _days_until(reg["expires"], now) if reg and reg["expires"] else None
    if days is not None and days < 90:
        findings.append(_f("domain_expiry", 70 if days < 30 else 40,
                           f"{domain}: registration expires in {days} days" if days >= 0 else f"{domain}: registration expired",
                           "rdap:expiry", expires=reg["expires"], registrar=reg["registrar"],
                           evidence="RDAP expiration event; a lapsed domain can be re-registered by anyone"))
    profile = _f(
        "dns_profile", 5, f"{domain}: DNS / mail / registration profile", "dns:profile",
        a=", ".join(q["A"] or []), aaaa=", ".join(q["AAAA"] or []),
        mx=", ".join(sorted(q["MX"] or [])), ns=", ".join(sorted(q["NS"] or [])),
        spf=" | ".join(spf or []) or ("none" if spf == [] else "lookup failed"),
        dmarc=" | ".join(dmarc or []) or ("none" if dmarc == [] else "lookup failed"),
        dkim_selectors=", ".join(dkim) or f"none of {len(cfg.get('dkim_selectors', DKIM_SELECTORS))} common selectors",
        caa=", ".join(q["CAA"] or []) or ("none" if q["CAA"] == [] else "lookup failed"),
        other_txt=" | ".join(t for t in (txts or []) if not t.lower().startswith("v=spf1"))[:1500],
        **({f"rdap_{k}": v for k, v in reg.items()} if reg else {"rdap": "unavailable"}),
        evidence="public DNS-over-HTTPS + RDAP (passive)")
    findings.append(profile)
    for f in findings:
        db.save_finding(target_domain=domain, finding_type=f["finding_type"], source_module="core.dnsintel",
                        summary=f["summary"], details=f["details"], risk_level=f["risk_level"],
                        risk_score=f["score"], key=f["key"])
    log.info("DNS/email intel: %d finding(s) for %s", len(findings) - 1, domain)
    return len(findings) - 1
