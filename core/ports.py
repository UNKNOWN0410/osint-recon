"""Passive ports + CVE intel for a domain's IPs.

Nothing here touches the target: open ports, software (CPEs) and candidate CVEs come from
Shodan InternetDB (free, no key), exploit likelihood from FIRST EPSS, and "exploited in the
wild" from the CISA KEV catalog. InternetDB's CVEs are matched from software *versions*, so
they are leads, not confirmed vulnerabilities; only the ones in KEV or with a high EPSS score
become their own finding, the rest are counted on the IP's port finding.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, Iterable, List, Optional, Set

import requests

from core.risk import level_for

log = logging.getLogger("osint_recon.ports")

INTERNETDB = "https://internetdb.shodan.io/{}"
EPSS = "https://api.first.org/data/v1/epss"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
UA = {"User-Agent": "osint-recon (passive recon)"}
# services that should almost never face the internet
RISKY_PORTS = {21: "FTP", 23: "Telnet", 445: "SMB", 1433: "MSSQL", 2375: "Docker API", 3306: "MySQL",
               3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch",
               11211: "Memcached", 27017: "MongoDB"}
EPSS_FINDING = 0.1  # below this a CVE is only counted, not reported on its own


def ips_for(db, domain: str) -> Dict[str, Set[str]]:
    """Public IPs already resolved by the subdomain scan (+ the apex), mapped to their hostnames."""
    out: Dict[str, Set[str]] = {}
    rows = [(s["subdomain"], s.get("resolved_ips") or "") for s in db.get_subdomains(domain, limit=-1)]
    try:
        rows.append((domain, ",".join({i[4][0] for i in socket.getaddrinfo(domain, None)})))
    except OSError:
        pass
    for host, ips in rows:
        for ip in filter(None, ips.split(",")):
            try:
                if not ipaddress.ip_address(ip).is_global:
                    continue  # InternetDB answers for 10.x too, with someone else's data
            except ValueError:
                continue
            out.setdefault(ip, set()).add(host)
    return out


def internetdb(ip: str, session: requests.Session) -> Optional[Dict[str, Any]]:
    try:
        r = session.get(INTERNETDB.format(ip), headers=UA, timeout=20)
    except requests.RequestException as e:
        log.warning("InternetDB %s: %s", ip, e)
        return None
    if r.status_code == 404:  # "No information available"
        return None
    if r.status_code != 200:
        log.warning("InternetDB %s: HTTP %s", ip, r.status_code)
        return None
    return r.json()


def epss(cves: Iterable[str], session: requests.Session) -> Dict[str, float]:
    cves = sorted(set(cves))
    scores: Dict[str, float] = {}
    for i in range(0, len(cves), 100):
        try:
            r = session.get(EPSS, params={"cve": ",".join(cves[i:i + 100])}, headers=UA, timeout=30)
            r.raise_for_status()
            scores.update({d["cve"]: float(d["epss"]) for d in r.json().get("data", [])})
        except (requests.RequestException, ValueError, KeyError) as e:
            log.warning("EPSS lookup failed: %s", e)
    return scores


def kev(session: requests.Session, cache: str, max_age: int = 86400) -> Dict[str, Dict[str, Any]]:
    """CISA KEV catalog, cached for a day (it is ~2 MB and changes a few times a week)."""
    data = None
    if os.path.isfile(cache) and time.time() - os.path.getmtime(cache) < max_age:
        with open(cache, encoding="utf-8") as f:
            data = json.load(f)
    else:
        try:
            r = session.get(KEV, headers=UA, timeout=60)
            r.raise_for_status()
            data = r.json()
            os.makedirs(os.path.dirname(cache) or ".", exist_ok=True)
            with open(cache, "w", encoding="utf-8") as f:
                json.dump(data, f)
        except (requests.RequestException, ValueError) as e:
            log.warning("KEV download failed: %s", e)
            if os.path.isfile(cache):  # stale beats nothing
                with open(cache, encoding="utf-8") as f:
                    data = json.load(f)
    return {v["cveID"]: v for v in (data or {}).get("vulnerabilities", [])}


def _finding(ftype: str, score: int, summary: str, key: str, **details) -> Dict[str, Any]:
    return {"finding_type": ftype, "score": score, "risk_level": level_for(score), "summary": summary,
            "key": key, "details": {k: v for k, v in details.items() if v not in (None, "", [])}}


def port_finding(ip: str, hosts: Set[str], info: Dict[str, Any], kev_map: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    ports, vulns = sorted(info.get("ports", [])), info.get("vulns", [])
    risky = [f"{p}/{RISKY_PORTS[p]}" for p in ports if p in RISKY_PORTS]
    in_kev = sum(c in kev_map for c in vulns)
    return _finding(
        "exposed_service" if risky else "open_ports", 50 if risky else 15,
        f"{ip}: {'exposed ' + ', '.join(risky) if risky else 'open ports ' + ', '.join(map(str, ports))}",
        f"ports:{ip}", ip=ip, hosts=", ".join(sorted(hosts)), ports=", ".join(map(str, ports)),
        software=", ".join(info.get("cpes", [])), tags=", ".join(info.get("tags", [])),
        cves=f"{len(vulns)} candidate CVE(s), {in_kev} in CISA KEV" if vulns else "",
        evidence="Shodan InternetDB (passive; data may be days old)")


def cve_findings(infos: Dict[str, Dict[str, Any]], ip_hosts: Dict[str, Set[str]], scores: Dict[str, float],
                 kev_map: Dict[str, Dict[str, Any]], max_cves: int = 15) -> List[Dict[str, Any]]:
    """One finding per notable CVE across all IPs (a server on IPv4 + IPv6 is one problem),
    KEV first, then by EPSS; the long tail is only counted on the port findings."""
    where: Dict[str, List[str]] = {}
    for ip, info in infos.items():
        for c in info.get("vulns", []):
            if c in kev_map or scores.get(c, 0) >= EPSS_FINDING:
                where.setdefault(c, []).append(ip)
    ranked = sorted(where, key=lambda c: (c not in kev_map, -scores.get(c, 0), c))
    if len(ranked) > max_cves:
        log.info("Ports: %d notable CVEs, reporting the top %d (modules.ports.max_cves)", len(ranked), max_cves)
    out = []
    for c in ranked[:max_cves]:
        k, e, ips = kev_map.get(c), scores.get(c), sorted(where[c])
        score = 80 if k else (60 if (e or 0) >= 0.5 else 45)
        why = "in CISA KEV (exploited in the wild)" if k else f"EPSS {e:.0%} chance of exploitation in 30 days"
        on = ips[0] if len(ips) == 1 else f"{len(ips)} IPs"
        out.append(_finding(
            "cve_candidate", score, f"{c} on {on}: {why}", f"cve:{c}",
            cve=c, ips=", ".join(ips), hosts=", ".join(sorted({h for ip in ips for h in ip_hosts.get(ip, ())})),
            epss=f"{e:.4f}" if e is not None else "",
            kev=f"{k['vendorProject']} {k['product']}: {k['vulnerabilityName']} (added {k['dateAdded']})" if k else "",
            ransomware=k.get("knownRansomwareCampaignUse") if k else "",
            url=f"https://nvd.nist.gov/vuln/detail/{c}",
            evidence="version-based match from Shodan InternetDB; confirm the version on the host before reporting"))
    return out


def analyze(db, domain: str, cfg: Dict[str, Any], session: Optional[requests.Session] = None) -> int:
    ip_hosts = ips_for(db, domain)
    max_ips = int(cfg.get("max_ips", 256))
    if len(ip_hosts) > max_ips:
        log.warning("%d IPs, checking the first %d (modules.ports.max_ips)", len(ip_hosts), max_ips)
    ips = sorted(ip_hosts)[:max_ips]
    if not ips:
        log.info("Ports: no public IPs stored for %s (run a subdomain scan first)", domain)
        return 0
    s = session or requests.Session()
    log.info("Ports: InternetDB lookup for %d IP(s)", len(ips))
    with ThreadPoolExecutor(max_workers=int(cfg.get("workers", 8))) as pool:
        infos = dict(zip(ips, pool.map(lambda ip: internetdb(ip, s), ips)))
    infos = {ip: i for ip, i in infos.items() if i and (i.get("ports") or i.get("vulns"))}
    all_cves = {c for i in infos.values() for c in i.get("vulns", [])}
    scores = epss(all_cves, s) if all_cves else {}
    kev_map = kev(s, os.path.expanduser(cfg.get("kev_cache", "~/.cache/osint-recon/kev.json"))) if all_cves else {}
    findings = [port_finding(ip, ip_hosts[ip], i, kev_map) for ip, i in infos.items()]
    findings += cve_findings(infos, ip_hosts, scores, kev_map, int(cfg.get("max_cves", 15)))
    for f in findings:
        db.save_finding(target_domain=domain, finding_type=f["finding_type"], source_module="core.ports",
                        summary=f["summary"], details=f["details"], risk_level=f["risk_level"],
                        risk_score=f["score"], key=f["key"])
    log.info("Ports: %d IP(s) with data, %d candidate CVE(s), %d finding(s)", len(infos), len(all_cves), len(findings))
    return len(findings)
