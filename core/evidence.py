"""Evidence-based risk rules.

Each rule flags one concrete, explainable thing instead of scoring keywords:
  - archived URLs whose path ends in .env / .bak / .sql / .git
  - query parameters that are classic SSRF / open-redirect / file-inclusion spots
  - admin / staging / dev hostnames (whole-label match)
  - subdomain takeover candidates: CNAME to a takeover-prone service whose
    target no longer exists (NXDOMAIN), checked over DNS-over-HTTPS (passive)
"""

from __future__ import annotations

import logging
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import parse_qsl, urlsplit

import requests

from core.risk import level_for

log = logging.getLogger("osint_recon.evidence")

DOH_URL = "https://cloudflare-dns.com/dns-query"

SENSITIVE_EXT = (".env", ".bak", ".sql", ".git")
REDIRECT_PARAMS = {
    "url", "uri", "redirect", "redirect_uri", "redirect_url", "redirecturl", "next", "return",
    "return_url", "returnurl", "return_to", "returnto", "dest", "destination", "goto",
    "continue", "forward",
}
FILE_PARAMS = {"file", "filename", "path", "filepath", "document", "doc", "folder", "dir",
               "include", "inc", "template", "load", "read", "download"}
FILE_VALUE = re.compile(r"[/\\]|\.\.|\.[a-z0-9]{2,5}$", re.I)  # path separator, traversal or extension
DEV_ADMIN_LABELS = {
    "admin", "administrator", "staging", "stage", "stg", "dev", "develop", "development",
    "test", "testing", "uat", "qa", "preprod", "pre-prod", "internal", "intranet", "sandbox",
    "debug", "jenkins", "gitlab", "grafana", "kibana", "phpmyadmin", "cpanel", "beta",
}
# CNAME targets where an unclaimed resource can be registered by anyone
TAKEOVER_SUFFIXES = (
    ".github.io", ".herokuapp.com", ".herokudns.com", ".s3.amazonaws.com", ".amazonaws.com",
    ".cloudfront.net", ".elasticbeanstalk.com", ".azurewebsites.net", ".cloudapp.net",
    ".cloudapp.azure.com", ".trafficmanager.net", ".blob.core.windows.net",
    ".azureedge.net", ".azurefd.net", ".netlify.app", ".netlify.com", ".vercel.app",
    ".myshopify.com", ".surge.sh", ".ghost.io", ".readthedocs.io", ".pantheonsite.io",
    ".zendesk.com", ".bitbucket.io", ".wordpress.com", ".unbouncepages.com",
    ".helpscoutdocs.com", ".fly.dev", ".webflow.io", ".statuspage.io",
)


def _finding(ftype: str, score: int, summary: str, **details: Any) -> Dict[str, Any]:
    return {"finding_type": ftype, "score": score, "risk_level": level_for(score),
            "summary": summary, "details": details}


def url_evidence(url: str) -> List[Dict[str, Any]]:
    """Rules for one archived URL. Matches the path / param names, never free text."""
    out: List[Dict[str, Any]] = []
    parts = urlsplit(url)
    path = parts.path.lower()
    if path.endswith(SENSITIVE_EXT) or "/.git/" in path:
        ext = ".git" if "/.git/" in path or path.endswith(".git") else path[path.rfind("."):]
        out.append(_finding("sensitive_file", 85, f"Archived {ext} file", url=url,
                            evidence=f"path ends in {ext}"))
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        name = name.lower()
        # the value is the evidence: a name match alone stays low
        if name in REDIRECT_PARAMS:
            url_value = value.lower().startswith(("http:", "https:", "//"))
            out.append(_finding("redirect_param", 70 if url_value else 30,
                                f"SSRF/open-redirect parameter ?{name}=", url=url, param=name,
                                evidence="value is a URL" if url_value else "parameter name only"))
        elif name in FILE_PARAMS and FILE_VALUE.search(value):
            out.append(_finding("file_param", 55, f"File/path parameter ?{name}=", url=url, param=name,
                                evidence="value looks like a file path (LFI / traversal candidate)"))
    return out


def host_evidence(host: str, domain: str) -> List[Dict[str, Any]]:
    """Flag admin / staging / dev hostnames by whole label, so 'device' never matches 'dev'."""
    prefix = host[: -len(domain) - 1] if host.endswith("." + domain) else host
    labels = set(re.split(r"[.\-]", prefix.lower()))
    hits = sorted(labels & DEV_ADMIN_LABELS)
    if not hits:
        return []
    return [_finding("dev_admin_host", 50, f"Admin/non-production host ({', '.join(hits)})",
                     host=host, evidence=f"hostname label: {', '.join(hits)}")]


def takeover_evidence(host: str, session: Optional[requests.Session] = None) -> List[Dict[str, Any]]:
    """Dangling CNAME check via DNS-over-HTTPS: CNAME present + NXDOMAIN + takeover-prone target."""
    try:
        resp = (session or requests).get(DOH_URL, params={"name": host, "type": "A"}, timeout=10,
                                         headers={"accept": "application/dns-json"})
        data = resp.json()
    except (requests.RequestException, ValueError) as e:
        log.debug("DoH lookup failed for %s: %s", host, e)
        return []
    cnames = [a["data"].rstrip(".").lower() for a in data.get("Answer", []) if a.get("type") == 5]
    if data.get("Status") != 3 or not cnames:  # 3 = NXDOMAIN
        return []
    target = cnames[-1]
    if not target.endswith(TAKEOVER_SUFFIXES):
        return []
    return [_finding("takeover_candidate", 80, f"Possible subdomain takeover: {host} -> {target}",
                     host=host, cname=target,
                     evidence="CNAME to takeover-prone service and target is NXDOMAIN")]


def finding_key(f: Dict[str, Any]) -> str:
    """One finding per endpoint: host + path (+ param), not per full URL."""
    d = f["details"]
    if d.get("url"):
        u = urlsplit(d["url"])
        where = f"{(u.hostname or '').lower()}{u.path}"
    else:
        where = d.get("host", "")
    return f"{f['finding_type']}:{where}:{d.get('param', '')}"


def save_all(db, domain: str, findings: Iterable[Dict[str, Any]]) -> int:
    # one row per endpoint: keep the strongest evidence (save_finding overwrites on re-save)
    best: Dict[str, Dict[str, Any]] = {}
    for f in findings:
        k = finding_key(f)
        if k not in best or f["score"] > best[k]["score"]:
            best[k] = f
    for k, f in best.items():
        db.save_finding(target_domain=domain, finding_type=f["finding_type"],
                        source_module="core.evidence", summary=f["summary"], details=f["details"],
                        risk_level=f["risk_level"], risk_score=f["score"], key=k)
    return len(best)


def analyze_hosts(db, domain: str, hosts: List[str], takeover_hosts: List[str],
                  workers: int = 20) -> int:
    findings = [f for h in hosts for f in host_evidence(h, domain)]
    if takeover_hosts:
        log.info("Checking %d hosts for dangling CNAMEs", len(takeover_hosts))
        with requests.Session() as s, ThreadPoolExecutor(max_workers=workers) as pool:
            for res in pool.map(lambda h: takeover_evidence(h, s), takeover_hosts):
                findings.extend(res)
    n = save_all(db, domain, findings)
    log.info("Host evidence: %d finding(s)", n)
    return n


def analyze_urls(db, domain: str, urls: List[str]) -> int:
    n = save_all(db, domain, [f for u in urls for f in url_evidence(u)])
    log.info("URL evidence: %d finding(s)", n)
    return n
