"""JS recon: pull the JavaScript a live host serves and mine it for API endpoints and leaked
secrets. ACTIVE (it downloads files from the target), so the CLI demands --authorized.

Scope: only scripts on the page's own host or on the target domain are fetched; third-party
CDNs are skipped. Secrets are stored masked (first/last 4 characters) with the file and
offset, so the database and dashboard never hold a usable key.
"""

from __future__ import annotations

import logging
import math
import re
import time
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlsplit

import requests

from core.risk import level_for

log = logging.getLogger("osint_recon.jsrecon")

UA = {"User-Agent": "osint-recon (authorized recon)"}
SCRIPT_SRC = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", re.I)
SEG = r"(?:[A-Za-z0-9_\-.~%:]+|\$\{[^}]{1,60}\})"
PATH = re.compile(rf"(?:https?://[^\s'\"`<>]+|(?<![A-Za-z0-9])/{SEG}(?:/{SEG}?)*(?:\?[^\s'\"`<>]*)?)")
# a path that starts right after a quote/backtick (or a ${host} placeholder) and ends at a quote:
# no string tokenising, which breaks on quotes nested inside template literals
IN_STRING = re.compile(rf"""(?:(?<=["'`])|(?<=\}}))({PATH.pattern})(?=["'`])""")
STATIC = re.compile(r"\.(png|jpe?g|gif|svg|ico|webp|css|woff2?|ttf|eot|otf|mp4|webm|mp3|map)(\?|$)", re.I)
API_HINT = re.compile(r"/(api|rest|graphql|v\d+|admin|internal|auth|oauth|login|user|account|upload|debug|config)\b", re.I)
INTERESTING = re.compile(r"/(admin|internal|debug|graphql|config|upload|private|swagger|actuator)\b", re.I)

# (name, regex, score). Patterns are specific on purpose: generic "key=" matches are mostly noise.
SECRETS: List[Tuple[str, re.Pattern, int]] = [
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), 80),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), 90),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), 85),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), 80),
    ("Stripe live secret key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}\b"), 90),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), 50),  # often public by design: check restrictions
    ("JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), 60),
    ("Generic secret assignment", re.compile(
        r"""(?i)\b(?:api[_-]?key|secret|client[_-]?secret|access[_-]?token|auth[_-]?token|password)["']?\s*[:=]\s*["']([A-Za-z0-9_\-+/=]{16,})["']"""), 55),
]


def entropy(s: str) -> float:
    return -sum(s.count(c) / len(s) * math.log2(s.count(c) / len(s)) for c in set(s)) if s else 0.0


def mask(s: str) -> str:
    return s if len(s) <= 12 else f"{s[:4]}…{s[-4:]} ({len(s)} chars)"


def endpoints(text: str) -> Set[str]:
    """Paths and URLs inside string literals; ${expr} placeholders become {expr}."""
    found = set()
    for m in IN_STRING.finditer(text):
        p = re.sub(r"\$\{([^}]{1,60})\}", lambda g: "{" + g.group(1).split(".")[-1] + "}", m.group(1)).rstrip(".,;")
        if STATIC.search(p) or p.startswith("//") or len(p) < 3:
            continue
        if p.startswith("http") or API_HINT.search(p) or p.count("/") >= 2:
            found.add(p)
    return found


def secrets(text: str) -> List[Dict[str, Any]]:
    out, seen = [], set()
    for name, rx, score in SECRETS:
        for m in rx.finditer(text):
            value = m.group(1) if rx.groups else m.group(0)
            if name == "Generic secret assignment" and (entropy(value) < 3.5 or value.lower() in seen):
                continue  # placeholders like "your_api_key_here" have low entropy
            if value in seen:
                continue
            seen.add(value)
            out.append({"name": name, "value": value, "score": score, "offset": m.start()})
    return out


def in_scope(url: str, page_host: str, domain: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return host == page_host or host == domain or host.endswith("." + domain)


class Fetcher:
    def __init__(self, session: requests.Session, rate: float, max_bytes: int):
        self.s, self.gap, self.max_bytes, self.last = session, 1.0 / max(rate, 0.1), max_bytes, 0.0

    def get(self, url: str) -> Optional[str]:
        wait = self.last + self.gap - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self.last = time.monotonic()
        try:
            with self.s.get(url, headers=UA, timeout=20, stream=True, allow_redirects=True) as r:
                if r.status_code != 200:
                    return None
                body = r.raw.read(self.max_bytes + 1, decode_content=True)
                if len(body) > self.max_bytes:
                    log.info("%s is over %d bytes, scanning the first part only", url, self.max_bytes)
                return body[: self.max_bytes].decode(r.encoding or "utf-8", "replace")
        except requests.RequestException as e:
            log.debug("fetch %s failed: %s", url, e)
            return None


def scan_host(base: str, domain: str, fetch: Fetcher, max_js: int) -> Dict[str, Any]:
    page_host = (urlsplit(base).hostname or "").lower()
    html = fetch.get(base) or ""
    srcs = [urljoin(base.rstrip("/") + "/", s) for s in SCRIPT_SRC.findall(html)]
    scripts = [u for u in dict.fromkeys(srcs) if in_scope(u, page_host, domain)][:max_js]
    skipped = len(set(srcs)) - len(scripts)
    eps: Set[str] = set(endpoints(html))
    leaks = [{**s, "file": base} for s in secrets(html)]
    for url in scripts:
        body = fetch.get(url)
        if body is None:
            continue
        eps |= endpoints(body)
        leaks += [{**s, "file": url} for s in secrets(body)]
    return {"base": base, "scripts": scripts, "skipped": skipped, "endpoints": sorted(eps), "secrets": leaks}


def findings_for(domain: str, res: Dict[str, Any], cap: int = 400) -> List[Dict[str, Any]]:
    base, eps = res["base"], res["endpoints"]
    out = []
    if eps:
        hot = [e for e in eps if INTERESTING.search(e)]
        out.append({"finding_type": "js_endpoints", "score": 30 if hot else 10,
                    "summary": f"{base}: {len(eps)} endpoint(s) in {len(res['scripts'])} script(s)"
                               + (f", {len(hot)} interesting" if hot else ""),
                    "key": f"js:endpoints:{base}",
                    "details": {"url": base, "scripts": ", ".join(res["scripts"]),
                                "interesting": "\n".join(hot[:100]), "endpoints": "\n".join(eps[:cap]),
                                "evidence": f"string literals in the page and its {len(res['scripts'])} same-site script(s)"
                                            + (f"; {res['skipped']} third-party script(s) not fetched" if res["skipped"] else "")}})
    for s in res["secrets"]:
        out.append({"finding_type": "js_secret", "score": s["score"],
                    "summary": f"{s['name']} in {s['file']}",
                    "key": f"js:secret:{s['file']}:{s['value'][:8]}:{len(s['value'])}",
                    "details": {"url": s["file"], "match": mask(s["value"]), "offset": str(s["offset"]),
                                "evidence": "pattern match in served JavaScript; verify it is live and not a test key before reporting"}})
    for f in out:
        f["risk_level"] = level_for(f["score"])
    return out


def run(db, domain: str, cfg: Dict[str, Any], session: Optional[requests.Session] = None) -> List[Dict[str, Any]]:
    urls = [h["url"] for h in db.get_live_hosts(domain)]
    if not urls:
        return []
    fetch = Fetcher(session or requests.Session(), float(cfg.get("rate_limit", 10)), int(cfg.get("js_max_bytes", 5_000_000)))
    found = []
    for base in urls:
        log.info("js: %s", base)
        found += findings_for(domain, scan_host(base, domain, fetch, int(cfg.get("js_max_files", 30))))
    for f in found:
        db.save_finding(target_domain=domain, finding_type=f["finding_type"], source_module="core.jsrecon",
                        summary=f["summary"], details=f["details"], risk_level=f["risk_level"],
                        risk_score=f["score"], key=f["key"])
    return found
