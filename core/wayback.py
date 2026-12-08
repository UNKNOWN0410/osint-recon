"""Wayback Machine integration — harvest archived URLs for a domain and flag
interesting endpoints (admin panels, API paths, backups, credential files)."""

from __future__ import annotations

import logging
import re
from typing import Any, Dict, List, Optional

import requests

log = logging.getLogger("osint_recon.wayback")

CDX_URL = "https://web.archive.org/cdx/search/cdx"
# URL patterns that hint at interesting attack surface.
# Token-like matches (api, test, v1) require path separators around them to
# avoid false positives inside words (e.g. "API" in foreign-language text).
INTERESTING = re.compile(
    r"(admin|login|dashboard|backup|config|swagger|graphql|token|password|"
    r"upload|download|debug|staging|internal|console|\.env|\.git|\.sql|\.bak|"
    r"\.zip|\.tar\.gz|\.pem|\.key|s3\.|(?:^|[/._\-])(?:api|v[0-9]+|test)(?=[/._\-]|$))",
    re.I,
)


def cdx_urls(domain: str, limit: int = 5000, collapse: bool = True, timeout: int = 60) -> List[str]:
    """Archived URLs (HTTP 200 captures) of domain and its subdomains.
    Raises on network/HTTP/JSON errors so callers can tell "CDX failed" from "nothing archived"."""
    params = {"url": f"*.{domain}", "output": "json", "fl": "original,timestamp,statuscode",
              "filter": "statuscode:200", "limit": str(limit)}
    if collapse:
        params["collapse"] = "urlkey"
    resp = requests.get(CDX_URL, params=params, timeout=timeout, headers={"User-Agent": "osint-recon/2.2"})
    resp.raise_for_status()
    rows = resp.json() if resp.text.strip() else []
    # rows[0] is the header row
    return [row[0] for row in rows[1:] if row and row[0].startswith("http")]


class WaybackHarvester:
    def __init__(self, cfg: Dict[str, Any], db):
        self.cfg = cfg
        self.db = db
        self.max_urls = int(cfg.get("max_urls", 5000))
        self.collapse = bool(cfg.get("collapse", True))

    def harvest(self, domain: str, scan_id: Optional[int] = None) -> Dict[str, Any]:
        log.info("Harvesting archived URLs for %s", domain)
        try:
            urls = cdx_urls(domain, self.max_urls, self.collapse)
        except (requests.RequestException, ValueError) as e:
            log.warning("wayback CDX query failed: %s", e)
            urls = []

        interesting = [u for u in urls if INTERESTING.search(u)]
        log.info("Harvested %d URLs (%d interesting) for %s", len(urls), len(interesting), domain)

        for url in urls:
            self.db.save_archived_url(target_domain=domain, url=url,
                                      interesting=bool(INTERESTING.search(url)), scan_id=scan_id)
        return {"total": len(urls), "interesting": interesting, "urls": urls}
