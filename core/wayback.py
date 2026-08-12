"""Wayback Machine integration — harvest archived URLs for a domain and flag
interesting endpoints (admin panels, API paths, backups, credential files)."""

from __future__ import annotations

import logging
import re
from typing import Any, Dict, List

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


class WaybackHarvester:
    def __init__(self, cfg: Dict[str, Any], db):
        self.cfg = cfg
        self.db = db
        self.max_urls = int(cfg.get("max_urls", 5000))
        self.collapse = bool(cfg.get("collapse", True))

    def harvest(self, domain: str) -> Dict[str, Any]:
        log.info("Harvesting archived URLs for %s", domain)
        params = {
            "url": f"*.{domain}",
            "output": "json",
            "fl": "original,timestamp,statuscode",
            "filter": "statuscode:200",
            "collapse": "urlkey" if self.collapse else None,
            "limit": str(self.max_urls),
        }
        params = {k: v for k, v in params.items() if v is not None}

        urls: List[str] = []
        try:
            resp = requests.get(CDX_URL, params=params, timeout=60,
                                headers={"User-Agent": "osint-recon/2.0"})
            if resp.status_code == 200:
                rows = resp.json()
                # rows[0] is the header row
                for row in rows[1:]:
                    if len(row) >= 1 and row[0].startswith("http"):
                        urls.append(row[0])
        except (requests.RequestException, ValueError) as e:
            log.warning("wayback CDX query failed: %s", e)

        interesting = [u for u in urls if INTERESTING.search(u)]
        log.info("Harvested %d URLs (%d interesting) for %s", len(urls), len(interesting), domain)

        for url in urls:
            self.db.save_archived_url(target_domain=domain, url=url,
                                      interesting=bool(INTERESTING.search(url)))
        return {"total": len(urls), "interesting": interesting, "urls": urls}
