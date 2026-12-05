"""Subdomain enumeration — certificate transparency (crt.sh) + optional DNS
resolution and wordlist brute-force. Passive; no direct target interaction."""

from __future__ import annotations

import logging
import socket
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional

import requests

log = logging.getLogger("osint_recon.subdomain_enum")

CRTSH_URL = "https://crt.sh/?q=%25.{domain}&output=json"

# Common subdomains worth trying when brute-forcing
COMMON_SUBS = [
    "www", "mail", "webmail", "smtp", "pop", "imap", "vpn", "remote", "ftp", "sftp",
    "api", "api2", "dev", "staging", "stage", "test", "qa", "uat", "demo", "beta",
    "admin", "dashboard", "portal", "intranet", "internal", "support", "help", "blog",
    "shop", "store", "app", "mobile", "m", "cdn", "static", "assets", "img", "media",
    "ns1", "ns2", "mx", "dns", "gw", "gateway", "proxy", "cpanel", "webmail", "autodiscover",
    "status", "monitor", "git", "jenkins", "ci", "grafana", "kibana", "jira", "confluence",
]


class SubdomainEnumerator:
    def __init__(self, cfg: Dict[str, Any], db):
        self.cfg = cfg
        self.db = db
        self.timeout = int(cfg.get("crt_sh_timeout", 40))
        self.resolve_dns = bool(cfg.get("resolve_dns", True))
        self.wordlist = cfg.get("wordlist", "")
        self.workers = int(cfg.get("dns_workers", 20))

    def _query_crtsh(self, domain: str) -> List[str]:
        """Fetch subdomains from certificate transparency logs."""
        subs: set[str] = set()
        try:
            resp = requests.get(
                CRTSH_URL.format(domain=domain),
                timeout=self.timeout,
                headers={"User-Agent": "osint-recon/2.0"},
            )
            if resp.status_code != 200:
                log.warning("crt.sh returned %s", resp.status_code)
                return []
            data = resp.json()
            for entry in data:
                names = entry.get("name_value", "").split("\n")
                for name in names:
                    name = name.strip().lstrip("*.").lower()
                    # endswith("." + domain) so evilexample.com is not taken for example.com
                    if name.endswith("." + domain.lower()):
                        subs.add(name)
        except (requests.RequestException, ValueError) as e:
            log.warning("crt.sh query failed: %s", e)
        return sorted(subs)

    def _bruteforce(self, domain: str) -> List[str]:
        """Wordlist brute-force via DNS lookups (active: queries the target's DNS)."""
        try:
            with open(self.wordlist, encoding="utf-8") as f:
                words = [w.strip().lower() for w in f if w.strip()]
        except OSError as e:
            log.warning("wordlist unreadable (%s), using built-in list", e)
            words = COMMON_SUBS
        candidates = [f"{w}.{domain}" for w in dict.fromkeys(words)]
        log.info("Brute-forcing %d candidate subdomains", len(candidates))
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            return sorted(c for c, ips in zip(candidates, pool.map(self._resolve, candidates)) if ips)

    def _resolve(self, subdomain: str) -> List[str]:
        try:
            return sorted({info[4][0] for info in socket.getaddrinfo(subdomain, None)})
        except OSError:
            return []

    def enumerate(self, domain: str) -> Dict[str, Any]:
        log.info("Enumerating subdomains for %s", domain)
        subs = self._query_crtsh(domain)
        if self.wordlist:
            subs.extend(self._bruteforce(domain))
        subs = sorted(set(subs))

        resolved = 0
        if self.resolve_dns:
            with ThreadPoolExecutor(max_workers=self.workers) as pool:
                all_ips = list(pool.map(self._resolve, subs))
        else:
            all_ips = [[] for _ in subs]
        for sub, ips in zip(subs, all_ips):
            if ips:
                resolved += 1
            self.db.save_subdomain(
                target_domain=domain,
                subdomain=sub,
                resolved_ips=",".join(ips),
            )

        log.info("Found %d subdomains (%d resolved) for %s", len(subs), resolved, domain)
        return {"subdomains": subs, "resolved": resolved, "total": len(subs)}
