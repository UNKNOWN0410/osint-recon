"""Subdomain enumeration — certificate transparency (crt.sh) + optional DNS
resolution and wordlist brute-force. Passive; no direct target interaction."""

from __future__ import annotations

import logging
import socket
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
                    name = name.strip().lstrip("*.")
                    if name and name.endswith(domain) and name != domain:
                        subs.add(name.lower())
        except (requests.RequestException, ValueError) as e:
            log.warning("crt.sh query failed: %s", e)
        return sorted(subs)

    def _bruteforce(self, domain: str) -> List[str]:
        """Optional wordlist brute-force via DNS lookups."""
        found: set[str] = set()
        wordlist = self.wordlist or COMMON_SUBS
        try:
            with open(wordlist) as f:
                words = [w.strip().lower() for w in f if w.strip()]
        except OSError:
            words = COMMON_SUBS

        log.info("Brute-forcing %d candidate subdomains", len(words))
        for word in words:
            candidate = f"{word}.{domain}"
            try:
                socket.gethostbyname(candidate)
                found.add(candidate)
                log.debug("resolved: %s", candidate)
            except OSError:
                pass
        return sorted(found)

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
        for sub in subs:
            ips = self._resolve(sub) if self.resolve_dns else []
            if ips:
                resolved += 1
            self.db.save_subdomain(
                target_domain=domain,
                subdomain=sub,
                resolved_ips=",".join(ips),
            )

        log.info("Found %d subdomains (%d resolved) for %s", len(subs), resolved, domain)
        return {"subdomains": subs, "resolved": resolved, "total": len(subs)}
