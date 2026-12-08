"""Subdomain enumeration from passive sources (crt.sh, certspotter, HackerTarget,
AlienVault OTX, VirusTotal) + optional DNS resolution and wordlist brute-force.
Each result keeps the list of sources that reported it."""

from __future__ import annotations

import logging
import socket
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional

import requests

log = logging.getLogger("osint_recon.subdomain_enum")

CRTSH_URL = "https://crt.sh/?q=%25.{domain}&output=json"

def crtsh_names(domain: str, timeout: int = 40) -> List[str]:
    """Names for domain in certificate transparency logs, apex included.
    Raises on network/HTTP/JSON errors so callers can tell "crt.sh failed" from "no subdomains"."""
    domain = domain.lower()
    resp = requests.get(CRTSH_URL.format(domain=domain), timeout=timeout, headers=UA)
    resp.raise_for_status()
    subs: set[str] = set()
    for entry in resp.json():
        for name in entry.get("name_value", "").split("\n"):
            name = name.strip().lower().removeprefix("*.")
            # endswith("." + domain) so evilexample.com is not taken for example.com
            if name == domain or name.endswith("." + domain):
                subs.add(name)
    return sorted(subs)


CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"
HACKERTARGET_URL = "https://api.hackertarget.com/hostsearch/"
OTX_URL = "https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
VT_URL = "https://www.virustotal.com/api/v3/domains/{domain}/subdomains"
UA = {"User-Agent": "osint-recon/2.2"}


def in_scope(name: str, domain: str) -> Optional[str]:
    """Normalise a hostname; return it only if it is a real subdomain of `domain`."""
    name = name.strip().lower().rstrip(".")
    if name.startswith("*."):
        name = name[2:]
    # endswith("." + domain) so evilexample.com is not taken for example.com
    return name if name.endswith("." + domain.lower()) else None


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
        keys = cfg.get("api_keys", {})
        self.vt_key = keys.get("virustotal", "")
        self.otx_key = keys.get("otx", "")
        self.sources = {
            "crtsh": self._query_crtsh,
            "certspotter": self._query_certspotter,
            "hackertarget": self._query_hackertarget,
            "otx": self._query_otx,
            "virustotal": self._query_virustotal,
        }

    def _query_crtsh(self, domain: str) -> List[str]:
        """Fetch subdomains from certificate transparency logs."""
        try:
            return [n for n in crtsh_names(domain, self.timeout) if n != domain.lower()]
        except (requests.RequestException, ValueError) as e:
            log.warning("crt.sh query failed: %s", e)
            return []

    def _query_certspotter(self, domain: str) -> List[str]:
        subs: set[str] = set()
        params = {"domain": domain, "include_subdomains": "true", "expand": "dns_names"}
        try:
            for _ in range(5):  # shortcut: 5 pages (500 certs) max, keyless rate limit is tight
                resp = requests.get(CERTSPOTTER_URL, params=params, timeout=self.timeout, headers=UA)
                if resp.status_code != 200:
                    log.warning("certspotter returned %s", resp.status_code)
                    break
                page = resp.json()
                for cert in page:
                    subs.update(filter(None, (in_scope(n, domain) for n in cert.get("dns_names", []))))
                if len(page) < 100:
                    break
                params["after"] = page[-1]["id"]
        except (requests.RequestException, ValueError, KeyError) as e:
            log.warning("certspotter query failed: %s", e)
        return sorted(subs)

    def _query_hackertarget(self, domain: str) -> List[str]:
        try:
            resp = requests.get(HACKERTARGET_URL, params={"q": domain}, timeout=self.timeout, headers=UA)
        except requests.RequestException as e:
            log.warning("hackertarget query failed: %s", e)
            return []
        lines = resp.text.strip().splitlines()
        # errors come back as plain text with HTTP 200 ("API count exceeded ...")
        if resp.status_code != 200 or (lines and "," not in lines[0]):
            log.warning("hackertarget: %s", lines[0] if lines else resp.status_code)
            return []
        return sorted(filter(None, {in_scope(line.split(",")[0], domain) for line in lines}))

    def _query_otx(self, domain: str) -> List[str]:
        if not self.otx_key:
            log.info("AlienVault OTX key not set, skipping (OTX_API_KEY)")
            return []
        try:
            resp = requests.get(OTX_URL.format(domain=domain), timeout=self.timeout,
                                headers={**UA, "X-OTX-API-KEY": self.otx_key})
            if resp.status_code != 200:
                log.warning("OTX returned %s", resp.status_code)
                return []
            rows = resp.json().get("passive_dns", [])
        except (requests.RequestException, ValueError) as e:
            log.warning("OTX query failed: %s", e)
            return []
        return sorted(filter(None, {in_scope(r.get("hostname", ""), domain) for r in rows}))

    def _query_virustotal(self, domain: str) -> List[str]:
        if not self.vt_key:
            log.info("VirusTotal key not set, skipping (VT_API_KEY)")
            return []
        subs: set[str] = set()
        url: Optional[str] = VT_URL.format(domain=domain) + "?limit=40"
        try:
            for _ in range(10):  # shortcut: 400 subdomains max, free tier is 4 req/min
                resp = requests.get(url, timeout=self.timeout, headers={**UA, "x-apikey": self.vt_key})
                if resp.status_code != 200:
                    log.warning("VirusTotal returned %s", resp.status_code)
                    break
                body = resp.json()
                subs.update(filter(None, (in_scope(d.get("id", ""), domain) for d in body.get("data", []))))
                url = body.get("links", {}).get("next")
                if not url:
                    break
        except (requests.RequestException, ValueError) as e:
            log.warning("VirusTotal query failed: %s", e)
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

    def collect(self, domain: str) -> Dict[str, set]:
        """Query every source in parallel; return {subdomain: {source, ...}}."""
        found: Dict[str, set] = {}
        with ThreadPoolExecutor(max_workers=len(self.sources)) as pool:
            results = list(pool.map(lambda fn: fn(domain), self.sources.values()))
        for source, subs in zip(self.sources, results):
            log.info("%s: %d subdomains", source, len(subs))
            for sub in subs:
                found.setdefault(sub, set()).add(source)
        if self.wordlist:
            for sub in self._bruteforce(domain):
                found.setdefault(sub, set()).add("bruteforce")
        return found

    def enumerate(self, domain: str, scan_id: Optional[int] = None) -> Dict[str, Any]:
        log.info("Enumerating subdomains for %s", domain)
        found = self.collect(domain)
        subs = sorted(found)

        resolved = 0
        if self.resolve_dns:
            with ThreadPoolExecutor(max_workers=self.workers) as pool:
                all_ips = list(pool.map(self._resolve, subs))
        else:
            all_ips = [[] for _ in subs]
        for sub, ips in zip(subs, all_ips):
            if ips:
                resolved += 1
            self.db.save_subdomain(domain, sub, ",".join(ips),
                                   sources=",".join(sorted(found[sub])), scan_id=scan_id)

        log.info("Found %d subdomains (%d resolved) for %s", len(subs), resolved, domain)
        return {"subdomains": subs, "resolved": resolved, "total": len(subs),
                "unresolved": [s for s, ips in zip(subs, all_ips) if not ips]}
