"""Google Dorks Module - Uses Serper.dev to perform OSINT reconnaissance.
Searches for exposed files, configurations, backups, and admin panels."""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, List

import requests

from core.risk import score_finding
from database.handler import DatabaseHandler

log = logging.getLogger("osint_recon.google_dorks")


class GoogleDorks:
    """Performs Google dorking using Serper.dev API."""

    def __init__(self, cfg: Dict[str, Any], db: DatabaseHandler):
        self.cfg = cfg
        self.db = db
        sa = cfg.get("search_api", {})
        self.api_key = sa.get("api_key", "")
        self.rate_limit_delay = float(sa.get("rate_limit_delay", 1.0))
        self.max_results = int(sa.get("max_results_per_query", 10))
        self.api_url = "https://google.serper.dev/search"
        md = cfg.get("modules", {}).get("google_dorks", {})
        self.file_types = md.get("file_types", ["pdf", "doc", "docx", "xls", "xlsx"])
        self.search_configs = md.get("search_configs", True)
        self.search_backups = md.get("search_backups", True)
        self.search_admin_panels = md.get("search_admin_panels", True)

    # ------------------------------------------------------------------ #
    def _execute_search(self, query: str) -> List[Dict]:
        """Execute a search query using Serper.dev API."""
        if not self.api_key or self.api_key.startswith("YOUR_"):
            log.warning("Serper API key not configured — skipping dork query: %s", query)
            return []

        headers = {"X-API-KEY": self.api_key, "Content-Type": "application/json"}
        payload = {"q": query, "num": self.max_results}

        try:
            resp = requests.post(self.api_url, json=payload, headers=headers, timeout=10)
            if resp.status_code == 200:
                return resp.json().get("organic", [])
            log.warning("Search failed: HTTP %s", resp.status_code)
            return []
        except requests.RequestException as e:
            log.error("Request failed: %s", e)
            return []
        finally:
            time.sleep(self.rate_limit_delay)

    def _save(self, domain: str, finding_type: str, summary: str,
              details: Dict[str, Any]) -> None:
        """Score + save a finding with dedupe key."""
        scored = score_finding(finding_type, details)
        url = details.get("url", "")
        key = f"{finding_type}:{url}" if url else None
        self.db.save_finding(
            target_domain=domain,
            finding_type=finding_type,
            source_module="core.google_dorks",
            summary=summary,
            details=details,
            risk_level=scored["risk_level"],
            risk_score=scored["score"],
            key=key,
        )

    # ------------------------------------------------------------------ #
    def search_files(self, domain: str, file_type: str) -> List[Dict]:
        query = f"site:{domain} filetype:{file_type}"
        log.info("Searching for %s files on %s", file_type.upper(), domain)
        results = self._execute_search(query)
        findings = []
        for result in results:
            finding_data = {
                "url": result.get("link"),
                "title": result.get("title"),
                "snippet": result.get("snippet", ""),
                "file_type": file_type,
            }
            findings.append(finding_data)
            self._save(domain, "exposed_file", f"Found exposed {file_type.upper()} file", finding_data)
        log.info("Found %d %s file(s)", len(findings), file_type.upper())
        return findings

    def search_exposed_configs(self, domain: str) -> List[Dict]:
        config_patterns = [
            "ext:env", "ext:config", 'intitle:"index of" "config"',
            "ext:ini", "ext:yaml OR ext:yml",
        ]
        log.info("Searching for exposed config files on %s", domain)
        all_findings = []
        for pattern in config_patterns:
            for result in self._execute_search(f"site:{domain} {pattern}"):
                finding_data = {
                    "url": result.get("link"),
                    "title": result.get("title"),
                    "snippet": result.get("snippet", ""),
                    "pattern": pattern,
                }
                all_findings.append(finding_data)
                self._save(domain, "exposed_config", "Found exposed configuration file", finding_data)
        log.info("Found %d exposed config(s)", len(all_findings))
        return all_findings

    def search_backups(self, domain: str) -> List[Dict]:
        backup_patterns = [
            'intitle:"index of" "backup"', "ext:sql", "ext:bak", "ext:old",
            "inurl:backup", 'intitle:"index of" "db" OR "database"',
        ]
        log.info("Searching for backup files on %s", domain)
        all_findings = []
        for pattern in backup_patterns:
            for result in self._execute_search(f"site:{domain} {pattern}"):
                finding_data = {
                    "url": result.get("link"),
                    "title": result.get("title"),
                    "snippet": result.get("snippet", ""),
                    "pattern": pattern,
                }
                all_findings.append(finding_data)
                self._save(domain, "backup_file", "Found exposed backup file", finding_data)
        log.info("Found %d backup file(s)", len(all_findings))
        return all_findings

    def search_admin_panels(self, domain: str) -> List[Dict]:
        admin_patterns = [
            "inurl:admin", "inurl:login", "inurl:dashboard",
            'intitle:"admin panel"', 'intitle:"login"',
        ]
        log.info("Searching for admin panels on %s", domain)
        all_findings = []
        for pattern in admin_patterns:
            for result in self._execute_search(f"site:{domain} {pattern}"):
                finding_data = {
                    "url": result.get("link"),
                    "title": result.get("title"),
                    "snippet": result.get("snippet", ""),
                    "pattern": pattern,
                }
                all_findings.append(finding_data)
                self._save(domain, "admin_panel", "Found admin/login panel", finding_data)
        log.info("Found %d admin panel(s)", len(all_findings))
        return all_findings

    def full_scan(self, domain: str) -> Dict[str, Any]:
        """Perform a complete scan using all available dorks."""
        results: Dict[str, Any] = {}
        results["files"] = {}
        for file_type in self.file_types:
            results["files"][file_type] = self.search_files(domain, file_type)
        if self.search_configs:
            results["configs"] = self.search_exposed_configs(domain)
        if self.search_backups:
            results["backups"] = self.search_backups(domain)
        if self.search_admin_panels:
            results["admin_panels"] = self.search_admin_panels(domain)
        return results
