"""Database Handler - Central data access layer
Handles all database operations with transaction safety.
"""

from __future__ import annotations

import logging
import os
import sqlite3
from typing import Any, Dict, List, Optional, Tuple

log = logging.getLogger("osint_recon.database")


class DatabaseHandler:
    """Manages all database operations for the OSINT tool."""

    def __init__(self, db_path: str = "osint_recon.db"):
        self.db_path = db_path
        self._ensure_database_exists()

    def _ensure_database_exists(self) -> None:
        schema_path = os.path.join(os.path.dirname(__file__), "schema.sql")
        if not os.path.exists(schema_path):
            log.error("Schema file missing: %s", schema_path)
            return
        conn = sqlite3.connect(self.db_path)
        try:
            # CREATE TABLE IF NOT EXISTS — idempotent, safe on existing DBs
            with open(schema_path) as f:
                conn.executescript(f.read())
            # v2.1 databases predate these columns; add them in place, never recreate tables
            for table, col in (("subdomains", "sources TEXT DEFAULT ''"),
                               ("subdomains", "first_scan_id INTEGER"),
                               ("archived_urls", "first_scan_id INTEGER"),
                               ("live_hosts", "screenshot TEXT")):
                have = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
                if col.split()[0] not in have:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {col}")
            conn.commit()
        except sqlite3.Error as e:
            log.error("Failed to initialize schema: %s", e)
        finally:
            conn.close()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    # ------------------------------------------------------------------ #
    # Findings
    # ------------------------------------------------------------------ #
    def save_finding(
        self,
        target_domain: str,
        finding_type: str,
        source_module: str,
        summary: str,
        details: Dict[str, str],
        risk_level: str = "medium",
        risk_score: int = 40,
        key: Optional[str] = None,
    ) -> Optional[int]:
        """Save a finding atomically. If `key` is given and (target_domain, key) exists,
        that row keeps its ID (so it is not "new") but gets the fresh score, summary
        and details: a re-run after a scoring change must not leave stale risk."""
        conn = self._get_connection()
        try:
            with conn:
                row = key and conn.execute(
                    "SELECT id FROM findings WHERE target_domain = ? AND key = ?",
                    (target_domain, key),
                ).fetchone()
                if row:
                    finding_id = row["id"]
                    conn.execute("UPDATE findings SET summary = ?, risk_level = ?, risk_score = ? WHERE id = ?",
                                 (summary, risk_level, risk_score, finding_id))
                    conn.execute("DELETE FROM finding_details WHERE finding_id = ?", (finding_id,))
                else:
                    finding_id = conn.execute(
                        """INSERT INTO findings
                           (target_domain, finding_type, source_module, summary,
                            risk_level, risk_score, key)
                           VALUES (?, ?, ?, ?, ?, ?, ?)""",
                        (target_domain, finding_type, source_module, summary,
                         risk_level, risk_score, key),
                    ).lastrowid
                for k, v in details.items():
                    conn.execute(
                        "INSERT INTO finding_details (finding_id, key, value) VALUES (?, ?, ?)",
                        (finding_id, k, str(v)),
                    )
                return finding_id
        except sqlite3.Error as e:
            log.error("Failed to save finding: %s", e)
            return None
        finally:
            conn.close()

    def get_findings(
        self,
        target_domain: Optional[str] = None,
        finding_type: Optional[str] = None,
        risk_level: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        conn = self._get_connection()
        try:
            query = "SELECT * FROM findings WHERE 1=1"
            params: List[Any] = []
            if target_domain:
                query += " AND target_domain = ?"
                params.append(target_domain)
            if finding_type:
                query += " AND finding_type = ?"
                params.append(finding_type)
            if risk_level:
                query += " AND risk_level = ?"
                params.append(risk_level)
            query += " ORDER BY risk_score DESC, timestamp DESC LIMIT ?"
            params.append(limit)
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]
        except sqlite3.Error as e:
            log.error("Failed to retrieve findings: %s", e)
            return []
        finally:
            conn.close()

    def get_finding_details(self, finding_id: int) -> Dict[str, str]:
        conn = self._get_connection()
        try:
            rows = conn.execute(
                "SELECT key, value FROM finding_details WHERE finding_id = ?", (finding_id,)
            ).fetchall()
            return {r["key"]: r["value"] for r in rows}
        except sqlite3.Error as e:
            log.error("Failed to retrieve details: %s", e)
            return {}
        finally:
            conn.close()

    def get_finding_with_details(self, finding_id: int) -> Optional[Dict[str, Any]]:
        conn = self._get_connection()
        try:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            if not row:
                return None
            finding = dict(row)
            finding["details"] = self.get_finding_details(finding_id)
            return finding
        except sqlite3.Error as e:
            log.error("Failed to retrieve finding: %s", e)
            return None
        finally:
            conn.close()

    # ------------------------------------------------------------------ #
    # Subdomains
    # ------------------------------------------------------------------ #
    def save_subdomain(self, target_domain: str, subdomain: str, resolved_ips: str = "",
                       sources: str = "", scan_id: Optional[int] = None) -> None:
        """Insert a subdomain, or merge new sources into an existing row.
        first_seen / first_scan_id are never overwritten."""
        conn = self._get_connection()
        try:
            with conn:
                row = conn.execute(
                    "SELECT id, sources, resolved_ips FROM subdomains WHERE target_domain = ? AND subdomain = ?",
                    (target_domain, subdomain),
                ).fetchone()
                if row is None:
                    conn.execute(
                        """INSERT INTO subdomains (target_domain, subdomain, resolved_ips, sources, first_scan_id)
                           VALUES (?, ?, ?, ?, ?)""",
                        (target_domain, subdomain, resolved_ips, sources, scan_id),
                    )
                else:
                    merged = ",".join(sorted({s for s in f"{row['sources'] or ''},{sources}".split(",") if s}))
                    conn.execute("UPDATE subdomains SET sources = ?, resolved_ips = ? WHERE id = ?",
                                 (merged, resolved_ips or row["resolved_ips"], row["id"]))
        except sqlite3.Error as e:
            log.error("Failed to save subdomain: %s", e)
        finally:
            conn.close()

    def get_subdomains(self, target_domain: str, limit: int = 500) -> List[Dict[str, Any]]:
        conn = self._get_connection()
        try:
            rows = conn.execute(
                "SELECT * FROM subdomains WHERE target_domain = ? ORDER BY subdomain LIMIT ?",
                (target_domain, limit),
            ).fetchall()
            return [dict(r) for r in rows]
        except sqlite3.Error as e:
            log.error("Failed to retrieve subdomains: %s", e)
            return []
        finally:
            conn.close()

    # ------------------------------------------------------------------ #
    # Archived URLs
    # ------------------------------------------------------------------ #
    def save_archived_url(self, target_domain: str, url: str, interesting: bool = False,
                          scan_id: Optional[int] = None) -> None:
        conn = self._get_connection()
        try:
            with conn:
                conn.execute(
                    """INSERT OR IGNORE INTO archived_urls (target_domain, url, interesting, first_scan_id)
                       VALUES (?, ?, ?, ?)""",
                    (target_domain, url, int(interesting), scan_id),
                )
        except sqlite3.Error as e:
            log.error("Failed to save archived URL: %s", e)
        finally:
            conn.close()

    def get_archived_urls(self, target_domain: str, interesting_only: bool = False,
                          limit: int = 1000) -> List[Dict[str, Any]]:
        conn = self._get_connection()
        try:
            query = "SELECT * FROM archived_urls WHERE target_domain = ?"
            params: List[Any] = [target_domain]
            if interesting_only:
                query += " AND interesting = 1"
            query += " ORDER BY url LIMIT ?"
            params.append(limit)
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]
        except sqlite3.Error as e:
            log.error("Failed to retrieve archived URLs: %s", e)
            return []
        finally:
            conn.close()

    # ------------------------------------------------------------------ #
    # Live hosts (httpx)
    # ------------------------------------------------------------------ #
    def save_live_host(self, target_domain: str, row: Dict[str, Any], scan_id: Optional[int] = None) -> None:
        cols = ("host", "status_code", "title", "tech", "webserver", "ips", "screenshot")
        conn = self._get_connection()
        try:
            with conn:
                conn.execute(
                    f"""INSERT INTO live_hosts (target_domain, url, {", ".join(cols)}, first_scan_id)
                        VALUES (?, ?, {", ".join("?" * len(cols))}, ?)
                        ON CONFLICT (target_domain, url) DO UPDATE SET
                        {", ".join(f"{c} = excluded.{c}" for c in cols if c != "screenshot")},
                        screenshot = COALESCE(NULLIF(excluded.screenshot, ''), screenshot),
                        last_seen = CURRENT_TIMESTAMP""",
                    (target_domain, row["url"], *(row.get(c) for c in cols), scan_id),
                )
        except sqlite3.Error as e:
            log.error("Failed to save live host: %s", e)
        finally:
            conn.close()

    def get_live_hosts(self, target_domain: Optional[str] = None) -> List[Dict[str, Any]]:
        """Live hosts for one domain, or for every domain when none is given."""
        conn = self._get_connection()
        try:
            if target_domain is None:
                return [dict(r) for r in conn.execute("SELECT * FROM live_hosts ORDER BY target_domain, url")]
            return [dict(r) for r in conn.execute(
                "SELECT * FROM live_hosts WHERE target_domain = ? ORDER BY url", (target_domain,))]
        finally:
            conn.close()

    def get_domains(self) -> List[Dict[str, Any]]:
        """One row per known domain with counts, newest activity first (dashboard overview)."""
        conn = self._get_connection()
        try:
            return [dict(r) for r in conn.execute("""
                WITH d AS (SELECT target_domain FROM scans UNION SELECT target_domain FROM findings
                           UNION SELECT target_domain FROM live_hosts UNION SELECT target_domain FROM subdomains)
                SELECT d.target_domain AS domain,
                  (SELECT COUNT(*) FROM subdomains s WHERE s.target_domain = d.target_domain) AS subdomains,
                  (SELECT COUNT(*) FROM live_hosts l WHERE l.target_domain = d.target_domain) AS live,
                  (SELECT COUNT(*) FROM findings f WHERE f.target_domain = d.target_domain) AS findings,
                  (SELECT COUNT(*) FROM findings f WHERE f.target_domain = d.target_domain
                     AND f.risk_level IN ('high', 'critical')) AS high,
                  (SELECT MAX(started_at) FROM scans c WHERE c.target_domain = d.target_domain) AS last_scan
                FROM d ORDER BY last_scan IS NULL, last_scan DESC, domain""")]
        finally:
            conn.close()

    # ------------------------------------------------------------------ #
    # Scan history (for --diff)
    # ------------------------------------------------------------------ #
    def start_scan(self, target_domain: str, scan_type: str = "full") -> Tuple[int, bool]:
        """Record a scan run. Returns (scan_id, had_previous_scan)."""
        conn = self._get_connection()
        try:
            with conn:
                prev = conn.execute("SELECT COUNT(*) c FROM scans WHERE target_domain = ?",
                                    (target_domain,)).fetchone()["c"]
                # rows stored before scan history existed also count as a baseline
                prev = prev or conn.execute(
                    "SELECT (SELECT COUNT(*) FROM subdomains WHERE target_domain = ?)"
                    " + (SELECT COUNT(*) FROM archived_urls WHERE target_domain = ?) c",
                    (target_domain, target_domain)).fetchone()["c"]
                cur = conn.execute("INSERT INTO scans (target_domain, scan_type) VALUES (?, ?)",
                                   (target_domain, scan_type))
                return cur.lastrowid, bool(prev)
        finally:
            conn.close()

    def get_new_items(self, target_domain: str, scan_id: int) -> Dict[str, List[Dict[str, Any]]]:
        """Subdomains and archived URLs first seen in the given scan."""
        conn = self._get_connection()
        try:
            subs = conn.execute("SELECT * FROM subdomains WHERE target_domain = ? AND first_scan_id = ?"
                                " ORDER BY subdomain", (target_domain, scan_id)).fetchall()
            urls = conn.execute("SELECT * FROM archived_urls WHERE target_domain = ? AND first_scan_id = ?"
                                " ORDER BY url", (target_domain, scan_id)).fetchall()
            return {"subdomains": [dict(r) for r in subs], "urls": [dict(r) for r in urls]}
        finally:
            conn.close()

    # ------------------------------------------------------------------ #
    # Stats
    # ------------------------------------------------------------------ #
    def get_stats(self, target_domain: Optional[str] = None) -> Dict[str, Any]:
        conn = self._get_connection()
        try:
            cond, params = (" WHERE target_domain = ?", [target_domain]) if target_domain else ("", [])
            total = conn.execute(f"SELECT COUNT(*) c FROM findings{cond}", params).fetchone()["c"]
            by_type = {r["finding_type"]: r["c"] for r in
                       conn.execute(f"SELECT finding_type, COUNT(*) c FROM findings{cond} GROUP BY finding_type", params)}
            by_risk = {r["risk_level"]: r["c"] for r in
                       conn.execute(f"SELECT risk_level, COUNT(*) c FROM findings{cond} GROUP BY risk_level", params)}
            subs = conn.execute(f"SELECT COUNT(*) c FROM subdomains{cond}", params).fetchone()["c"]
            urls = conn.execute(f"SELECT COUNT(*) c FROM archived_urls{cond}", params).fetchone()["c"]
            return {"total": total, "by_type": by_type, "by_risk": by_risk,
                    "subdomains": subs, "archived_urls": urls}
        except sqlite3.Error as e:
            log.error("Failed to compute stats: %s", e)
            return {"total": 0, "by_type": {}, "by_risk": {}, "subdomains": 0, "archived_urls": 0}
        finally:
            conn.close()
