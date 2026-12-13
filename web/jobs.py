"""Background jobs for the dashboard: each one runs the osint-recon CLI itself, so the web
app never re-implements a scan. Arguments are a list (no shell) built only from validated
values. Jobs live in the scan database so the list survives a service restart."""

from __future__ import annotations

import logging
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
from typing import Any, Callable, Dict, List, Optional

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
HOST_RE = re.compile(r"^[a-z0-9.-]{1,253}(:\d{1,5})?$")
SCAN_TYPES = ("full", "subdomains", "dns", "ports", "lookalike", "wayback", "files", "configs", "backups", "admin")
ACTIVE = ("probe", "fuzz", "js", "nuclei")
MAX_RUNNING = 2

SCHEMA = """CREATE TABLE IF NOT EXISTS web_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL,
    tool TEXT NOT NULL,
    argv TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'running',
    exit_code INTEGER,
    started_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    finished_at DATETIME
)"""


class JobError(ValueError):
    pass


def valid_domain(domain: str) -> str:
    d = (domain or "").strip().lower().rstrip(".")
    if not DOMAIN_RE.match(d):
        raise JobError(f"not a valid domain: {domain!r}")
    return d


def build_argv(tool: str, domain: str, opts: Dict[str, Any]) -> List[str]:
    """Turn a form submission into CLI arguments, refusing anything unexpected."""
    if tool == "telegram_test":
        return ["monitor", "--telegram-test"]
    domain = valid_domain(domain)
    if tool == "scan":
        scan_type = opts.get("type", "full")
        if scan_type not in SCAN_TYPES:
            raise JobError(f"unknown scan type {scan_type!r}")
        return ["scan", domain, "--type", scan_type]
    if tool == "report":
        return ["report", domain]
    if tool not in ACTIVE:
        raise JobError(f"unknown tool {tool!r}")
    if not opts.get("authorized"):
        raise JobError("active tools need the 'I am authorized to test this target' box ticked")
    argv = [tool, domain, "--authorized"]
    if tool == "probe":
        hosts = [h.strip().lower() for h in (opts.get("hosts") or "").split(",") if h.strip()]
        if any(not HOST_RE.match(h) for h in hosts):
            raise JobError("hosts must be host or host:port, comma separated")
        if hosts:
            argv += ["--hosts", ",".join(hosts)]
        if opts.get("allow_private"):
            argv.append("--allow-private")
        if opts.get("screenshots"):
            argv.append("--screenshots")
    return argv


def cli_path() -> List[str]:
    exe = shutil.which("osint-recon", path=os.path.dirname(sys.executable)) or shutil.which("osint-recon")
    return [exe] if exe else [sys.executable, "-c", "import cli; cli.main()"]


class Jobs:
    def __init__(self, db_path: str, log_dir: str, workdir: str,
                 notify: Optional[Callable[[Dict[str, Any]], None]] = None):
        self.db_path, self.log_dir, self.workdir, self.notify = db_path, log_dir, workdir, notify
        os.makedirs(log_dir, exist_ok=True)
        with self._conn() as c:
            c.execute(SCHEMA)
            # a restart kills running children; don't leave them "running" forever
            c.execute("UPDATE web_jobs SET status = 'interrupted' WHERE status = 'running'")

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.db_path, timeout=30)
        c.row_factory = sqlite3.Row
        return c

    def log_path(self, job_id: int) -> str:
        return os.path.join(self.log_dir, f"job-{int(job_id)}.log")

    def list(self, limit: int = 100, domain: Optional[str] = None) -> List[Dict[str, Any]]:
        q, p = "SELECT * FROM web_jobs", []
        if domain:
            q, p = q + " WHERE domain = ?", [domain]
        with self._conn() as c:
            return [dict(r) for r in c.execute(q + " ORDER BY id DESC LIMIT ?", [*p, limit])]

    def get(self, job_id: int) -> Optional[Dict[str, Any]]:
        with self._conn() as c:
            r = c.execute("SELECT * FROM web_jobs WHERE id = ?", (job_id,)).fetchone()
            return dict(r) if r else None

    def read_log(self, job_id: int, max_bytes: int = 200_000) -> str:
        try:
            with open(self.log_path(job_id), "rb") as f:
                f.seek(0, os.SEEK_END)
                f.seek(max(0, f.tell() - max_bytes))
                return f.read().decode("utf-8", "replace")
        except OSError:
            return ""

    def start(self, tool: str, domain: str, opts: Dict[str, Any]) -> int:
        argv = build_argv(tool, domain, opts)
        with self._conn() as c:
            if c.execute("SELECT COUNT(*) FROM web_jobs WHERE status = 'running'").fetchone()[0] >= MAX_RUNNING:
                raise JobError(f"{MAX_RUNNING} jobs already running; wait for one to finish")
            job_id = c.execute("INSERT INTO web_jobs (domain, tool, argv) VALUES (?, ?, ?)",
                               ("-" if tool == "telegram_test" else argv[1], tool, " ".join(argv))).lastrowid
        threading.Thread(target=self._run, args=(job_id, argv), daemon=True).start()
        return job_id

    def _run(self, job_id: int, argv: List[str]) -> None:
        env = {**os.environ, "COLUMNS": "120", "PYTHONIOENCODING": "utf-8", "NO_COLOR": "1"}
        code = -1
        try:
            with open(self.log_path(job_id), "wb") as log:
                code = subprocess.run(cli_path() + argv, stdout=log, stderr=subprocess.STDOUT,
                                      stdin=subprocess.DEVNULL, cwd=self.workdir, env=env).returncode
        except OSError as e:
            with open(self.log_path(job_id), "a", encoding="utf-8") as log:
                log.write(f"\nfailed to start: {e}\n")
        with self._conn() as c:
            c.execute("UPDATE web_jobs SET status = ?, exit_code = ?, finished_at = CURRENT_TIMESTAMP WHERE id = ?",
                      ("done" if code == 0 else "failed", code, job_id))
        if self.notify and argv[:2] != ["monitor", "--telegram-test"]:
            try:
                self.notify(self.get(job_id))
            except Exception as e:  # a failed alert must never break the job record
                logging.getLogger("osint_recon.web").warning("job notification failed: %s", e)
