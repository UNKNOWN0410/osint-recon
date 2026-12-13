"""Telegram commands for the dashboard: /scan, /status, /domains, /findings, /help.

Runs as a thread inside the dashboard service. It only answers the configured
chat ID and only starts passive scans; active tools stay behind the dashboard's
"authorized" checkbox so a stolen Telegram account can't launch attacks.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Dict

import requests

from core import monitor
from database.handler import DatabaseHandler
from web.jobs import SCAN_TYPES, JobError, Jobs

log = logging.getLogger("osint_recon.telegram")

HELP = ("osint-recon bot (passive only)\n"
        "/scan <domain> [type]: start a scan. Types: " + ", ".join(SCAN_TYPES) + " (default full)\n"
        "/status: last 5 scans\n"
        "/domains: domains in the database\n"
        "/findings <domain>: top 10 findings\n"
        "You get a message here when each scan finishes.\n"
        "Active tools (probe, fuzz, js, nuclei) are only on the dashboard.")


def handle(text: str, jobs: Jobs, db: DatabaseHandler) -> str:
    """Reply to one command. Pure apart from jobs/db, so it's easy to test."""
    parts = text.strip().split()
    if not parts:
        return HELP
    cmd, args = parts[0].split("@")[0].lower(), parts[1:]
    if cmd == "/scan":
        if not args:
            return "Usage: /scan example.com [type]"
        scan_type = args[1].lower() if len(args) > 1 else "full"
        try:
            job_id = jobs.start("scan", args[0], {"type": scan_type})
        except JobError as e:
            return f"Not started: {e}"
        return f"Scan #{job_id} started: {args[0].lower()} ({scan_type}). I'll message you when it's done."
    if cmd == "/status":
        rows = jobs.list(limit=5)
        return "\n".join(f"#{j['id']} {j['status']}: {j['argv']}" for j in rows) or "No scans yet."
    if cmd == "/domains":
        rows = db.get_domains()
        return "\n".join(f"{d['domain']}: {d['findings']} findings, {d['high']} high+" for d in rows) or "No domains yet."
    if cmd == "/findings":
        if not args:
            return "Usage: /findings example.com"
        rows = sorted(db.get_findings(target_domain=args[0].lower(), limit=1000),
                      key=lambda f: -(f.get("risk_score") or 0))[:10]
        return "\n".join(f"[{f['risk_level']}] {f['summary']}" for f in rows) or f"No findings for {args[0]}."
    return HELP


def poll(cfg: Dict[str, Any], jobs: Jobs, db: DatabaseHandler, stop: threading.Event) -> None:
    tg = cfg.get("telegram", {})
    token, chat = tg.get("bot_token", ""), str(tg.get("chat_id", ""))
    url, offset, started = f"https://api.telegram.org/bot{token}", None, time.time()
    while not stop.is_set():
        try:
            r = requests.get(f"{url}/getUpdates", params={"timeout": 50, "offset": offset}, timeout=60)
            updates = r.json().get("result", []) if r.status_code == 200 else []
            if r.status_code != 200:
                log.warning("getUpdates returned %s", r.status_code)
                stop.wait(30)
        except (requests.RequestException, ValueError) as e:
            log.warning("Telegram poll failed: %s", str(e).replace(token, "<token>"))
            stop.wait(30)
            continue
        for u in updates:
            offset = u["update_id"] + 1
            m = u.get("message") or {}
            # only the owner's chat, and nothing queued from before this start
            if str((m.get("chat") or {}).get("id")) != chat or m.get("date", 0) < started or not m.get("text"):
                continue
            try:
                reply = handle(m["text"], jobs, db)
            except Exception as e:  # one bad command must not kill the bot
                log.warning("command failed: %s", e)
                reply = "That command failed; check the dashboard."
            monitor.telegram_send(cfg, reply)


def start(cfg: Dict[str, Any], jobs: Jobs, db: DatabaseHandler) -> threading.Event | None:
    tg = cfg.get("telegram", {})
    if not (tg.get("bot_token") and tg.get("chat_id")):
        return None
    stop = threading.Event()
    threading.Thread(target=poll, args=(cfg, jobs, db, stop), daemon=True, name="telegram-bot").start()
    return stop
