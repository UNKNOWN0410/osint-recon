"""Recon monitor: re-scan a watch list, alert on what is new, and (only for domains
marked `active`) probe + nuclei the *new* hosts. Meant for cron on the Pi.

Watch list format, one domain per line:
    example.com            # passive only (crt.sh, certspotter, wayback, ...)
    target.com active      # also httpx + nuclei on newly found hosts (in-scope only!)
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Tuple

import requests

from core import active
from core.evidence import url_evidence

log = logging.getLogger("osint_recon.monitor")

TG_LIMIT = 4000  # Telegram caps a message at 4096 characters


def parse_watchlist(text: str) -> List[Tuple[str, bool]]:
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        out.append((parts[0].lower(), len(parts) > 1 and parts[1].lower() == "active"))
    return out


def telegram_send(cfg: Dict[str, Any], text: str) -> bool:
    tg = cfg.get("telegram", {})
    token, chat = tg.get("bot_token", ""), tg.get("chat_id", "")
    if not (token and chat):
        log.info("Telegram not configured (TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID); message:\n%s", text)
        return False
    if len(text) > TG_LIMIT:
        text = text[: TG_LIMIT - 20] + "\n… (truncated)"
    try:
        r = requests.post(f"https://api.telegram.org/bot{token}/sendMessage",
                          data={"chat_id": chat, "text": text, "disable_web_page_preview": "true"},
                          timeout=20)
        if r.status_code != 200:
            log.warning("Telegram returned %s", r.status_code)
        return r.status_code == 200
    except requests.RequestException as e:
        # the exception text contains the URL, which contains the bot token
        log.warning("Telegram send failed: %s", str(e).replace(token, "<token>"))
        return False


def build_message(domain: str, baseline: bool, new: Dict[str, List[Dict]], findings: List[Dict]) -> str:
    if baseline:
        return (f"osint-recon: baseline recorded for {domain} "
                f"({len(new['subdomains'])} subdomains, {len(new['urls'])} URLs)")
    lines = [f"osint-recon: changes on {domain}"]
    if new["subdomains"]:
        lines.append(f"\nNew subdomains ({len(new['subdomains'])}):")
        lines += [f"+ {r['subdomain']}" for r in new["subdomains"][:50]]
    if findings:
        lines.append(f"\nFindings ({len(findings)}):")
        lines += [f"[{f['risk_level']}] {f['summary']} {f['details'].get('url') or f['details'].get('host', '')}"
                  for f in sorted(findings, key=lambda f: -f["score"])[:30]]
    if new["urls"]:
        lines.append(f"\nNew archived URLs: {len(new['urls'])}")
    return "\n".join(lines)


def run(cfg: Dict[str, Any], db, watchlist: List[Tuple[str, bool]],
        scan: Callable[[str], Tuple[int, bool]]) -> List[str]:
    """`scan(domain)` runs the passive scan and returns (scan_id, had_previous). Returns messages sent."""
    sent = []
    acfg = cfg.get("active", {})
    for domain, is_active in watchlist:
        scan_id, had_previous = scan(domain)
        new = db.get_new_items(domain, scan_id)
        findings: List[Dict[str, Any]] = []
        if had_previous:
            findings = [f for r in new["urls"] for f in url_evidence(r["url"])]
            if is_active and new["subdomains"]:
                try:
                    live = active.probe(db, domain, [r["subdomain"] for r in new["subdomains"]],
                                        acfg, scan_id=scan_id)
                    nuc = active.run_nuclei([r["url"] for r in live], acfg)
                    active.save_nuclei(db, domain, nuc)
                    findings += nuc
                except active.ActiveError as e:
                    log.error("active stage failed for %s: %s", domain, e)
            if not (new["subdomains"] or findings):
                log.info("%s: nothing new", domain)
                continue
        msg = build_message(domain, not had_previous, new, findings)
        telegram_send(cfg, msg)
        sent.append(msg)
    return sent
