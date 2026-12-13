"""Active stage: live-host probing + screenshots (httpx), vulnerability templates (nuclei)
and content discovery (ffuf).

Unlike everything in `scan`, these send traffic to the target. Guard rails:
  - callers must pass an explicit authorization flag (enforced in the CLI)
  - hosts that resolve to private / loopback / link-local / CGNAT addresses are dropped,
    so a public name pointing at 10.x never makes this box scan its own network
  - per-domain exclude patterns from config (bug bounty out-of-scope lists)
  - nuclei runs without dos / fuzz / intrusive templates and with a rate limit
  - ffuf is rate-limited, auto-calibrated and capped in time per host
"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import urllib.parse
from typing import Any, Dict, List, Optional

from core.risk import level_for

log = logging.getLogger("osint_recon.active")

NUCLEI_SCORE = {"info": 10, "low": 30, "medium": 55, "high": 75, "critical": 90}
# paths that matter if ffuf finds them reachable
SENSITIVE_PATH = re.compile(
    r"(^|/)(\.git|\.env|\.svn|\.hg|\.DS_Store|\.htpasswd|wp-config|config\.(php|json|ya?ml)|"
    r"backups?|[^/]*\.(bak|sql|old|zip|tar|gz)$|phpinfo|server-status|actuator|swagger|"
    r"api-docs|graphql|admin|debug|console|ftp)", re.I)


class ActiveError(RuntimeError):
    pass


def excluded(host: str, patterns: List[str]) -> bool:
    return any(fnmatch.fnmatch(host.lower(), p.lower()) for p in patterns)


def public_only(hosts: List[str], allow_private: bool = False) -> List[str]:
    """Keep hosts whose every resolved address is globally routable."""
    keep = []
    for host in hosts:
        name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host  # drop :port, keep IPv6 intact
        try:
            ips = {ipaddress.ip_address(i[4][0].split("%")[0]) for i in socket.getaddrinfo(name, None)}
        except (OSError, ValueError):
            log.debug("%s does not resolve, skipped", host)
            continue
        if allow_private or all(ip.is_global for ip in ips):
            keep.append(host)
        else:
            log.warning("skipping %s: resolves to non-public address %s", host,
                        ", ".join(sorted(str(i) for i in ips if not i.is_global)))
    return keep


def find_tool(name: str, version_flag: str = "-version") -> str:
    """Return the binary path, insisting it is the ProjectDiscovery tool
    (on Kali /usr/bin/httpx is an unrelated Python HTTP client)."""
    path = shutil.which(name)
    if not path:
        raise ActiveError(f"{name} not found on PATH (Kali: apt install httpx-toolkit nuclei ffuf)")
    out = subprocess.run([path, version_flag], capture_output=True, text=True, timeout=60)
    text = (out.stdout + out.stderr).lower()
    # httpx-toolkit: "Current Version: v1.9.0"; nuclei: "Nuclei Engine Version: v3.11.1"; ffuf: "ffuf version: 2.1.0"
    if not re.search(r"projectdiscovery|(current|engine) version: v\d|ffuf version: \d", text):
        raise ActiveError(f"{path} is not the ProjectDiscovery tool; set active.httpx_bin / nuclei_bin")
    return path


def _run_jsonl(cmd: List[str], targets: List[str], timeout: int) -> List[Dict[str, Any]]:
    try:
        proc = subprocess.run(cmd, input="\n".join(targets) + "\n", capture_output=True,
                              text=True, encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ActiveError(f"{cmd[0]} timed out after {timeout}s")
    rows = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                rows.append(json.loads(line))
            except ValueError:
                log.debug("unparseable line: %s", line[:200])
    return rows


def _headers(cfg: Dict[str, Any]) -> List[str]:
    return [a for h in cfg.get("headers", []) for a in ("-H", h)]


def run_httpx(hosts: List[str], cfg: Dict[str, Any], screenshots: bool = False) -> List[Dict[str, Any]]:
    if not hosts:
        return []
    cmd = [find_tool(cfg.get("httpx_bin", "httpx-toolkit")), "-json", "-silent", "-nc",
           "-title", "-tech-detect", "-status-code", "-ip", "-server",
           "-rl", str(cfg.get("rate_limit", 10)), *_headers(cfg)]
    if screenshots:  # headless Chrome; PNGs land in <screenshot_dir>/screenshot/<host>/
        # httpx's 10s default writes 0-byte PNGs for slow SPAs (seen on Juice Shop on a Pi)
        cmd += ["-screenshot", "-srd", os.path.abspath(cfg.get("screenshot_dir", "screenshots")),
                "-st", str(cfg.get("screenshot_timeout", 30)), "-sid", str(cfg.get("screenshot_idle", 3))]
        if cfg.get("system_chrome", True):
            cmd.append("-system-chrome")
    log.info("httpx: probing %d hosts", len(hosts))
    return [parse_httpx(r) for r in _run_jsonl(cmd, hosts, int(cfg.get("timeout", 900)))]


def parse_httpx(r: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "url": r.get("url", ""),
        "host": r.get("input") or r.get("host", ""),
        "status_code": r.get("status_code"),
        "title": r.get("title", ""),
        "tech": ",".join(r.get("tech", []) or []),
        "webserver": r.get("webserver", ""),
        "ips": ",".join(r.get("a", []) or []),
        "screenshot": _real_file(r.get("screenshot_path") or ""),
    }


def _real_file(path: str) -> str:
    """httpx reports a path even when Chrome timed out and left an empty file."""
    if path and os.path.isfile(path) and os.path.getsize(path) > 0:
        return path
    if path:
        log.warning("screenshot failed (empty or missing): %s", path)
    return ""


def run_nuclei(urls: List[str], cfg: Dict[str, Any]) -> List[Dict[str, Any]]:
    if not urls:
        return []
    cmd = [find_tool(cfg.get("nuclei_bin", "nuclei")), "-jsonl", "-silent", "-nc", "-duc", "-or",
           "-severity", cfg.get("severity", "low,medium,high,critical"),
           "-exclude-tags", cfg.get("exclude_tags", "dos,fuzz,intrusive"),
           "-rl", str(cfg.get("rate_limit", 10)), "-c", str(cfg.get("concurrency", 5)), *_headers(cfg)]
    for t in cfg.get("templates", []):
        cmd += ["-t", t]
    log.info("nuclei: scanning %d URLs", len(urls))
    return [parse_nuclei(r) for r in _run_jsonl(cmd, urls, int(cfg.get("timeout", 3600)))]


def parse_nuclei(r: Dict[str, Any]) -> Dict[str, Any]:
    info = r.get("info", {})
    sev = str(info.get("severity", "info")).lower()
    score = NUCLEI_SCORE.get(sev, 10)
    matched = r.get("matched-at") or r.get("url", "")
    return {
        "finding_type": "nuclei",
        "score": score,
        "risk_level": level_for(score),
        "summary": f"{info.get('name', r.get('template-id', 'nuclei'))} [{sev}]",
        "details": {"url": matched, "template": r.get("template-id", ""), "severity": sev,
                    "evidence": f"nuclei template {r.get('template-id', '')} matched"},
    }


def run_ffuf(urls: List[str], cfg: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Content discovery on each live URL. One ffuf run per URL (ffuf takes one -u)."""
    if not urls:
        return []
    binary = find_tool(cfg.get("ffuf_bin", "ffuf"), version_flag="-V")
    wordlist = cfg.get("ffuf_wordlist", "/usr/share/seclists/Discovery/Web-Content/common.txt")
    if not os.path.isfile(wordlist):
        raise ActiveError(f"wordlist not found: {wordlist} (Kali: apt install seclists, or set active.ffuf_wordlist)")
    maxtime = int(cfg.get("ffuf_maxtime", 300))
    found = []
    for base in urls:
        cmd = [binary, "-u", base.rstrip("/") + "/FUZZ", "-w", wordlist, "-json", "-s", "-noninteractive",
               "-ac",  # auto-calibrate: drops the catch-all 200/404 pages that flood naive fuzzing
               "-mc", str(cfg.get("ffuf_match", "200,204,301,302,307,401,403")),
               "-rate", str(cfg.get("rate_limit", 10)), "-t", str(cfg.get("concurrency", 5)),
               "-maxtime", str(maxtime), *_headers(cfg)]
        log.info("ffuf: %s (max %ss)", base, maxtime)
        found += [parse_ffuf(r) for r in _run_jsonl(cmd, [], maxtime + 60)]
    return found


def parse_ffuf(r: Dict[str, Any]) -> Dict[str, Any]:
    url, status, length = r.get("url", ""), int(r.get("status", 0)), r.get("length", 0)
    path = urllib.parse.urlparse(url).path or "/"
    sensitive = bool(SENSITIVE_PATH.search(path))
    if sensitive:
        score = 75 if status in (200, 204) else 40
    else:
        score = 25 if status in (200, 204) else 15
    redirect = f" -> {r['redirectlocation']}" if r.get("redirectlocation") else ""
    return {
        "finding_type": "ffuf",
        "score": score,
        "risk_level": level_for(score),
        "summary": f"{path} reachable [{status}]{' (sensitive path)' if sensitive else ''}",
        "details": {"url": url, "status": status, "length": length,
                    "evidence": f"ffuf: HTTP {status}, {length} bytes{redirect}"},
    }


def save_findings(db, domain: str, findings: List[Dict[str, Any]]) -> int:
    """Store nuclei or ffuf findings; the key dedupes re-runs."""
    for f in findings:
        d = f["details"]
        db.save_finding(target_domain=domain, finding_type=f["finding_type"], source_module="core.active",
                        summary=f["summary"], details=d, risk_level=f["risk_level"], risk_score=f["score"],
                        key=f"{f['finding_type']}:{d.get('template', '')}:{d['url']}")
    return len(findings)


save_nuclei = save_findings  # older name, used by the monitor


def probe(db, domain: str, hosts: List[str], cfg: Dict[str, Any], scan_id: Optional[int] = None,
          allow_private: bool = False, screenshots: bool = False) -> List[Dict[str, Any]]:
    """Scope-filter hosts, run httpx, store live hosts. Returns the live rows."""
    patterns = cfg.get("exclude", {}).get(domain, [])
    in_scope = [h for h in hosts if not excluded(h, patterns)]
    if len(in_scope) < len(hosts):
        log.info("excluded %d out-of-scope host(s)", len(hosts) - len(in_scope))
    live = run_httpx(public_only(in_scope, allow_private), cfg, screenshots=screenshots)
    for row in live:
        db.save_live_host(domain, row, scan_id=scan_id)
    log.info("httpx: %d live", len(live))
    return live
