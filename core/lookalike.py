"""Lookalike / typosquat domains: generate permutations of the target and check which are
registered, over public DNS-over-HTTPS (passive: nothing is sent to the target or to the
lookalikes' own servers). Registered lookalikes with mail servers are the phishing risk.

A lookalike on the same nameservers as the target is probably a defensive registration by
the owner, so it is scored low and labelled as such.
"""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

import requests

from core.dnsintel import doh, rdap
from core.risk import level_for

log = logging.getLogger("osint_recon.lookalike")

KEYBOARD = {  # QWERTY neighbours
    "q": "wa", "w": "qes", "e": "wrd", "r": "etf", "t": "ryg", "y": "tuh", "u": "yij", "i": "uok", "o": "ipl",
    "p": "ol", "a": "qsz", "s": "awdz", "d": "sefx", "f": "drgc", "g": "fthv", "h": "gyjb", "j": "hukn",
    "k": "jilm", "l": "kop", "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb", "b": "vghn", "n": "bhjm", "m": "njk",
    "1": "2q", "2": "13w", "3": "24e", "4": "35r", "5": "46t", "6": "57y", "7": "68u", "8": "79i", "9": "80o", "0": "9p",
}
GLYPHS = {"o": ["0"], "0": ["o"], "l": ["1", "i"], "1": ["l"], "i": ["1", "l"], "m": ["rn"], "w": ["vv"],
          "e": ["3"], "a": ["4"], "s": ["5"], "g": ["9"], "b": ["8"], "d": ["cl"]}
CYRILLIC = {"a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "x": "х", "y": "у"}  # look identical in most fonts
TLDS = ("com", "net", "org", "co", "io", "in", "info", "biz", "app", "dev", "xyz", "online", "site", "shop", "us", "co.in")


def split(domain: str) -> tuple:
    """'shop.example.co.in' -> ('example', 'co.in'); good enough for common TLDs."""
    parts = domain.lower().split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "net", "org", "ac", "gov") and len(parts[-1]) == 2:
        return parts[-3], ".".join(parts[-2:])
    return parts[-2], parts[-1]


def permutations(domain: str) -> Dict[str, str]:
    """{candidate domain: technique}. Excludes the domain itself and invalid labels."""
    name, tld = split(domain)
    out: Dict[str, str] = {}

    def add(label: str, kind: str, t: str = tld):
        cand = f"{label}.{t}"
        if label and cand != f"{name}.{tld}" and not label.startswith("-") and not label.endswith("-") and len(label) <= 63:
            out.setdefault(cand, kind)

    for i in range(len(name)):
        add(name[:i] + name[i + 1:], "omission")
        add(name[:i] + name[i] + name[i:], "repetition")
        for k in KEYBOARD.get(name[i], ""):
            add(name[:i] + k + name[i + 1:], "keyboard typo")
        for g in GLYPHS.get(name[i], []):
            add(name[:i] + g + name[i + 1:], "lookalike characters")
        if name[i] in CYRILLIC:
            try:
                add((name[:i] + CYRILLIC[name[i]] + name[i + 1:]).encode("idna").decode(), "homoglyph (IDN)")
            except UnicodeError:
                pass
        if i < len(name) - 1:
            add(name[:i] + name[i + 1] + name[i] + name[i + 2:], "transposition")
        if 0 < i:
            add(name[:i] + "-" + name[i:], "hyphenation")
    if "rn" in name:
        add(name.replace("rn", "m"), "lookalike characters")
    for t in TLDS:
        if t != tld:
            add(name, "TLD swap", t)
    for w in ("login", "secure", "account", "support", "my", "online"):
        add(f"{name}-{w}", "keyword")
        add(f"{w}-{name}", "keyword")
    return out


def check(candidate: str, session: requests.Session) -> Optional[Dict[str, Any]]:
    """None if unregistered (or the lookup failed); else its NS / A / MX."""
    ns = doh(candidate, "NS", session)
    a = doh(candidate, "A", session)
    if not ns and not a:
        return None
    return {"ns": sorted(n.rstrip(".").lower() for n in ns or []), "a": a or [],
            "mx": [m for m in (doh(candidate, "MX", session) or []) if m.split()[-1] != "."]}


def score(info: Dict[str, Any], target_ns: Set[str], created_days: Optional[int]) -> tuple:
    if target_ns and set(info["ns"]) & target_ns:
        return 10, "same nameservers as the target: probably a defensive registration by the owner"
    s, why = 25, ["registered"]
    if info["a"]:
        s, why = 40, ["resolves to " + ", ".join(info["a"][:3])]
    if info["mx"]:
        s = max(s, 55)
        why.append("has mail servers (can send/receive phishing mail)")
    if created_days is not None and created_days <= 90:
        s += 15
        why.append(f"registered {created_days} days ago")
    return min(s, 85), "; ".join(why)


def analyze(db, domain: str, cfg: Dict[str, Any], session: Optional[requests.Session] = None,
            now: Optional[datetime] = None) -> int:
    s = session or requests.Session()
    now = now or datetime.now(timezone.utc)
    cands = permutations(domain)
    limit = int(cfg.get("max_candidates", 400))
    names = list(cands)[:limit]
    log.info("Lookalikes: checking %d of %d permutations of %s", len(names), len(cands), domain)
    target_ns = set(n.rstrip(".").lower() for n in doh(domain, "NS", s) or [])
    with ThreadPoolExecutor(max_workers=int(cfg.get("workers", 16))) as pool:
        results = dict(zip(names, pool.map(lambda c: check(c, s), names)))
    live = {c: i for c, i in results.items() if i}
    rdap_budget = int(cfg.get("rdap_lookups", 15))  # registries rate-limit RDAP hard
    findings = []
    for c, info in sorted(live.items(), key=lambda kv: (not kv[1]["mx"], not kv[1]["a"], kv[0])):
        reg = None
        if rdap_budget > 0 and not (target_ns and set(info["ns"]) & target_ns):
            rdap_budget -= 1
            reg = rdap(c, s)
        created = None
        if reg and reg.get("created"):
            try:
                created = (now - datetime.fromisoformat(reg["created"].replace("Z", "+00:00"))).days
            except ValueError:
                pass
        sc, why = score(info, target_ns, created)
        shown = c.encode().decode("idna") if c.startswith("xn--") or ".xn--" in c else c
        findings.append({
            "finding_type": "lookalike_domain", "score": sc, "risk_level": level_for(sc),
            "summary": f"Lookalike {shown}{' (' + c + ')' if shown != c else ''}: {why}",
            "key": f"lookalike:{c}",
            "details": {k: v for k, v in {
                "domain": c, "technique": cands[c], "ns": ", ".join(info["ns"]), "a": ", ".join(info["a"]),
                "mx": ", ".join(info["mx"]), "registrar": (reg or {}).get("registrar", ""),
                "created": (reg or {}).get("created", ""),
                "evidence": "public DNS (NS/A/MX) over DoH" + (" + RDAP" if reg else "")}.items() if v}})
    for f in findings:
        db.save_finding(target_domain=domain, finding_type=f["finding_type"], source_module="core.lookalike",
                        summary=f["summary"], details=f["details"], risk_level=f["risk_level"],
                        risk_score=f["score"], key=f["key"])
    log.info("Lookalikes: %d registered of %d checked", len(findings), len(names))
    return len(findings)
