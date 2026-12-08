"""Risk scoring engine — data-driven severity assessment for findings.

Replaces the old hardcoded "files are always medium" logic with a
keyword/pattern-based scorer that explains its reasoning.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

# finding_type -> base severity (0-100)
TYPE_BASE: Dict[str, int] = {
    "exposed_file": 40,
    "exposed_config": 80,
    "backup_file": 75,
    "admin_panel": 55,
    "subdomain": 20,
    "archived_url": 35,
}

# (regex, label, delta) — matched against url + title + snippet
PATTERNS: List[Tuple[re.Pattern, str, int]] = [
    (re.compile(r"\.env([\?/]|$)", re.I), "env file", 30),
    (re.compile(r"(api[_-]?key|apikey|secret|token|password|passwd|credential)", re.I), "credential keyword", 25),
    (re.compile(r"\.(sql|dump|bak|old|zip|tar\.gz|7z|rar)([\?/]|$)", re.I), "archive/dump", 20),
    (re.compile(r"config\.(php|js|json|yaml|yml|xml|ini)", re.I), "config file", 20),
    (re.compile(r"\.git([\?/]|$)", re.I), "git metadata", 40),
    (re.compile(r"\.aws|s3\.amazonaws|\.pem|id_rsa|\.key([\?/]|$)", re.I), "private key/cloud", 45),
    (re.compile(r"admin|login|dashboard|control", re.I), "admin surface", 15),
    # letter/digit lookarounds, not \b: "db_backup" must match, "device"/"golden" must not
    (re.compile(r"(?<![a-z0-9])(backup|old|temp|test|dev|staging)(?![a-z0-9])", re.I), "stale/dev asset", 10),
    (re.compile(r"\.(php|asp|aspx|jsp)([\?/]|$)", re.I), "server-side script", 5),
]

LEVELS = [("critical", 85), ("high", 65), ("medium", 40), ("low", 0)]


def level_for(score: int) -> str:
    return next(name for name, threshold in LEVELS if score >= threshold)


def score_finding(finding_type: str, details: Dict[str, Any]) -> Dict[str, Any]:
    """Score a finding and return {'score': int, 'risk_level': str, 'reasons': [str]}."""
    score = TYPE_BASE.get(finding_type, 30)
    reasons: List[str] = []

    haystack = " ".join(str(v) for v in details.values())
    for pattern, label, delta in PATTERNS:
        if pattern.search(haystack):
            score += delta
            reasons.append(label)

    score = max(0, min(100, score))
    level = level_for(score)

    if not reasons:
        reasons.append("no specific risk indicators (base type score)")

    return {"score": score, "risk_level": level, "reasons": reasons}
