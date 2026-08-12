"""Data models — typed wrappers for database rows."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass
class Finding:
    """A single intelligence finding."""

    id: int
    target_domain: str
    finding_type: str
    source_module: str
    summary: str
    risk_level: str
    risk_score: int
    timestamp: str = ""
    details: Dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_row(cls, row: Dict[str, Any]) -> "Finding":
        return cls(
            id=row["id"],
            target_domain=row["target_domain"],
            finding_type=row["finding_type"],
            source_module=row["source_module"],
            summary=row["summary"],
            risk_level=row["risk_level"],
            risk_score=row["risk_score"],
            timestamp=row.get("timestamp", ""),
        )


@dataclass
class Subdomain:
    id: int
    target_domain: str
    subdomain: str
    resolved_ips: str = ""
    first_seen: str = ""

    @classmethod
    def from_row(cls, row: Dict[str, Any]) -> "Subdomain":
        return cls(
            id=row["id"],
            target_domain=row["target_domain"],
            subdomain=row["subdomain"],
            resolved_ips=row.get("resolved_ips", ""),
            first_seen=row.get("first_seen", ""),
        )


@dataclass
class ArchivedUrl:
    id: int
    target_domain: str
    url: str
    interesting: bool = False
    first_seen: str = ""

    @classmethod
    def from_row(cls, row: Dict[str, Any]) -> "ArchivedUrl":
        return cls(
            id=row["id"],
            target_domain=row["target_domain"],
            url=row["url"],
            interesting=bool(row.get("interesting", 0)),
            first_seen=row.get("first_seen", ""),
        )
