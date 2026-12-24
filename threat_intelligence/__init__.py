"""Live/public threat intelligence collectors.

Separation of evidence classes is deliberate and must not be collapsed:
  verified_phishing      - community-verified phishing URLs
  malware_urls           - malware distribution URLs (NOT phishing)
  suspicious_unverified  - automated feed output with no per-URL verification
  popularity_baseline    - popularity rank, NOT a safety certificate
  government_advisory    - narrative advisory metadata, NOT labelled records
"""
from __future__ import annotations
from dataclasses import dataclass, field, asdict
from typing import Any

from datasets.downloaders import utcnow


@dataclass
class FeedResult:
    name: str
    category: str
    status: str = "pending"      # ok | failed | disabled | partial
    records: list[dict[str, Any]] = field(default_factory=list)
    record_count: int = 0
    source_url: str = ""
    collected_at: str = field(default_factory=utcnow)
    verification_status: str = "unverified"
    confidence: float = 0.0
    download: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    notes: str = ""

    def as_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("records", None)
        d["record_count"] = len(self.records)
        return d

    def finish(self) -> "FeedResult":
        self.record_count = len(self.records)
        if self.records and self.status == "pending":
            self.status = "ok"
        return self
