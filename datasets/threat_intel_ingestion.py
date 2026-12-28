"""Safe adapters from publisher-specific threat feeds into the Phase 5 schema.

Publisher status strings are mapped explicitly. Automated OpenPhish rows are
never upgraded to verified, and URLhaus malware evidence remains malware.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from typing import Any

from datasets.threat_intel_quality import IndicatorValidationError, normalize_feed

_FEEDS = {
    "phishtank": {
        "category": "verified_phishing",
        "publisher_status": "community_verified",
        "canonical_status": "verified",
        "confidence": 0.95,
    },
    "urlhaus": {
        "category": "malware_urls",
        "publisher_status": "feed_reported",
        "canonical_status": "publisher_listed",
        "confidence": 0.90,
    },
    "openphish": {
        "category": "suspicious_unverified",
        "publisher_status": "unverified_automated",
        "canonical_status": "unverified",
        "confidence": 0.60,
    },
}


def normalize_publisher_feed(
    feed_name: str,
    records: Iterable[dict[str, Any]],
    *,
    max_invalid_fraction: float = 0.10,
    now=None,
) -> dict[str, Any]:
    """Validate records while retaining the publisher's evidence semantics."""
    key = feed_name.strip().lower()
    if key not in _FEEDS:
        raise IndicatorValidationError(f"unsupported threat feed {feed_name!r}")
    policy = _FEEDS[key]
    adapted = []
    for row in records:
        if not isinstance(row, dict):
            adapted.append(row)
            continue
        # A publisher's explicit category/status must agree with its feed policy.
        category = str(row.get("category") or policy["category"]).strip().lower()
        publisher_status = (
            str(row.get("verification_status") or policy["publisher_status"]).strip().lower()
        )
        if category != policy["category"] or publisher_status != policy["publisher_status"]:
            adapted.append({"_invalid_feed_record": True})
            continue
        url = row.get("url", row.get("value", ""))
        adapted.append(
            {
                "indicator_type": "url",
                "value": url,
                "category": policy["category"],
                "verification_status": policy["canonical_status"],
                "confidence": row.get("confidence", policy["confidence"]),
                "source": row.get("source") or key,
                "evidence_url": row.get("evidence_url", ""),
                "collected_at": row.get("collected_at", ""),
                "expires_at": row.get("expires_at", ""),
                "publisher_id": row.get("id", ""),
                "version": row.get("version", "1"),
            }
        )
    # Sentinel rows intentionally fail the normalizer and count against the
    # invalid-row threshold rather than being silently accepted.
    for row in adapted:
        if isinstance(row, dict) and row.get("_invalid_feed_record"):
            row.clear()
    batch = normalize_feed(adapted, source=key, max_invalid_fraction=max_invalid_fraction, now=now)
    # Include category in the DB key so one URL may carry distinct evidence
    # classes from different feeds without replacing a phishing row with malware.
    for item in batch["records"]:
        digest = hashlib.sha256(
            f"{item['indicator_type']}:{item['normalized_value']}:{item['category']}".encode()
        ).hexdigest()[:24]
        item["id"] = f"ti-{digest}"
        item["url"] = item["value"]
    return batch


def ingest_publisher_feed(
    feed_name: str,
    records: Iterable[dict[str, Any]],
    *,
    repository=None,
    max_invalid_fraction: float = 0.10,
    now=None,
) -> dict[str, Any]:
    """Quality-gate a collected feed and idempotently upsert accepted indicators."""
    batch = normalize_publisher_feed(
        feed_name, records, max_invalid_fraction=max_invalid_fraction, now=now
    )
    if repository is None:
        from database.repository import Repository

        repository = Repository()
    saved = repository.bulk_threat_indicators(batch["records"])
    return {k: v for k, v in batch.items() if k != "records"} | {
        "saved_count": saved,
        "records": batch["records"],
    }
