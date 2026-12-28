"""Phase 5 threat-intelligence normalization and quality gates.
Offline and feed-agnostic. URL evidence remains URL-scoped; explicit domain
evidence remains domain-scoped. Absence from a feed is not a safety signal.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from datasets.preprocessing import normalize_url, registered_domain

URL_CATEGORIES = {"verified_phishing", "malware_urls", "suspicious_unverified"}
DOMAIN_CATEGORIES = {"verified_phishing_domain", "malware_domain"}
ALLOWED_STATUSES = {"verified", "unverified", "expired", "publisher_listed"}
_STATUS_RANK = {"unverified": 0, "publisher_listed": 1, "verified": 2, "expired": -1}


class IndicatorValidationError(ValueError):
    """Raised when a feed record cannot safely be normalized."""


def _parse_time(value: Any, field: str, *, optional: bool = True) -> datetime | None:
    if value in (None, "") and optional:
        return None
    if not isinstance(value, str):
        raise IndicatorValidationError(f"{field} must be an ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise IndicatorValidationError(f"{field} is not a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise IndicatorValidationError(f"{field} must include a timezone")
    return parsed.astimezone(UTC)


def _host_from_domain(value: str) -> str:
    raw = value.strip().rstrip(".").lower()
    if not raw or "://" in raw or any(ch in raw for ch in "/?#@"):
        raise IndicatorValidationError("domain must be a hostname, not a URL or path")
    try:
        parsed = urlsplit("//" + raw)
        host = parsed.hostname or ""
        if parsed.port is not None or parsed.username is not None or parsed.password is not None:
            raise IndicatorValidationError("domain must not contain credentials or a port")
    except ValueError as exc:
        raise IndicatorValidationError("domain hostname is malformed") from exc
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise IndicatorValidationError("domain hostname is not valid IDNA") from exc
    if not host or "." not in host or len(host) > 253:
        raise IndicatorValidationError("domain hostname is incomplete")
    labels = host.split(".")
    if any(
        not label
        or len(label) > 63
        or label.startswith("-")
        or label.endswith("-")
        or not all(c.isalnum() or c == "-" for c in label)
        for label in labels
    ):
        raise IndicatorValidationError("domain hostname contains invalid labels")
    result = registered_domain(host)
    if not result or "." not in result:
        raise IndicatorValidationError("domain has no recognizable registered-domain suffix")
    return result


def normalize_indicator(
    record: dict[str, Any], *, source: str | None = None, now: datetime | None = None
) -> dict[str, Any]:
    """Validate and normalize one explicit URL or domain indicator."""
    if not isinstance(record, dict):
        raise IndicatorValidationError("record must be an object")
    kind = str(record.get("indicator_type", "")).strip().lower()
    if kind not in {"url", "domain"}:
        raise IndicatorValidationError("indicator_type must explicitly be 'url' or 'domain'")
    category = str(record.get("category", "")).strip().lower()
    allowed = URL_CATEGORIES if kind == "url" else DOMAIN_CATEGORIES
    if category not in allowed:
        raise IndicatorValidationError(f"category {category!r} is not valid for {kind} evidence")
    source_name = str(source or record.get("source", "")).strip()
    if not source_name:
        raise IndicatorValidationError("source is required")
    raw_value = str(record.get("value", record.get(kind, ""))).strip()
    if not raw_value:
        raise IndicatorValidationError("indicator value is required")
    if kind == "url":
        try:
            parsed = urlsplit(raw_value)
            if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
                raise IndicatorValidationError(
                    "URL indicator must use HTTP or HTTPS and include a host"
                )
            if parsed.username is not None or parsed.password is not None:
                raise IndicatorValidationError(
                    "URL credentials are not accepted in threat indicators"
                )
            _ = parsed.port
        except ValueError as exc:
            raise IndicatorValidationError("URL indicator is malformed") from exc
        value = normalize_url(raw_value)
        host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        domain = registered_domain(host)
    else:
        value = _host_from_domain(raw_value)
        domain = value
    status = str(record.get("verification_status", "unverified")).strip().lower()
    if status not in ALLOWED_STATUSES:
        raise IndicatorValidationError(f"unsupported verification_status {status!r}")
    try:
        confidence = float(record.get("confidence", 0.0))
    except (TypeError, ValueError) as exc:
        raise IndicatorValidationError("confidence must be numeric") from exc
    if not 0.0 <= confidence <= 1.0:
        raise IndicatorValidationError("confidence must be between 0 and 1")
    collected = _parse_time(record.get("collected_at"), "collected_at")
    verified = _parse_time(record.get("verified_at"), "verified_at")
    expires = _parse_time(record.get("expires_at"), "expires_at")
    current = now or datetime.now(UTC)
    if current.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    expired = expires is not None and expires <= current.astimezone(UTC)
    if expired:
        status = "expired"
    key = f"{kind}:{value}"
    indicator_id = hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]
    return {
        "id": f"ti-{indicator_id}",
        "indicator_type": kind,
        "value": value,
        "normalized_value": value,
        "domain": domain,
        "category": category,
        "source": source_name,
        "confidence": confidence,
        "verification_status": status,
        "evidence_url": str(record.get("evidence_url", "")).strip(),
        "collected_at": (collected or current).astimezone(UTC).isoformat(),
        "verified_at": verified.isoformat() if verified else "",
        "expires_at": expires.isoformat() if expires else "",
        "expired": expired,
    }


def deduplicate_indicators(records: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate only identical (type, normalized value) indicators."""
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for original in records:
        item = dict(original)
        key = (item["indicator_type"], item["normalized_value"])
        prior = merged.get(key)
        if prior is None:
            item["sources"] = [item["source"]]
            merged[key] = item
            continue
        prior["confidence"] = max(float(prior["confidence"]), float(item["confidence"]))
        prior["sources"] = sorted(set(prior["sources"] + [item["source"]]))
        if _STATUS_RANK.get(item["verification_status"], 0) > _STATUS_RANK.get(
            prior["verification_status"], 0
        ):
            prior["verification_status"] = item["verification_status"]
        if item.get("verified_at") and item["verified_at"] > prior.get("verified_at", ""):
            prior["verified_at"] = item["verified_at"]
        if item.get("expires_at") and (
            not prior.get("expires_at") or item["expires_at"] > prior["expires_at"]
        ):
            prior["expires_at"] = item["expires_at"]
        if item.get("evidence_url") and item["evidence_url"] not in prior.get("evidence_urls", []):
            prior.setdefault("evidence_urls", []).append(item["evidence_url"])
        if item.get("expired") is False:
            prior["expired"] = False
    return list(merged.values())


def normalize_feed(
    records: Iterable[dict[str, Any]],
    *,
    source: str,
    max_invalid_fraction: float = 0.10,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Normalize a feed as a batch; reject empty or excessively malformed feeds."""
    if not 0.0 <= max_invalid_fraction < 1.0:
        raise ValueError("max_invalid_fraction must be in [0, 1)")
    accepted, errors, total = [], [], 0
    for total, record in enumerate(records, start=1):
        try:
            accepted.append(normalize_indicator(record, source=source, now=now))
        except IndicatorValidationError as exc:
            errors.append({"row": total, "error": str(exc)})
    if total == 0:
        raise IndicatorValidationError("feed is empty; refusing to replace existing intelligence")
    invalid_fraction = len(errors) / total
    if not accepted or invalid_fraction > max_invalid_fraction:
        raise IndicatorValidationError(
            f"feed quality gate rejected batch: {len(errors)}/{total} invalid records"
        )
    deduplicated = deduplicate_indicators(accepted)
    return {
        "source": source,
        "input_count": total,
        "accepted_count": len(accepted),
        "invalid_count": len(errors),
        "deduplicated_count": len(accepted) - len(deduplicated),
        "records": deduplicated,
        "errors": errors,
    }


def feed_replacement_allowed(
    previous_count: int, new_count: int, *, minimum_retention_ratio: float = 0.20
) -> bool:
    """Guard against accidental near-empty replacement of a populated feed."""
    if previous_count < 0 or new_count < 0:
        raise ValueError("record counts cannot be negative")
    if not 0.0 <= minimum_retention_ratio <= 1.0:
        raise ValueError("minimum_retention_ratio must be between 0 and 1")
    if new_count == 0:
        return False
    if previous_count == 0:
        return True
    return new_count >= previous_count * minimum_retention_ratio
