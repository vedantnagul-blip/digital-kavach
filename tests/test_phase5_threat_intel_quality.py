"""Phase 5 threat-intelligence quality and safety regressions."""

from datetime import UTC, datetime

import pytest

from datasets.threat_intel_quality import (
    IndicatorValidationError,
    deduplicate_indicators,
    feed_replacement_allowed,
    normalize_feed,
    normalize_indicator,
)

NOW = datetime(2026, 12, 22, tzinfo=UTC)


def test_url_indicator_is_normalized_and_keeps_url_scope():
    item = normalize_indicator(
        {
            "indicator_type": "url",
            "value": "https://Example.com/login?next=home",
            "category": "verified_phishing",
            "verification_status": "verified",
            "confidence": 0.95,
        },
        source="phishtank",
        now=NOW,
    )
    assert item["indicator_type"] == "url"
    assert item["value"] == "https://example.com/login?next=home"
    assert item["domain"] == "example.com"


def test_url_evidence_cannot_be_mislabeled_as_domain_evidence():
    with pytest.raises(IndicatorValidationError, match="not valid for url"):
        normalize_indicator(
            {
                "indicator_type": "url",
                "value": "https://example.com/bad",
                "category": "verified_phishing_domain",
            },
            source="feed",
            now=NOW,
        )


def test_domain_indicator_reduces_subdomain_to_registered_domain():
    item = normalize_indicator(
        {
            "indicator_type": "domain",
            "value": "login.accounts.example.com",
            "category": "verified_phishing_domain",
        },
        source="curated",
        now=NOW,
    )
    assert item["value"] == "example.com"


@pytest.mark.parametrize(
    "value",
    [
        "example.com/path",
        "https://example.com",
        "user@example.com",
        "localhost",
        "-bad.example.com",
        "bad..example.com",
    ],
)
def test_domain_indicator_rejects_url_or_malformed_hostname(value):
    with pytest.raises(IndicatorValidationError):
        normalize_indicator(
            {"indicator_type": "domain", "value": value, "category": "verified_phishing_domain"},
            source="feed",
            now=NOW,
        )


def test_url_requires_http_scheme_and_rejects_credentials():
    for value in ("example.com/path", "ftp://example.com/a", "https://user:pass@example.com"):
        with pytest.raises(IndicatorValidationError):
            normalize_indicator(
                {"indicator_type": "url", "value": value, "category": "verified_phishing"},
                source="feed",
                now=NOW,
            )


def test_expired_indicator_is_marked_expired():
    item = normalize_indicator(
        {
            "indicator_type": "url",
            "value": "https://example.com/login",
            "category": "verified_phishing",
            "verification_status": "verified",
            "expires_at": "2026-12-21T00:00:00Z",
        },
        source="feed",
        now=NOW,
    )
    assert item["expired"] is True
    assert item["verification_status"] == "expired"


def test_naive_timestamps_are_rejected():
    with pytest.raises(IndicatorValidationError, match="timezone"):
        normalize_indicator(
            {
                "indicator_type": "url",
                "value": "https://example.com/login",
                "category": "verified_phishing",
                "expires_at": "2026-12-30T00:00:00",
            },
            source="feed",
            now=NOW,
        )


def test_deduplication_keeps_url_and_domain_evidence_separate():
    records = [
        normalize_indicator(
            {
                "indicator_type": "url",
                "value": "https://example.com/a",
                "category": "verified_phishing",
                "confidence": 0.7,
            },
            source="feed-a",
            now=NOW,
        ),
        normalize_indicator(
            {
                "indicator_type": "url",
                "value": "https://example.com/a",
                "category": "verified_phishing",
                "confidence": 0.9,
            },
            source="feed-b",
            now=NOW,
        ),
        normalize_indicator(
            {
                "indicator_type": "domain",
                "value": "example.com",
                "category": "verified_phishing_domain",
                "confidence": 0.8,
            },
            source="curated",
            now=NOW,
        ),
    ]
    merged = deduplicate_indicators(records)
    assert len(merged) == 2
    url_item = next(row for row in merged if row["indicator_type"] == "url")
    assert url_item["confidence"] == 0.9
    assert url_item["sources"] == ["feed-a", "feed-b"]


def test_feed_batch_rejects_empty_or_excessively_invalid_data():
    with pytest.raises(IndicatorValidationError, match="empty"):
        normalize_feed([], source="feed", now=NOW)
    with pytest.raises(IndicatorValidationError, match="quality gate"):
        normalize_feed(
            [
                {"indicator_type": "url", "value": "bad", "category": "verified_phishing"},
                {"indicator_type": "url", "value": "also-bad", "category": "verified_phishing"},
            ],
            source="feed",
            now=NOW,
        )


def test_feed_batch_reports_invalid_rows_below_threshold():
    batch = normalize_feed(
        [
            {
                "indicator_type": "url",
                "value": "https://example.com/a",
                "category": "verified_phishing",
            },
            {"indicator_type": "url", "value": "not-a-url", "category": "verified_phishing"},
        ],
        source="feed",
        max_invalid_fraction=0.5,
        now=NOW,
    )
    assert batch["accepted_count"] == 1
    assert batch["invalid_count"] == 1


def test_feed_replacement_guard_rejects_empty_or_collapsed_updates():
    assert not feed_replacement_allowed(1000, 0)
    assert not feed_replacement_allowed(1000, 50)
    assert feed_replacement_allowed(1000, 200)
    assert feed_replacement_allowed(0, 1)
