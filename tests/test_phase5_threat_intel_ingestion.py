"""Publisher adapter and DB ingestion contract tests."""

from datetime import UTC, datetime

import pytest

from datasets.threat_intel_ingestion import ingest_publisher_feed, normalize_publisher_feed
from datasets.threat_intel_quality import IndicatorValidationError

NOW = datetime(2026, 12, 22, tzinfo=UTC)


@pytest.mark.parametrize(
    "feed,category,publisher,canonical",
    [
        ("phishtank", "verified_phishing", "community_verified", "verified"),
        ("urlhaus", "malware_urls", "feed_reported", "publisher_listed"),
        ("openphish", "suspicious_unverified", "unverified_automated", "unverified"),
    ],
)
def test_publisher_statuses_are_mapped_without_upgrading_evidence(
    feed, category, publisher, canonical
):
    batch = normalize_publisher_feed(
        feed,
        [
            {
                "url": "https://example.com/login",
                "category": category,
                "verification_status": publisher,
            }
        ],
        now=NOW,
    )
    assert batch["accepted_count"] == 1
    assert batch["records"][0]["verification_status"] == canonical
    assert batch["records"][0]["category"] == category


def test_openphish_is_never_mapped_to_verified():
    batch = normalize_publisher_feed(
        "openphish",
        [
            {
                "url": "https://example.com/login",
                "category": "suspicious_unverified",
                "verification_status": "unverified_automated",
            }
        ],
        now=NOW,
    )
    assert batch["records"][0]["verification_status"] == "unverified"


def test_feed_category_or_status_spoof_is_rejected():
    with pytest.raises(IndicatorValidationError, match="quality gate"):
        normalize_publisher_feed(
            "urlhaus",
            [
                {
                    "url": "https://example.com/file.exe",
                    "category": "verified_phishing",
                    "verification_status": "community_verified",
                }
            ],
            now=NOW,
        )


def test_urlhaus_and_phishtank_same_url_keep_separate_categories():
    pt = normalize_publisher_feed(
        "phishtank",
        [
            {
                "url": "https://example.com/a",
                "category": "verified_phishing",
                "verification_status": "community_verified",
            }
        ],
        now=NOW,
    )["records"][0]
    uh = normalize_publisher_feed(
        "urlhaus",
        [
            {
                "url": "https://example.com/a",
                "category": "malware_urls",
                "verification_status": "feed_reported",
            }
        ],
        now=NOW,
    )["records"][0]
    assert pt["id"] != uh["id"]
    assert pt["category"] != uh["category"]


def test_database_ingestion_calls_repository_after_quality_gate():
    class FakeRepository:
        records = None

        def bulk_threat_indicators(self, records):
            self.records = list(records)
            return len(self.records)

    repo = FakeRepository()
    result = ingest_publisher_feed(
        "openphish",
        [
            {
                "url": "https://example.com/login",
                "category": "suspicious_unverified",
                "verification_status": "unverified_automated",
            }
        ],
        repository=repo,
        now=NOW,
    )
    assert result["saved_count"] == 1
    assert repo.records[0]["url"] == "https://example.com/login"


def test_three_feed_end_to_end_ingestion_keeps_categories_and_statuses():
    class FakeRepository:
        def __init__(self):
            self.records = []

        def bulk_threat_indicators(self, records):
            rows = list(records)
            self.records.extend(rows)
            return len(rows)

    repo = FakeRepository()
    inputs = [
        ("phishtank", "verified_phishing", "community_verified", "verified"),
        ("urlhaus", "malware_urls", "feed_reported", "publisher_listed"),
        ("openphish", "suspicious_unverified", "unverified_automated", "unverified"),
    ]
    for feed, category, publisher_status, _ in inputs:
        result = ingest_publisher_feed(
            feed,
            [
                {
                    "url": "https://example.com/shared-path",
                    "category": category,
                    "verification_status": publisher_status,
                }
            ],
            repository=repo,
            now=NOW,
        )
        assert result["saved_count"] == 1

    assert len(repo.records) == 3
    assert {row["category"] for row in repo.records} == {
        "verified_phishing",
        "malware_urls",
        "suspicious_unverified",
    }
    assert {row["verification_status"] for row in repo.records} == {
        "verified",
        "publisher_listed",
        "unverified",
    }
    assert len({row["id"] for row in repo.records}) == 3


def test_rejected_batch_never_calls_database():
    class FakeRepository:
        called = False

        def bulk_threat_indicators(self, records):
            self.called = True
            return 0

    repo = FakeRepository()
    with pytest.raises(IndicatorValidationError):
        ingest_publisher_feed(
            "openphish",
            [
                {
                    "url": "not-a-url",
                    "category": "suspicious_unverified",
                    "verification_status": "unverified_automated",
                }
            ],
            repository=repo,
            now=NOW,
        )
    assert repo.called is False
