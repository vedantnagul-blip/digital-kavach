from __future__ import annotations

import csv

from scripts.audit_url_temporal_validation import audit, parse_utc

FIELDS = [
    "url",
    "label",
    "observed_at_utc",
    "source",
    "source_snapshot_id",
    "source_snapshot_sha256",
    "source_revision",
    "source_record_id",
    "label_method",
    "reviewer_id",
    "review_status",
    "split",
]


def _write_csv(path, rows):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def _rows():
    rows = []
    windows = [
        ("train", "2026-06-01T00:00:00Z"),
        ("validation", "2026-09-15T00:00:00Z"),
        ("test", "2026-11-15T00:00:00Z"),
    ]
    index = 0
    for split, stamp in windows:
        for label, host in (("phishing", "phish-example"), ("benign", "legit-example")):
            index += 1
            rows.append(
                {
                    "url": f"https://{host}-{split}-{index}.com/path",
                    "label": label,
                    "observed_at_utc": stamp,
                    "source": "independent-source",
                    "source_snapshot_id": f"snapshot-{split}",
                    "source_snapshot_sha256": (
                        "a" if split == "train" else "b" if split == "validation" else "c"
                    )
                    * 64,
                    "source_revision": "commit-abc123",
                    "source_record_id": f"record-{index}",
                    "label_method": "verified_threat_feed"
                    if label == "phishing"
                    else "independent_manual_verification",
                    "reviewer_id": "reviewer-1",
                    "review_status": "approved",
                    "split": split,
                }
            )
    return rows


def test_temporal_audit_accepts_disjoint_reviewed_splits(tmp_path):
    path = tmp_path / "urls.csv"
    _write_csv(path, _rows())
    report = audit(
        path,
        parse_utc("2026-09-01T00:00:00Z"),
        parse_utc("2026-10-01T00:00:00Z"),
        min_per_class=1,
    )
    assert report["status"] == "candidate_for_manual_signoff"
    assert report["cross_split_domain_leakage_count"] == 0
    assert report["duplicate_canonical_url_rows"] == 0


def test_temporal_audit_rejects_domain_leakage_between_splits(tmp_path):
    path = tmp_path / "urls.csv"
    rows = _rows()
    rows[0]["url"] = "https://shared.example.com/train"
    rows[2]["url"] = "https://shared.example.com/validation"
    _write_csv(path, rows)
    report = audit(
        path,
        parse_utc("2026-09-01T00:00:00Z"),
        parse_utc("2026-10-01T00:00:00Z"),
        min_per_class=1,
    )
    assert report["status"] == "blocked"
    assert report["cross_split_domain_leakage_count"] > 0


def test_temporal_audit_rejects_duplicate_urls_even_within_one_split(tmp_path):
    path = tmp_path / "urls.csv"
    rows = _rows()
    rows[1]["url"] = rows[0]["url"]
    _write_csv(path, rows)
    report = audit(
        path,
        parse_utc("2026-09-01T00:00:00Z"),
        parse_utc("2026-10-01T00:00:00Z"),
        min_per_class=1,
    )
    assert report["status"] == "blocked"
    assert report["duplicate_canonical_url_rows"] == 1


def test_temporal_audit_rejects_feed_download_time_as_benign_label_method(tmp_path):
    path = tmp_path / "urls.csv"
    rows = _rows()
    rows[1]["label_method"] = "tranco_rank"
    _write_csv(path, rows)
    report = audit(
        path,
        parse_utc("2026-09-01T00:00:00Z"),
        parse_utc("2026-10-01T00:00:00Z"),
        min_per_class=1,
    )
    assert report["status"] == "blocked"
    assert any("benign URLs require" in error for error in report["errors"])


def test_parse_utc_requires_timezone_and_zero_offset():
    try:
        parse_utc("2026-01-01T00:00:00")
    except ValueError as exc:
        assert "UTC offset" in str(exc)
    else:
        raise AssertionError("timezone-free timestamps must be rejected")

    try:
        parse_utc("2026-01-01T00:00:00+05:30")
    except ValueError as exc:
        assert "must be UTC" in str(exc)
    else:
        raise AssertionError("non-UTC timestamps must be rejected")


def test_temporal_audit_rejects_conflicting_hash_for_same_snapshot(tmp_path):
    path = tmp_path / "urls.csv"
    rows = _rows()
    rows[1]["source_snapshot_sha256"] = "d" * 64
    _write_csv(path, rows)
    report = audit(
        path, parse_utc("2026-09-01T00:00:00Z"), parse_utc("2026-10-01T00:00:00Z"), min_per_class=1
    )
    assert report["status"] == "blocked"
    assert report["conflicting_source_snapshot_hash_count"] == 1


def test_temporal_audit_rejects_malformed_snapshot_hash(tmp_path):
    path = tmp_path / "urls.csv"
    rows = _rows()
    rows[0]["source_snapshot_sha256"] = "not-a-sha256"
    _write_csv(path, rows)
    report = audit(
        path, parse_utc("2026-09-01T00:00:00Z"), parse_utc("2026-10-01T00:00:00Z"), min_per_class=1
    )
    assert report["status"] == "blocked"
    assert any("64-character hexadecimal SHA-256" in error for error in report["errors"])


def test_temporal_audit_fails_closed_when_dataset_is_missing(tmp_path):
    report = audit(
        tmp_path / "missing.csv",
        parse_utc("2026-09-01T00:00:00Z"),
        parse_utc("2026-10-01T00:00:00Z"),
        min_per_class=1,
    )
    assert report["status"] == "blocked"
    assert "does not exist" in report["errors"][0]
