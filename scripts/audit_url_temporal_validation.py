#!/usr/bin/env python3
"""Audit an independently labelled, time-separated full-URL benchmark CSV.

This is a gate, not a data generator. It rejects missing timestamps, weak
provenance, unreviewed labels, exact URL leakage and registered-domain leakage.
It never fetches submitted URLs or prints them.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
try:
    import tldextract
except ImportError as exc:  # pragma: no cover - dependency message
    raise SystemExit("Install project requirements first; tldextract is required.") from exc

REQUIRED = {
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
}
SPLITS = ("train", "validation", "test")
LABELS = {"phishing", "benign"}
# Never download/update the PSL during an offline CI audit.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())


def parse_utc(value: str) -> datetime:
    raw = value.strip()
    if not raw:
        raise ValueError("empty timestamp")
    parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include a UTC offset")
    if parsed.utcoffset().total_seconds() != 0:
        raise ValueError("timestamp must be UTC")
    return parsed.astimezone(UTC)


def canonical_url(value: str) -> tuple[str, str]:
    raw = value.strip()
    parsed = urlsplit(raw)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError("URL must be an absolute HTTP(S) URL")
    if parsed.username or parsed.password:
        raise ValueError("URL must not contain embedded credentials")
    host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    port = parsed.port
    netloc = host
    if port and not (
        (parsed.scheme.lower() == "http" and port == 80)
        or (parsed.scheme.lower() == "https" and port == 443)
    ):
        netloc += f":{port}"
    path = parsed.path or "/"
    normalized = urlunsplit((parsed.scheme.lower(), netloc, path, parsed.query, ""))
    ext = _EXTRACT(host)
    domain = ext.top_domain_under_public_suffix
    if not domain:
        raise ValueError("URL host has no registrable public suffix")
    return normalized, domain.lower()


def audit(path: Path, validation_from: datetime, test_from: datetime, min_per_class: int) -> dict:
    errors: list[str] = []
    row_count = 0
    split_counts: Counter[str] = Counter()
    label_counts: dict[str, Counter[str]] = {s: Counter() for s in SPLITS}
    split_dates: dict[str, list[datetime]] = {s: [] for s in SPLITS}
    url_splits: dict[str, set[str]] = defaultdict(set)
    url_counts: Counter[str] = Counter()
    domain_splits: dict[str, set[str]] = defaultdict(set)
    seen_ids: set[tuple[str, str, str]] = set()
    snapshot_hashes: dict[tuple[str, str], str] = {}
    conflicting_snapshot_hashes = 0
    duplicate_url_rows = 0
    duplicate_record_ids = 0

    if not path.is_file():
        return {
            "status": "blocked",
            "rows": 0,
            "missing_columns": [],
            "errors": ["Benchmark CSV does not exist; no independent benchmark can be approved."],
            "split_counts": {},
            "label_counts": {},
            "limitations": "No dataset was evaluated; no performance or accuracy claim.",
        }

    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        columns = set(reader.fieldnames or [])
        missing = sorted(REQUIRED - columns)
        if missing:
            return {
                "status": "blocked",
                "rows": 0,
                "missing_columns": missing,
                "errors": ["Required URL benchmark provenance columns are missing."],
                "split_counts": {},
                "label_counts": {},
                "limitations": "Schema gate only; no performance or accuracy claim.",
            }

        for line, row in enumerate(reader, start=2):
            row_count += 1
            label = (row.get("label") or "").strip().lower()
            split = (row.get("split") or "").strip().lower()
            source = (row.get("source") or "").strip()
            snapshot = (row.get("source_snapshot_id") or "").strip()
            snapshot_sha256 = (row.get("source_snapshot_sha256") or "").strip().lower()
            revision = (row.get("source_revision") or "").strip()
            record_id = (row.get("source_record_id") or "").strip()
            method = (row.get("label_method") or "").strip().lower()
            reviewer = (row.get("reviewer_id") or "").strip()
            review = (row.get("review_status") or "").strip().lower()
            try:
                observed = parse_utc(row.get("observed_at_utc") or "")
                normalized_url, domain = canonical_url(row.get("url") or "")
            except Exception as exc:
                errors.append(f"row {line}: invalid URL/timestamp ({type(exc).__name__})")
                continue

            row_errors = []
            if label not in LABELS:
                row_errors.append("label must be phishing or benign")
            if split not in SPLITS:
                row_errors.append("split must be train, validation or test")
            if not all((source, snapshot, snapshot_sha256, revision, record_id, method)):
                row_errors.append(
                    "source, snapshot ID/hash, revision, record ID and label method are required"
                )
            if snapshot_sha256 and (
                len(snapshot_sha256) != 64
                or any(char not in "0123456789abcdef" for char in snapshot_sha256)
            ):
                row_errors.append(
                    "source_snapshot_sha256 must be a 64-character hexadecimal SHA-256"
                )
            elif snapshot_sha256:
                snapshot_key = (source, snapshot)
                previous_hash = snapshot_hashes.setdefault(snapshot_key, snapshot_sha256)
                if previous_hash != snapshot_sha256:
                    conflicting_snapshot_hashes += 1
                    row_errors.append("one source snapshot ID maps to multiple SHA-256 hashes")
            if not reviewer or review != "approved":
                row_errors.append("human reviewer and approved review_status are required")
            if label == "benign" and method != "independent_manual_verification":
                row_errors.append("benign URLs require independent_manual_verification")
            if label == "phishing" and method not in {
                "verified_threat_feed",
                "independent_manual_verification",
            }:
                row_errors.append(
                    "phishing URLs require verified_threat_feed or independent manual review"
                )

            if split in SPLITS:
                split_counts[split] += 1
                split_dates[split].append(observed)
                if label in LABELS:
                    label_counts[split][label] += 1
                url_splits[normalized_url].add(split)
                url_counts[normalized_url] += 1
                domain_splits[domain].add(split)
                key = (source, snapshot, record_id)
                if key in seen_ids:
                    duplicate_record_ids += 1
                seen_ids.add(key)
            if split == "train" and observed >= validation_from:
                row_errors.append("train observation must be before validation_from")
            elif split == "validation" and not (validation_from <= observed < test_from):
                row_errors.append("validation observation must be in [validation_from, test_from)")
            elif split == "test" and observed < test_from:
                row_errors.append("test observation must be on/after test_from")
            if row_errors:
                errors.append(f"row {line}: " + "; ".join(row_errors))

    for split in SPLITS:
        if split_counts[split] == 0:
            errors.append(f"{split} split is empty")
        for label in LABELS:
            if label_counts[split][label] < min_per_class:
                errors.append(f"{split} has fewer than {min_per_class} {label} examples")
    duplicate_url_rows = sum(count - 1 for count in url_counts.values() if count > 1)
    cross_split_url_rows = sum(1 for splits in url_splits.values() if len(splits) > 1)
    cross_split_domains = sum(1 for splits in domain_splits.values() if len(splits) > 1)
    if duplicate_url_rows:
        errors.append(
            f"{duplicate_url_rows} duplicate canonical URL rows found (within or across splits)"
        )
    if cross_split_url_rows:
        errors.append(f"{cross_split_url_rows} canonical URLs occur across multiple splits")
    if cross_split_domains:
        errors.append(f"{cross_split_domains} registrable domains occur in multiple splits")
    if duplicate_record_ids:
        errors.append(f"{duplicate_record_ids} duplicate source+snapshot+record IDs found")
    if conflicting_snapshot_hashes:
        errors.append(f"{conflicting_snapshot_hashes} conflicting source snapshot hashes found")

    bounds = {
        split: {
            "min_observed_at_utc": min(values).isoformat() if values else None,
            "max_observed_at_utc": max(values).isoformat() if values else None,
        }
        for split, values in split_dates.items()
    }
    return {
        "status": "candidate_for_manual_signoff" if not errors else "blocked",
        "rows": row_count,
        "split_counts": dict(split_counts),
        "label_counts": {k: dict(v) for k, v in label_counts.items()},
        "time_bounds": bounds,
        "duplicate_canonical_url_rows": duplicate_url_rows,
        "cross_split_url_leakage_count": cross_split_url_rows,
        "cross_split_domain_leakage_count": cross_split_domains,
        "duplicate_source_record_id_count": duplicate_record_ids,
        "conflicting_source_snapshot_hash_count": conflicting_snapshot_hashes,
        "source_snapshot_count": len(snapshot_hashes),
        "validation_from_utc": validation_from.isoformat(),
        "test_from_utc": test_from.isoformat(),
        "errors": errors,
        "limitations": (
            "A clean audit does not prove source independence, label correctness, "
            "representativeness or model accuracy. Human reviewers must verify each source."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_path", type=Path)
    parser.add_argument(
        "--validation-from", required=True, help="UTC ISO-8601 cutoff, e.g. 2026-10-01T00:00:00Z"
    )
    parser.add_argument(
        "--test-from", required=True, help="UTC ISO-8601 cutoff after validation_from"
    )
    parser.add_argument("--min-per-class", type=int, default=30)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        validation_from = parse_utc(args.validation_from)
        test_from = parse_utc(args.test_from)
        if test_from <= validation_from:
            raise ValueError("test-from must be later than validation-from")
        if args.min_per_class < 1:
            raise ValueError("min-per-class must be positive")
    except ValueError as exc:
        parser.error(str(exc))
    report = audit(args.csv_path, validation_from, test_from, args.min_per_class)
    rendered = json.dumps(report, indent=2, ensure_ascii=False)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if report["status"] == "candidate_for_manual_signoff" else 2


if __name__ == "__main__":
    raise SystemExit(main())
