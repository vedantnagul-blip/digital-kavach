#!/usr/bin/env python3
"""Acquire and verify the two controlled UCI Phase 2 candidates.

This command is intentionally explicit and network-only. It downloads publisher
archives into a caller-selected output directory, preserves the original ZIPs,
computes SHA-256, validates archive safety and parses record counts. It never
trains a model and never treats acquisition as dataset acceptance.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import re
import urllib.error
import urllib.request
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlparse

VERSION = "1.0.0"
MAX_ARCHIVE_BYTES = 100 * 1024 * 1024
TIMEOUT_SECONDS = 45
SOURCES = {
    "uci_sms_spam_228": {
        "publisher": "UCI Machine Learning Repository",
        "page": "https://archive.ics.uci.edu/dataset/228/sms+spam+collection",
        "url": "https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip",
        "filename": "sms+spam+collection.zip",
        "expected_records": 5574,
        "format": "zip",
        "label_semantics": "Original ham/spam labels; spam is not equivalent to scam or fraud.",
        "citation": "Almeida, T. & Hidalgo, J. (2011). SMS Spam Collection. UCI Machine Learning Repository. https://doi.org/10.24432/C5CC84.",
    },
    "phiusiil_uci_967": {
        "publisher": "UCI Machine Learning Repository",
        "page": "https://archive.ics.uci.edu/dataset/967/phiusiil-phishing-url-dataset",
        "url": "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip",
        "filename": "phiusiil+phishing+url+dataset.zip",
        "expected_records": 235795,
        "format": "zip",
        "label_semantics": "Original label 1=legitimate URL, 0=phishing URL; preserve publisher label unchanged.",
        "citation": "Prasad, A. & Chandra, S. (2024). PhiUSIIL Phishing URL (Website). UCI Machine Learning Repository. https://doi.org/10.1016/j.cose.2023.103545.",
    },
}


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_members(archive: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    members = archive.infolist()
    if not members:
        raise ValueError("empty ZIP archive")
    total = 0
    for item in members:
        name = item.filename.replace("\\", "/")
        if name.startswith("/") or re.match(r"^[A-Za-z]:", name) or ".." in Path(name).parts:
            raise ValueError(f"unsafe ZIP member path: {item.filename!r}")
        if item.is_dir():
            continue
        total += item.file_size
        if item.file_size > MAX_ARCHIVE_BYTES or total > MAX_ARCHIVE_BYTES:
            raise ValueError("expanded archive exceeds configured size limit")
        if item.compress_size and item.file_size / item.compress_size > 2000:
            raise ValueError(f"suspicious compression ratio: {item.filename}")
    return members


def count_sms_records(raw: bytes) -> int:
    text = raw.decode("utf-8-sig", errors="strict")
    count = 0
    for line_no, line in enumerate(io.StringIO(text), start=1):
        line = line.rstrip("\r\n")
        if not line:
            continue
        label, sep, message = line.partition("\t")
        if not sep or label not in {"ham", "spam"} or not message.strip():
            raise ValueError(f"invalid SMS record at source line {line_no}")
        count += 1
    return count


def count_phiusiil_records(raw: bytes) -> tuple[int, list[str]]:
    text = raw.decode("utf-8-sig", errors="strict")
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError("PhiUSIIL CSV has no header")
    names = [name.strip() for name in reader.fieldnames]
    lowered = {name.casefold() for name in names}
    if "url" not in lowered or "label" not in lowered:
        raise ValueError(f"PhiUSIIL CSV missing URL/label columns; found {names!r}")
    rows = 0
    for row_no, row in enumerate(reader, start=2):
        if not row or not any((value or "").strip() for value in row.values()):
            raise ValueError(f"empty PhiUSIIL row at CSV line {row_no}")
        rows += 1
    return rows, names


def parse_archive(source_id: str, archive_bytes: bytes) -> tuple[int, dict]:
    with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
        members = safe_members(archive)
        files = [m for m in members if not m.is_dir()]
        if source_id == "uci_sms_spam_228":
            candidates = [
                m for m in files if Path(m.filename).name.casefold() == "smsspamcollection"
            ]
            if len(candidates) != 1:
                raise ValueError(
                    f"expected exactly one SMSSpamCollection member, found {len(candidates)}"
                )
            count = count_sms_records(archive.read(candidates[0]))
            details = {"data_member": candidates[0].filename, "columns": ["label", "message"]}
        else:
            candidates = [
                m
                for m in files
                if Path(m.filename).name.casefold() == "phiusiil_phishing_url_dataset.csv"
            ]
            if len(candidates) != 1:
                raise ValueError(
                    f"expected exactly one PhiUSIIL CSV member, found {len(candidates)}"
                )
            count, columns = count_phiusiil_records(archive.read(candidates[0]))
            details = {"data_member": candidates[0].filename, "columns": columns}
    return count, details


def download_official(url: str) -> tuple[bytes, dict]:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname != "archive.ics.uci.edu":
        raise ValueError("download URL is not on the HTTPS UCI publisher host")
    request = urllib.request.Request(
        url, headers={"User-Agent": "DigitalKavach-Phase2-Acquirer/1.0"}
    )
    # URL is pinned to https://archive.ics.uci.edu before opening and the post-redirect
    # URL is re-validated against the same allowlist (B310 justified).
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # nosec B310
        final = urlparse(response.geturl())
        if final.scheme != "https" or final.hostname != "archive.ics.uci.edu":
            raise ValueError("redirect left the allowlisted UCI publisher host")
        if response.status != 200:
            raise ValueError(f"unexpected HTTP status {response.status}")
        content_type = response.headers.get("Content-Type")
        chunks, size = [], 0
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_ARCHIVE_BYTES:
                raise ValueError("download exceeds configured 100 MiB limit")
            chunks.append(chunk)
        data = b"".join(chunks)
        if not data.startswith(b"PK\x03\x04"):
            raise ValueError("publisher response is not a ZIP archive")
        return data, {
            "http_status": response.status,
            "content_type": content_type,
            "final_url": response.geturl(),
            "etag": response.headers.get("ETag"),
            "last_modified": response.headers.get("Last-Modified"),
        }


def acquire_one(source_id: str, root: Path) -> dict:
    spec = SOURCES[source_id]
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    raw_dir = root / "raw" / source_id
    manifest_dir = root / "manifests"
    raw_dir.mkdir(parents=True, exist_ok=True)
    manifest_dir.mkdir(parents=True, exist_ok=True)
    data, http = download_official(spec["url"])
    records, parsed = parse_archive(source_id, data)
    if records != spec["expected_records"]:
        raise ValueError(
            f"publisher record-count mismatch for {source_id}: "
            f"expected {spec['expected_records']}, observed {records}"
        )
    digest = sha256_bytes(data)
    archive_path = raw_dir / f"{stamp}-{digest[:12]}-{spec['filename']}"
    if archive_path.exists():
        raise FileExistsError(f"refusing to overwrite immutable snapshot: {archive_path}")
    archive_path.write_bytes(data)
    acquired = utc_now()
    manifest = {
        "schema_version": "1.0.0",
        "acquisition_id": f"{source_id}-{stamp}-{digest[:12]}",
        "source_id": source_id,
        "publisher": spec["publisher"],
        "source_url": spec["url"],
        "final_url": http["final_url"],
        "source_revision": http.get("etag") or http.get("last_modified"),
        "terms_url": spec["page"],
        "licence_identifier": "CC BY 4.0 (publisher-declared; attribution required)",
        "terms_checked_at": acquired,
        "permitted_purpose": "Controlled dataset research and quality assessment; no model training until Phase 2 acceptance and Phase 3 authorization.",
        "approval_reference": "UCI publisher dataset record and Phase 2 source_catalog.json controlled-acquisition disposition; independent review remains pending.",
        "approved_by": None,
        "status": "acquired_unvalidated",
        "acquired_at": acquired,
        "collector_version": VERSION,
        "operator_id": os.environ.get("GITHUB_ACTOR") or "local-operator",
        "http": {
            "status": http["http_status"],
            "content_type": http["content_type"],
            "etag": http.get("etag"),
            "last_modified": http.get("last_modified"),
            "redirect_chain": [spec["url"], http["final_url"]],
        },
        "raw_snapshot": {
            "relative_path": archive_path.relative_to(root).as_posix(),
            "sha256": digest,
            "bytes": len(data),
            "media_type": http["content_type"],
            "format": "zip",
            "immutable": True,
            "publisher_checksum": None,
            "publisher_checksum_verified": None,
        },
        "record_count": records,
        "original_label_semantics": spec["label_semantics"],
        "retention": {
            "class": "local_only",
            "review_or_delete_after": None,
            "deletion_policy": "Retain only for controlled research while licence and privacy review remain valid; review before redistribution.",
        },
        "validation": {
            "zip_integrity": "passed",
            "archive_member_safety": "passed",
            "parser_validation": "passed",
            "observed_record_count": records,
            "expected_publisher_record_count": spec["expected_records"],
            **parsed,
        },
        "warnings": [
            "Acquisition and archive validation do not constitute independent human review or Phase 2 acceptance.",
            "Raw archive is an Actions artifact/local snapshot; do not commit it to Git.",
            "Publisher-declared CC BY 4.0 requires attribution.",
        ],
        "attribution": spec["citation"],
    }
    manifest_path = manifest_dir / f"{source_id}.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return {
        "source_id": source_id,
        "status": "acquired_unvalidated",
        "records": records,
        "bytes": len(data),
        "sha256": digest,
        "archive": str(archive_path),
        "manifest": str(manifest_path),
        "validation": manifest["validation"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("artifacts/phase2"))
    parser.add_argument("--dataset", choices=["all", *SOURCES], default="all")
    args = parser.parse_args()
    root = args.output.resolve()
    selected = list(SOURCES) if args.dataset == "all" else [args.dataset]
    results = []
    failures = []
    for source_id in selected:
        try:
            results.append(acquire_one(source_id, root))
        except (OSError, ValueError, zipfile.BadZipFile, urllib.error.URLError) as exc:
            failures.append(
                {
                    "source_id": source_id,
                    "status": "failed",
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )
    report = {
        "schema_version": "1.0.0",
        "generated_at": utc_now(),
        "collector_version": VERSION,
        "results": results,
        "failures": failures,
        "acceptance_status": "BLOCKED"
        if failures or len(results) != len(selected)
        else "ACQUIRED_UNVALIDATED",
        "notice": "Acquisition evidence only. No dataset is accepted for training; independent review and leakage-safe split evidence remain mandatory.",
    }
    root.mkdir(parents=True, exist_ok=True)
    (root / "acquisition_report.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(report, indent=2))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
