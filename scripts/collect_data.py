#!/usr/bin/env python3
"""Phase 3 - collect authorised datasets and public threat intelligence.

Usage:  python scripts/collect_data.py [--force]
Writes: data/reports/collection_report.json, reports/03_collection_report.md
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from config.logging_config import get_logger  # noqa: E402
from config.settings import DATA, DATA_REPORTS, REPORTS, SETTINGS  # noqa: E402
from datasets.downloaders import download, utcnow  # noqa: E402
from datasets.registry import SOURCES, registry_rows  # noqa: E402
from datasets.validators import validate_csv, validate_delimited, validate_json, validate_text_feed  # noqa: E402
from threat_intelligence import i4c_research, openphish, phishtank, tranco, urlhaus  # noqa: E402

log = get_logger("scripts.collect_data")
RAW = DATA / "raw"


def collect(force: bool = False) -> dict:
    started = utcnow()
    downloads, validations, feeds = [], [], []

    # ---- static datasets ----
    for key, fname, url in [
        ("phiusiil", "phiusiil.zip", SOURCES["phiusiil"].download_url),
        ("sms_spam_collection", "sms_spam.zip", SOURCES["sms_spam_collection"].download_url),
    ]:
        spec = SOURCES[key]
        downloads.append(
            download(url, RAW / fname, key, force=force, licence_note=spec.licence).as_dict()
        )

    # LegitPhish: metadata verified, automated bulk download blocked.
    from datasets.downloaders import DownloadResult

    downloads.append(
        DownloadResult(
            source="legitphish",
            url=SOURCES["legitphish"].official_url,
            destination="",
            status="skipped",
            collected_at=utcnow(),
            verified_at=utcnow(),
            error="Mendeley Data file endpoints returned a Cloudflare 403 challenge; manual download required. No data fabricated.",
            licence_note=SOURCES["legitphish"].licence,
        ).as_dict()
    )

    # ---- live feeds ----
    pt = phishtank.collect(force=force)
    feeds.append(pt.as_dict())
    downloads.append({**pt.download, "source": "phishtank"})
    op = openphish.collect(force=force)
    feeds.append(op.as_dict())
    downloads.append({**op.download, "source": "openphish"})
    uh = urlhaus.collect(force=force)
    feeds.append(uh.as_dict())
    downloads.append({"source": "urlhaus", "status": uh.status, "error": "; ".join(uh.errors)})
    tr = tranco.collect(force=force, top_n=1_000_000)
    feeds.append(tr.as_dict())
    downloads.append({**tr.download, "source": "tranco"})
    gov = i4c_research.collect()
    feeds.append(gov.as_dict())

    # Phase 5: quality-gate each publisher feed and persist accepted indicators.
    # Disabled/failed feeds are not treated as empty snapshots and never erase
    # previously stored indicators. Feed-specific evidence classes stay separate.
    from database.repository import Repository
    from datasets.threat_intel_ingestion import ingest_publisher_feed

    feed_repository = Repository()
    feed_repository.init()
    feed_ingestion = []
    for feed_name, feed_result in (("phishtank", pt), ("urlhaus", uh), ("openphish", op)):
        if feed_result.status != "ok" or not feed_result.records:
            feed_ingestion.append(
                {
                    "source": feed_name,
                    "status": feed_result.status,
                    "accepted_count": 0,
                    "saved_count": 0,
                    "errors": list(feed_result.errors),
                    "note": "No database write; disabled, failed, or empty feed.",
                }
            )
            continue
        try:
            outcome = ingest_publisher_feed(
                feed_name, feed_result.records, repository=feed_repository
            )
            feed_ingestion.append(
                {
                    "source": feed_name,
                    "status": "ingested",
                    "input_count": outcome["input_count"],
                    "accepted_count": outcome["accepted_count"],
                    "invalid_count": outcome["invalid_count"],
                    "deduplicated_count": outcome["deduplicated_count"],
                    "saved_count": outcome["saved_count"],
                    "errors": outcome["errors"],
                }
            )
        except Exception as exc:  # noqa: BLE001 - report feed-specific failure, keep other feeds running
            log.exception("Phase 5 ingestion rejected %s feed", feed_name)
            feed_ingestion.append(
                {
                    "source": feed_name,
                    "status": "rejected",
                    "accepted_count": 0,
                    "saved_count": 0,
                    "errors": [f"{type(exc).__name__}: {exc}"],
                }
            )

    # Extract working CSV copies from the source ZIPs (raw ZIPs stay unchanged).
    import zipfile

    for zname, suffix, out in [
        ("phiusiil.zip", ".csv", "PhiUSIIL_Phishing_URL_Dataset.csv"),
        ("tranco_top1m.csv.zip", ".csv", "top-1m.csv"),
    ]:
        zp, dest = RAW / zname, RAW / out
        if zp.exists() and not dest.exists():
            try:
                with zipfile.ZipFile(zp) as z:
                    member = next(n for n in z.namelist() if n.endswith(suffix))
                    dest.write_bytes(z.read(member))
            except (OSError, zipfile.BadZipFile, StopIteration) as exc:
                log.warning("could not extract %s: %s", zname, exc)

    # ---- validation of raw files ----
    validations.append(
        validate_csv(
            RAW / "PhiUSIIL_Phishing_URL_Dataset.csv",
            "phiusiil",
            expected_columns=["URL", "Domain", "label"],
            label_column="label",
            allowed_labels=[0, 1],
        ).as_dict()
    )
    validations.append(
        validate_delimited(
            RAW / "SMSSpamCollection", "sms_spam_collection", sep="\t", expected_fields=2
        ).as_dict()
    )
    validations.append(
        validate_csv(
            RAW / "phishtank_online_valid.csv",
            "phishtank",
            expected_columns=["url", "verified", "online", "submission_time"],
            min_rows=1,
        ).as_dict()
    )
    validations.append(
        validate_csv(RAW / "top-1m.csv", "tranco", min_rows=1000).as_dict()
        if (RAW / "top-1m.csv").exists()
        else {"source": "tranco", "errors": ["csv missing"]}
    )
    if (RAW / "openphish_feed.txt").exists():
        validations.append(
            validate_text_feed(RAW / "openphish_feed.txt", "openphish", prefix="http").as_dict()
        )
    validations.append(
        validate_json(
            Path(ROOT / "knowledge_base/indian_scam_patterns.json"),
            "curated_indian_scam_kb",
            min_rows=1,
        ).as_dict()
    )

    report = {
        "phase": "3 - dataset and threat-intelligence collection",
        "started_at": started,
        "completed_at": utcnow(),
        "environment": {
            "python": sys.version.split()[0],
            "phishtank_app_key_configured": bool(SETTINGS.phishtank_app_key),
            "urlhaus_auth_key_configured": bool(SETTINGS.urlhaus_auth_key),
            "openphish_noncommercial_opt_in": SETTINGS.openphish_allowed,
        },
        "registry": registry_rows(),
        "downloads": downloads,
        "validations": validations,
        "feeds": feeds,
        "feed_ingestion": feed_ingestion,
        "feed_record_counts": {f["name"]: f["record_count"] for f in feeds},
        "categories_kept_separate": [
            "verified_phishing",
            "malware_urls",
            "suspicious_unverified",
            "popularity_baseline",
            "government_advisory",
        ],
        "errors": [d.get("error") for d in downloads if d.get("error")]
        + [e for f in feeds for e in f.get("errors", [])],
    }
    DATA_REPORTS.mkdir(parents=True, exist_ok=True)
    (DATA_REPORTS / "collection_report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False, default=str), encoding="utf-8"
    )
    return report


def write_markdown(r: dict) -> str:
    lines = [
        "# Phase 3 - Data collection report",
        "",
        f"Executed: {r['started_at']} -> {r['completed_at']}",
        "",
        "## Download / collection results",
        "",
        "| Source | Status | Bytes | SHA-256 (first 16) | Note |",
        "|---|---|---:|---|---|",
    ]
    for d in r["downloads"]:
        lines.append(
            f"| {d.get('source', '?')} | {d.get('status', '?')} | {d.get('bytes', 0):,} | "
            f"{(d.get('sha256') or '')[:16]} | {(d.get('error') or d.get('licence_note') or '')[:90]} |"
        )
    lines += [
        "",
        "## Feed results (evidence classes kept separate)",
        "",
        "| Feed | Category | Status | Records | Verification |",
        "|---|---|---|---:|---|",
    ]
    for f in r["feeds"]:
        lines.append(
            f"| {f['name']} | {f['category']} | {f['status']} | {f['record_count']:,} | {f['verification_status']} |"
        )
    lines += [
        "",
        "## Phase 5 database ingestion",
        "",
        "| Feed | Status | Input | Accepted | Invalid | Saved |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for item in r.get("feed_ingestion", []):
        lines.append(
            f"| {item.get('source', '?')} | {item.get('status', '?')} | "
            f"{item.get('input_count', 0):,} | {item.get('accepted_count', 0):,} | "
            f"{item.get('invalid_count', 0):,} | {item.get('saved_count', 0):,} |"
        )
    lines += [
        "",
        "## Validation",
        "",
        "| Source | OK | Rows | Format | Issues |",
        "|---|---|---:|---|---|",
    ]
    for v in r["validations"]:
        lines.append(
            f"| {v.get('source', '?')} | {v.get('ok', '?')} | {v.get('rows', 0):,} | {v.get('fmt', '')} | "
            f"{'; '.join(v.get('errors', []) + v.get('warnings', []))[:100]} |"
        )
    lines += ["", "## Errors and limitations", ""]
    for e in r["errors"]:
        lines.append(f"- {e}")
    lines += [
        "- No URLhaus data was collected: keyless downloads are retired (HTTP 410).",
        "- LegitPhish metadata was verified but the CSV was not downloaded (Cloudflare challenge).",
        "- I4C/NCRP private complaint records are not public and were not accessed.",
        "- OpenPhish community feed is non-commercial use only; its rows are stored as unverified/suspicious.",
        "- Popular-domain rankings are evidence of popularity, not safety.",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--force", action="store_true", help="re-download even if a cached raw file exists"
    )
    args = ap.parse_args()
    r = collect(force=args.force)
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / "03_collection_report.md").write_text(write_markdown(r), encoding="utf-8")
    print(
        f"collection complete: {len(r['downloads'])} downloads, {len(r['feeds'])} feeds, "
        f"{len(r['validations'])} validations, {len(r['errors'])} errors"
    )
    for d in r["downloads"]:
        print(
            f"  {d.get('source', '?'):24s} {d.get('status', '?'):10s} {d.get('bytes', 0):>12,} bytes"
        )
    for f in r["feeds"]:
        print(f"  feed {f['name'][:38]:38s} {f['status']:9s} {f['record_count']:>9,} records")


if __name__ == "__main__":
    main()
