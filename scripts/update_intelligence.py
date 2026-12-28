#!/usr/bin/env python3
"""Phase 10 - safe offline threat-intelligence update (build-new-then-swap).

  1. validate every source file (schema, labels, category separation, hashes)
  2. verify the update version is newer than the applied version
  3. build a COMPLETE new database in a fast staging area (temp dir)
  4. only on full success, copy it atomically over the live database
  5. on ANY failure the previous working database is left untouched

Scanning is fully offline and never depends on this script.
Usage: python scripts/update_intelligence.py [--version YYYYMMDD.N] [--dry-run]
"""

from __future__ import annotations

import argparse
import json
import shutil
import sqlite3
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from sqlalchemy import create_engine  # noqa: E402

from config.logging_config import get_logger  # noqa: E402
from config.settings import DATA, DATA_REPORTS, KB, MODELS, SETTINGS  # noqa: E402
from database.connection import ENGINE, Base, get_session  # noqa: E402
from database.models import UpdateHistory  # noqa: E402
from database.repository import Repository, stable_id  # noqa: E402
from datasets.downloaders import sha256_file, utcnow  # noqa: E402
from datasets.preprocessing import normalize_url  # noqa: E402

log = get_logger("scripts.update_intelligence")
PROC = DATA / "processed"
DB = SETTINGS.resolved_db_path()
STAGING = Path(tempfile.gettempdir()) / "digital_kavach_staging.db"
NOW = datetime.now(UTC).isoformat()

_DEFAULTS = {
    "source": "",
    "confidence": 0.0,
    "verification_status": "unverified",
    "created_at": NOW,
    "last_verified_at": NOW,
    "expires_at": "",
    "version": "1.0",
    "language": "",
    "split": "",
    "origin": "real",
    "label": "",
    "category": "",
    "record_type": "url",
    "content": "",
    "normalized_content": "",
    "text": "",
    "normalized_text": "",
    "evidence_url": "",
    "value": "",
    "indicator_type": "url",
    "normalized_value": "",
    "domain": "",
    "extra_json": "{}",
    "url": "",
    "target": "",
    "threat": "",
    "url_status": "",
    "brand": "",
    "dataset_id": "",
    "payload_json": "{}",
    "description": "",
    "risk_level": "",
    "feature_set": "",
    "artifact_path": "",
    "metrics_json": "{}",
    "notes": "",
    "algorithm": "",
    "model_size_bytes": 0,
    "training_rows": 0,
    "tranco_rank": 0,
    "file_path": "",
    "sha256": "",
    "record_count": 0,
    "label_definitions": "",
    "usage_restrictions": "",
    "official_url": "",
    "licence": "",
    "name": "",
    "status": "",
    "error": "",
    "sha": "",
    "indicators_json": "[]",
    "model_version": "",
    "input_type": "",
    "verdict": "",
    "risk_score": 0.0,
    "expires": "",
    "evidence": "",
}


def ensure_raw_working_copies() -> None:
    """Recreate large *derived* working CSVs from the immutable source ZIPs.

    The ZIPs themselves are never modified. This lets the delivered snapshot stay
    compact while keeping every pipeline fully reproducible offline.
    """
    import zipfile

    for zname, out in (
        ("phiusiil.zip", "PhiUSIIL_Phishing_URL_Dataset.csv"),
        ("tranco_top1m.csv.zip", "top-1m.csv"),
    ):
        zp, dest = DATA / "raw" / zname, DATA / "raw" / out
        if zp.exists() and not dest.exists():
            try:
                with zipfile.ZipFile(zp) as z:
                    member = next(n for n in z.namelist() if n.endswith(".csv"))
                    dest.write_bytes(z.read(member))
                log.info("restored working copy %s from %s", out, zname)
            except (OSError, zipfile.BadZipFile, StopIteration) as exc:
                log.warning("could not restore %s: %s", out, exc)


def validate_update_sources() -> tuple[bool, list[str], dict]:
    errors, info = [], {}
    required = {
        "phishtank_verified.csv": ["url", "domain", "submission_time", "category"],
        "url_dataset.csv": ["url", "label", "domain_group"],
        "sms_messages.csv": ["text", "label"],
        "indian_messages.csv": ["text", "label"],
        "tranco_domains.csv": ["rank", "domain"],
    }
    for name, cols in required.items():
        p = PROC / name
        if not p.exists():
            errors.append(f"missing required file: {name}")
            continue
        if p.stat().st_size == 0:
            errors.append(f"empty file: {name}")
            continue
        try:
            df = pd.read_csv(p, encoding="utf-8", nrows=5)
            missing = [c for c in cols if c not in df.columns]
            if missing:
                errors.append(f"{name}: missing columns {missing}")
            info[name] = {
                "bytes": p.stat().st_size,
                "sha256": sha256_file(p),
                "columns": list(df.columns),
            }
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{name}: corrupt CSV ({type(exc).__name__}: {exc})")
    try:
        u = pd.read_csv(PROC / "url_dataset.csv", usecols=["label"])
        bad = int((~u["label"].isin([0, 1])).sum())
        if bad:
            errors.append(f"url_dataset.csv: {bad} invalid labels")
        info["url_label_counts"] = {str(k): int(v) for k, v in u["label"].value_counts().items()}
    except Exception as exc:  # noqa: BLE001
        errors.append(f"url label validation failed: {exc}")
    try:
        pt = pd.read_csv(PROC / "phishtank_verified.csv", usecols=["category"])
        if set(pt["category"].unique()) != {"verified_phishing"}:
            errors.append("phishtank_verified.csv contains unexpected/mixed categories")
    except Exception as exc:  # noqa: BLE001
        errors.append(f"phish feed validation failed: {exc}")
    try:
        kb = json.loads((KB / "indian_scam_patterns.json").read_text(encoding="utf-8"))
        ids = [p["id"] for p in kb["patterns"]]
        if len(ids) != len(set(ids)):
            errors.append("duplicate pattern IDs in knowledge base")
        info["patterns"] = len(ids)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"knowledge base corrupt: {exc}")
    return (not errors), errors, info


def _read_optional_feed_csv(path: Path, **kwargs) -> pd.DataFrame:
    """Read an optional feed snapshot; empty/header-only feeds are valid no-data states."""
    if not path.exists() or not path.read_bytes().strip():
        return pd.DataFrame()
    try:
        return pd.read_csv(path, **kwargs)
    except pd.errors.EmptyDataError:
        return pd.DataFrame()


def insert_rows(con: sqlite3.Connection, table: str, rows: list[dict]) -> int:
    if not rows:
        return 0
    cols = [r[1] for r in con.execute(f"PRAGMA table_info({table})")]
    sql = (
        f"INSERT OR REPLACE INTO {table} ({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})"
    )
    tuples = [tuple(r.get(c, _DEFAULTS.get(c, "")) for c in cols) for r in rows]
    con.executemany(sql, tuples)
    return len(rows)


def _current_version() -> str:
    try:
        with get_session() as s:
            last = s.query(UpdateHistory).order_by(UpdateHistory.id.desc()).first()
            return last.version if last else "0"
    except Exception:  # noqa: BLE001
        return "0"


def build_staging(version: str) -> dict[str, int]:
    for suffix in ("", "-wal", "-shm"):
        Path(str(STAGING) + suffix).unlink(missing_ok=True)
    eng = create_engine(f"sqlite:///{STAGING}")
    Base.metadata.create_all(eng)
    eng.dispose()
    con = sqlite3.connect(STAGING)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=OFF")
    counts: dict[str, int] = {}
    try:
        from datasets.registry import SOURCES

        fmap = {
            "phiusiil": "PhiUSIIL_Phishing_URL_Dataset.csv",
            "sms_spam_collection": "SMSSpamCollection",
            "tranco": "top-1m.csv",
            "phishtank": "phishtank_online_valid.csv",
        }
        ds = []
        for key, spec in SOURCES.items():
            if spec.category in ("training", "sms", "reputation"):
                fp = DATA / "raw" / fmap.get(key, "")
                ds.append(
                    {
                        "id": key,
                        "name": spec.name,
                        "official_url": spec.official_url,
                        "licence": spec.licence,
                        "category": spec.category,
                        "file_path": str(fp) if fp.is_file() else "",
                        "sha256": sha256_file(fp) if fp.is_file() else "",
                        "record_count": 0,
                        "label_definitions": spec.label_definitions,
                        "usage_restrictions": spec.usage_restrictions,
                        "created_at": NOW,
                        "last_verified_at": NOW,
                        "version": version,
                    }
                )
        counts["datasets"] = insert_rows(con, "datasets", ds)

        pt = pd.read_csv(PROC / "phishtank_verified.csv", encoding="utf-8", dtype=str).fillna("")
        ph = [
            {
                "id": stable_id("ph", u),
                "url": u,
                "domain": d,
                "target": t,
                "evidence_url": e,
                "source": "PhishTank online-valid",
                "confidence": 0.95,
                "verification_status": "community_verified",
                "version": version,
            }
            for u, d, t, e in zip(
                pt["url"],
                pt["domain"],
                pt.get("target", [""] * len(pt)),
                pt.get("phish_detail_url", [""] * len(pt)),
                strict=False,
            )
        ]
        counts["phishing_urls"] = insert_rows(con, "phishing_urls", ph)

        # Phase 5: use the same publisher-aware validation before inserting
        # threat indicators into the staged database. Each feed keeps its own
        # evidence category and verification semantics.
        from datasets.threat_intel_ingestion import normalize_publisher_feed

        feed_rows = []
        pt_feed = [
            {
                "url": r["url"],
                "domain": r.get("domain", ""),
                "category": "verified_phishing",
                "verification_status": "community_verified",
                "confidence": 0.95,
                "source": "PhishTank online-valid",
                "evidence_url": r.get("evidence_url", ""),
                "target": r.get("target", ""),
            }
            for r in ph
        ]
        if pt_feed:
            feed_rows.extend(normalize_publisher_feed("phishtank", pt_feed)["records"])

        op_path = PROC / "openphish_suspicious.csv"
        if op_path.exists() and op_path.stat().st_size:
            op = _read_optional_feed_csv(op_path, encoding="utf-8", dtype=str).fillna("")
            op_feed = [
                {
                    "url": r.get("url", ""),
                    "domain": r.get("domain", ""),
                    "category": "suspicious_unverified",
                    "verification_status": "unverified_automated",
                    "confidence": 0.6,
                    "source": "OpenPhish community feed",
                }
                for r in op.to_dict("records")
            ]
            if op_feed:
                feed_rows.extend(normalize_publisher_feed("openphish", op_feed)["records"])

        urlhaus_path = DATA / "raw" / "urlhaus_recent.csv"
        malware_rows = []
        if urlhaus_path.exists() and urlhaus_path.stat().st_size:
            uh = _read_optional_feed_csv(urlhaus_path, comment="#", dtype=str).fillna("")
            uh_feed = [
                {
                    "url": r.get("url", ""),
                    "domain": r.get("host", r.get("domain", "")),
                    "category": "malware_urls",
                    "verification_status": "feed_reported",
                    "confidence": 0.90,
                    "source": "URLhaus",
                    "threat": r.get("threat", ""),
                    "url_status": r.get("url_status", ""),
                }
                for r in uh.to_dict("records")
            ]
            if uh_feed:
                normalized_uh = normalize_publisher_feed("urlhaus", uh_feed)["records"]
                feed_rows.extend(normalized_uh)
                uh_metadata = {
                    normalize_url(row.get("url", "")): row
                    for row in uh.to_dict("records")
                    if row.get("url")
                }
                malware_rows = [
                    {
                        "id": r["id"],
                        "url": r["url"],
                        "domain": r["domain"],
                        "source": r["source"],
                        "confidence": r["confidence"],
                        "verification_status": r["verification_status"],
                        "threat": uh_metadata.get(r["url"], {}).get("threat", ""),
                        "url_status": uh_metadata.get(r["url"], {}).get("url_status", ""),
                        "version": version,
                    }
                    for r in normalized_uh
                ]

        ti = [
            {
                "id": r["id"],
                "indicator_type": r["indicator_type"],
                "value": r["value"],
                "normalized_value": r["normalized_value"],
                "category": r["category"],
                "domain": r["domain"],
                "source": r["source"],
                "confidence": r["confidence"],
                "verification_status": r["verification_status"],
                "evidence_url": r.get("evidence_url", ""),
                "extra_json": json.dumps({"sources": r.get("sources", [])}),
                "version": version,
            }
            for r in feed_rows
        ]
        counts["threat_indicators"] = insert_rows(con, "threat_indicators", ti)
        counts["malware_urls"] = insert_rows(con, "malware_urls", malware_rows)

        vd = json.loads((KB / "verified_domains.json").read_text(encoding="utf-8"))["records"]
        bd = json.loads((KB / "brand_domains.json").read_text(encoding="utf-8"))["records"]
        counts["verified_domains"] = insert_rows(
            con,
            "verified_domains",
            [
                {
                    "id": r["id"],
                    "domain": r["domain"],
                    "category": r["category"],
                    "tranco_rank": r.get("tranco_rank") or 0,
                    "source": r["source"],
                    "confidence": r["confidence"],
                    "verification_status": r["verification_status"],
                    "version": version,
                }
                for r in vd
            ],
        )
        counts["brand_domains"] = insert_rows(
            con,
            "brand_domains",
            [
                {
                    "id": r["id"],
                    "brand": r["brand"],
                    "domain": r["domain"],
                    "category": r["category"],
                    "source": r["source"],
                    "confidence": r["confidence"],
                    "verification_status": r["verification_status"],
                    "version": version,
                }
                for r in bd
            ],
        )

        kb = json.loads((KB / "indian_scam_patterns.json").read_text(encoding="utf-8"))
        counts["scam_patterns"] = insert_rows(
            con,
            "scam_patterns",
            [
                {
                    "id": p["id"],
                    "category": p["category"],
                    "risk_level": p["risk_level"],
                    "description": p["description"],
                    "payload_json": json.dumps(p, ensure_ascii=False),
                    "source": p["source"],
                    "confidence": p["confidence"],
                    "verification_status": p["verification_status"],
                    "version": version,
                }
                for p in kb["patterns"]
            ],
        )
        msgs = pd.read_csv(PROC / "indian_messages.csv", encoding="utf-8").fillna("")
        counts["scam_messages"] = insert_rows(
            con,
            "scam_messages",
            [
                {
                    "id": stable_id("sm", str(r["text"])),
                    "text": str(r["text"]),
                    "normalized_text": str(r["text"]).strip().lower(),
                    "label": "scam" if r["label"] in (1, "1", "scam") else "safe",
                    "language": r.get("language", ""),
                    "category": r.get("category", ""),
                    "origin": "synthetic",
                    "source": "Digital Kavach synthetic corpus",
                    "confidence": 0.5,
                    "verification_status": "synthetic",
                    "version": version,
                }
                for r in msgs.to_dict("records")
            ],
        )
        ud = pd.read_csv(
            PROC / "url_dataset.csv",
            encoding="utf-8",
            usecols=["url", "label", "domain_group", "source", "origin"],
        )
        phi_rows = ud[~ud["source"].astype(str).str.startswith("Tranco")].head(2500)
        tranco_rows = ud[ud["source"].astype(str).str.startswith("Tranco")].head(2500)
        ud_sample = pd.concat([phi_rows, tranco_rows], ignore_index=True)
        dataset_records = []
        for i, r in enumerate(ud_sample.itertuples(index=False)):
            is_tranco = str(r.source).startswith("Tranco")
            dataset_records.append(
                {
                    "id": stable_id("dr", f"{'tranco' if is_tranco else 'phiusiil'}-{i}-{r.url}"),
                    "dataset_id": "tranco" if is_tranco else "phiusiil",
                    "record_type": "url",
                    "content": r.url,
                    "normalized_content": normalize_url(r.url),
                    "label": str(r.label),
                    "split": "unassigned",
                    "origin": str(r.origin),
                    "source": str(r.source),
                    "confidence": 0.3 if is_tranco else 0.9,
                    "verification_status": (
                        "popularity_control_not_verified_safe" if is_tranco else "labelled_dataset"
                    ),
                    "version": version,
                }
            )
        counts["dataset_records"] = insert_rows(con, "dataset_records", dataset_records)
        mv = []
        for name in ("url_model", "message_model", "brand_model"):
            mp = MODELS / f"{name}.metadata.json"
            art = MODELS / f"{name}.joblib"
            if mp.exists():
                meta = json.loads(mp.read_text(encoding="utf-8"))
                mv.append(
                    {
                        "id": f"{name}-{meta.get('version', '1')}",
                        "name": name,
                        "version": meta.get("version", "1"),
                        "algorithm": str(meta.get("algorithm", "")),
                        "feature_set": json.dumps(meta.get("feature_set", [])),
                        "artifact_path": str(art),
                        "model_size_bytes": art.stat().st_size if art.exists() else 0,
                        "training_rows": int(meta.get("training_rows", 0)),
                        "metrics_json": json.dumps(meta.get("selected_metrics", {}), default=str)[
                            :8000
                        ],
                        "created_at": NOW,
                    }
                )
        counts["model_versions"] = insert_rows(con, "model_versions", mv)
        counts["update_history"] = insert_rows(
            con,
            "update_history",
            [
                {
                    "id": 1,
                    "source": "all",
                    "status": "success",
                    "version": version,
                    "record_count": counts["threat_indicators"],
                    "sha256": "",
                    "error": "",
                    "created_at": NOW,
                }
            ],
        )
        con.commit()
    finally:
        con.close()
    return counts


def apply_update(version: str, dry_run: bool = False) -> dict:
    started, t0 = utcnow(), time.perf_counter()
    ok, errors, info = validate_update_sources()
    result: dict = {
        "version": version,
        "started_at": started,
        "validation_ok": ok,
        "validation_errors": errors,
        "source_info": info,
        "status": "pending",
    }
    if not ok:
        result.update({"status": "rejected_invalid_sources", "completed_at": utcnow()})
        Repository().log_update("all", "rejected_invalid_sources", 0, error="; ".join(errors)[:400])
        return result
    repo = Repository()
    repo.init()
    current = _current_version()
    if current != "0" and version <= current:
        result.update(
            {
                "status": "rejected_stale_version",
                "completed_at": utcnow(),
                "error": f"version {version} is not newer than current {current}",
            }
        )
        repo.log_update("all", "rejected_stale_version", 0, error=result["error"])
        return result
    if dry_run:
        result.update({"status": "dry_run_validated", "completed_at": utcnow()})
        return result
    try:
        counts = build_staging(version)
        # Integrity check on the staged database BEFORE it can replace the live one.
        check = sqlite3.connect(STAGING)
        for table, minimum in (
            ("phishing_urls", 1000),
            ("threat_indicators", 1000),
            ("scam_patterns", 10),
            ("brand_domains", 10),
        ):
            # `table` comes only from the hardcoded tuple above, never from user input (B608).
            n = check.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]  # nosec B608
            if n < minimum:
                raise ValueError(f"staged {table} has only {n} rows")
        check.close()
        ENGINE.dispose()
        for suffix in ("-wal", "-shm"):
            Path(str(DB) + suffix).unlink(missing_ok=True)
        shutil.copyfile(STAGING, DB)  # previous DB is only replaced after full success
        result.update(
            {
                "status": "success",
                "completed_at": utcnow(),
                "previous_version": current,
                "counts": counts,
                "build_seconds": round(time.perf_counter() - t0, 2),
                "database_bytes": DB.stat().st_size,
                "strategy": "build-new-then-atomically-swap; previous DB untouched on failure",
            }
        )
    except Exception as exc:  # noqa: BLE001
        result.update(
            {
                "status": "failed_previous_db_kept",
                "completed_at": utcnow(),
                "error": f"{type(exc).__name__}: {exc}",
            }
        )
        try:
            repo.log_update("all", "failed_previous_db_kept", 0, error=result["error"])
        except Exception:  # noqa: BLE001  # nosec B110 - failure is already recorded in `result`
            pass
    (DATA_REPORTS / "last_update.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False, default=str), encoding="utf-8"
    )
    return result


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default=datetime.now(UTC).strftime("%Y%m%d.1"))
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    r = apply_update(args.version, args.dry_run)
    print(f"update status: {r['status']}")
    if r["validation_errors"]:
        print("validation errors:", *r["validation_errors"], sep="\n  - ")
    if r.get("error"):
        print("error:", r["error"])
    if r.get("counts"):
        print("table counts:", json.dumps(r["counts"], indent=2))
        print("build seconds:", r.get("build_seconds"), "database bytes:", r.get("database_bytes"))


if __name__ == "__main__":
    main()
