#!/usr/bin/env python3
"""Phase 4 - clean, normalise, deduplicate and validate collected data.

Raw source files are never modified. All outputs go to data/processed/.
Usage:  python scripts/clean_data.py
"""

from __future__ import annotations

import json
import sys
import zipfile
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from config.logging_config import get_logger  # noqa: E402
from config.settings import DATA, DATA_REPORTS, REPORTS  # noqa: E402
from datasets.deduplication import dedupe_messages, dedupe_urls  # noqa: E402
from datasets.downloaders import sha256_file, utcnow  # noqa: E402
from datasets.preprocessing import (  # noqa: E402
    dedup_key_message,
    normalize_message,
    normalize_url,
    registered_domain,
)

log = get_logger("scripts.clean_data")
RAW, PROC = DATA / "raw", DATA / "processed"


def _binary_label(value) -> int:
    """Map common synthetic label formats to internal 1=scam, 0=legitimate."""
    try:
        numeric = float(value)
        if numeric in (0.0, 1.0):
            return int(numeric)
    except (TypeError, ValueError):
        pass
    token = str(value).strip().casefold()
    labels = {
        "scam": 1,
        "spam": 1,
        "phishing": 1,
        "fraud": 1,
        "malicious": 1,
        "safe": 0,
        "ham": 0,
        "legitimate": 0,
        "benign": 0,
        "normal": 0,
    }
    if token not in labels:
        raise ValueError(f"Unsupported message label {value!r}; expected scam/safe or binary 1/0.")
    return labels[token]


def _phiusiil_internal_label(value) -> int:
    """Convert UCI PhiUSIIL labels to internal 1=phishing, 0=legitimate."""
    try:
        numeric = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"Unsupported PhiUSIIL label {value!r}; expected source label 0 or 1."
        ) from exc
    if not numeric.is_integer():
        raise ValueError(f"Unsupported PhiUSIIL label {value!r}; expected source label 0 or 1.")
    if numeric == 0:
        return 1
    if numeric == 1:
        return 0
    raise ValueError(f"Unsupported PhiUSIIL label {value!r}; expected source label 0 or 1.")


def _with_binary_labels(frame: pd.DataFrame, source_name: str) -> pd.DataFrame:
    """Accept label, label_class or label_bin without silently mapping unknowns to safe."""
    out = frame.copy()
    label_col = next((c for c in ("label", "label_class", "label_bin") if c in out.columns), None)
    if label_col is None:
        raise ValueError(f"{source_name} must contain label, label_class or label_bin.")
    out["label_bin"] = out[label_col].map(_binary_label)
    if label_col != "label_bin":
        out = out.drop(columns=[label_col])
    return out


def _remove_holdout_overlap(
    train: pd.DataFrame, holdout: pd.DataFrame
) -> tuple[pd.DataFrame, dict]:
    """Remove exact-message and shared-template leakage from the synthetic holdout."""
    remaining = holdout.copy()
    overlapping_families = 0
    template_rows_removed = 0
    if "template_id" in train.columns and "template_id" in remaining.columns:
        train_ids = set(train["template_id"].dropna().astype(str).str.strip())
        train_ids.discard("")
        hold_ids = remaining["template_id"].notna() & remaining["template_id"].astype(
            str
        ).str.strip().ne("")
        overlap_ids = (
            set(remaining.loc[hold_ids, "template_id"].astype(str).str.strip()) & train_ids
        )
        overlapping_families = len(overlap_ids)
        template_mask = remaining["template_id"].notna() & remaining["template_id"].astype(
            str
        ).str.strip().isin(overlap_ids)
        template_rows_removed = int(template_mask.sum())
        remaining = remaining.loc[~template_mask].copy()

    train_text = set(train["text"].map(dedup_key_message))
    exact_mask = remaining["text"].map(dedup_key_message).isin(train_text)
    exact_rows_removed = int(exact_mask.sum())
    remaining = remaining.loc[~exact_mask].reset_index(drop=True)
    return remaining, {
        "overlapping_template_families_removed": overlapping_families,
        "holdout_template_rows_removed": template_rows_removed,
        "holdout_exact_text_rows_removed": exact_rows_removed,
    }


def _extract(zip_name: str, member_suffix: str, out_name: str) -> Path:
    zp, dest = RAW / zip_name, RAW / out_name
    if dest.exists():
        return dest
    with zipfile.ZipFile(zp) as z:
        member = next(n for n in z.namelist() if n.endswith(member_suffix))
        dest.write_bytes(z.read(member))
    return dest


def _split_tranco_controls(
    frame: pd.DataFrame,
    excluded_domains: set[str] | None = None,
    seed: int = 42,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Create disjoint Tranco train, validation and untouched control partitions.

    Tranco is a popularity list, not a safety certification. These rows are
    weak legitimate-looking controls and remain labelled as such in reports.
    Domains already present in the phishing dataset or verified PhishTank feed
    are excluded to avoid assigning contradictory labels.
    """
    if "domain" not in frame.columns:
        raise ValueError("Tranco control input must contain a domain column")
    controls = frame.copy()
    controls["domain"] = controls["domain"].astype(str).str.strip().str.lower()
    controls["domain_group"] = controls["domain"].map(registered_domain)
    controls = controls[(controls["domain"] != "") & (controls["domain_group"] != "")]
    excluded = {
        str(domain).strip().lower() for domain in (excluded_domains or set()) if str(domain).strip()
    }
    controls = controls[~controls["domain_group"].isin(excluded)]
    controls = (
        controls.drop_duplicates("domain_group")
        .sample(frac=1, random_state=seed)
        .reset_index(drop=True)
    )
    if len(controls) < 3:
        raise ValueError(
            "At least three non-overlapping Tranco domains are required for control partitions"
        )
    train_end = max(1, int(len(controls) * 0.60))
    validation_end = train_end + max(1, int(len(controls) * 0.20))
    if validation_end >= len(controls):
        validation_end = len(controls) - 1
        train_end = max(1, validation_end - 1)
    return (
        controls.iloc[:train_end].reset_index(drop=True),
        controls.iloc[train_end:validation_end].reset_index(drop=True),
        controls.iloc[validation_end:].reset_index(drop=True),
    )


def clean() -> dict:
    started = utcnow()
    PROC.mkdir(parents=True, exist_ok=True)
    report: dict = {
        "phase": "4 - cleaning and validation",
        "started_at": started,
        "steps": [],
        "warnings": [],
    }

    # ---------------- PhiUSIIL URL dataset ----------------
    path = _extract("phiusiil.zip", ".csv", "PhiUSIIL_Phishing_URL_Dataset.csv")
    df = pd.read_csv(path, encoding="utf-8-sig", usecols=["URL", "label"])
    raw_n = len(df)
    df["label"] = df["label"].map(_phiusiil_internal_label)
    df = df.rename(columns={"URL": "url"})
    df["url"] = df["url"].map(normalize_url)
    df, st = dedupe_urls(df, "url", "label")
    df["domain_group"] = df["url"].map(registered_domain)
    empty_domains = int((df["domain_group"] == "").sum())
    df = df[df["domain_group"] != ""]
    conflict = df.groupby("domain_group")["label"].nunique()
    bad_domains = set(conflict[conflict > 1].index)
    df = df[~df["domain_group"].isin(bad_domains)]
    df["source"] = "PhiUSIIL (UCI 967)"
    df["origin"] = "real"
    df["sha256"] = sha256_file(path)
    df.to_csv(PROC / "url_dataset.csv", index=False, encoding="utf-8")
    report["steps"].append(
        {
            "name": "phiusiil_urls",
            "raw_rows": raw_n,
            "after_url_dedup": st.output_rows,
            "exact_duplicates_removed": st.exact_duplicates_removed,
            "conflicting_url_groups_removed": st.conflicting_label_groups,
            "empty_domains_removed": empty_domains,
            "conflicting_domain_groups_removed": len(bad_domains),
            "final_rows": len(df),
            "class_counts": {str(k): int(v) for k, v in df.label.value_counts().items()},
            "unique_domain_groups": int(df.domain_group.nunique()),
            "source_sha256": df["sha256"].iloc[0],
        }
    )

    # ---------------- UCI SMS Spam Collection ----------------
    sms_path = _extract("sms_spam.zip", "SMSSpamCollection", "SMSSpamCollection")
    rows = []
    malformed = 0
    with sms_path.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.rstrip("\r\n").split("\t", 1)
            if len(parts) != 2 or parts[0] not in ("ham", "spam"):
                malformed += 1
                continue
            rows.append(
                {
                    "text": normalize_message(parts[1]),
                    "label": 1 if parts[0] == "spam" else 0,
                    "language": "en",
                    "source": "UCI SMS Spam Collection (228)",
                    "origin": "real",
                }
            )
    sms = pd.DataFrame(rows)
    sms, sst = dedupe_messages(sms, "text", "label")
    sms.to_csv(PROC / "sms_messages.csv", index=False, encoding="utf-8")
    report["steps"].append(
        {
            "name": "sms_spam",
            "raw_rows": len(rows),
            "malformed_rows": malformed,
            **sst.as_dict(),
            "class_counts": {str(k): int(v) for k, v in sms.label.value_counts().items()},
        }
    )

    # ---------------- Indian synthetic corpus ----------------
    syn = pd.read_csv(DATA / "synthetic" / "indian_scam_messages.csv", encoding="utf-8")
    syn = _with_binary_labels(syn, "Indian synthetic message dataset")
    hard_negatives = pd.read_csv(DATA / "synthetic" / "indian_hard_negatives.csv", encoding="utf-8")
    hard_negatives = _with_binary_labels(
        hard_negatives, "Indian synthetic financial hard negatives"
    )
    syn = pd.concat([syn, hard_negatives], ignore_index=True, sort=False)
    synthetic_message_rows = int(len(syn))
    syn["text"] = syn["text"].map(normalize_message)
    syn = syn.drop(columns=["label"], errors="ignore").rename(columns={"label_bin": "label"})
    syn, syst = dedupe_messages(syn, "text", "label")
    syn["source"] = "Digital Kavach synthetic corpus"
    syn.to_csv(PROC / "indian_messages.csv", index=False, encoding="utf-8")
    hold = pd.read_csv(DATA / "synthetic" / "indian_holdout_eval.csv", encoding="utf-8")
    hold = _with_binary_labels(hold, "Indian synthetic holdout dataset")
    hold["text"] = hold["text"].map(normalize_message)
    hold = hold.drop(columns=["label"], errors="ignore")
    hold, holdout_overlap = _remove_holdout_overlap(syn, hold)
    hold.to_csv(PROC / "holdout_eval.csv", index=False, encoding="utf-8")
    report["steps"].append(
        {
            "name": "indian_synthetic",
            "raw_rows": synthetic_message_rows,
            "hard_negative_rows": int(len(hard_negatives)),
            "hard_negative_language_counts": {
                str(k): int(v) for k, v in hard_negatives["language"].value_counts().items()
            },
            **syst.as_dict(),
            "holdout_rows": len(hold),
            "train_holdout_overlap": 0,
            **holdout_overlap,
            "warning": "Synthetic data cannot estimate deployed accuracy.",
        }
    )
    removed_holdout = (
        holdout_overlap["holdout_template_rows_removed"]
        + holdout_overlap["holdout_exact_text_rows_removed"]
    )
    if removed_holdout:
        report["warnings"].append(
            f"Removed {removed_holdout} synthetic holdout rows that overlapped training text/template families"
        )
    if hold.empty:
        report["warnings"].append(
            "No independent synthetic holdout rows remain after leakage filtering; holdout metrics will be omitted."
        )

    # ---------------- PhishTank verified feed ----------------
    pt = pd.read_csv(RAW / "phishtank_online_valid.csv", encoding="utf-8", dtype=str)
    pt = pt[(pt["verified"].str.lower() == "yes") & (pt["online"].str.lower() == "yes")]
    pt["url"] = pt["url"].map(normalize_url)
    pt, pst = dedupe_urls(pt.rename(columns={"phish_id": "id"}), "url", "target")
    pt["domain"] = pt["url"].map(registered_domain)
    pt["category"] = "verified_phishing"
    pt["verification_status"] = "community_verified"
    pt["confidence"] = 0.95
    keep = [
        "id",
        "url",
        "domain",
        "submission_time",
        "verification_time",
        "target",
        "category",
        "verification_status",
        "confidence",
        "phish_detail_url",
    ]
    pt = pt[[c for c in keep if c in pt.columns]]
    pt.to_csv(PROC / "phishtank_verified.csv", index=False, encoding="utf-8")
    report["steps"].append(
        {
            "name": "phishtank_verified",
            **pst.as_dict(),
            "final_rows": len(pt),
            "submission_time_min": str(pt["submission_time"].min()),
            "submission_time_max": str(pt["submission_time"].max()),
        }
    )

    # ---------------- OpenPhish (suspicious, unverified) ----------------
    op_path = RAW / "openphish_feed.txt"
    op_rows = []
    if op_path.exists():
        for i, line in enumerate(
            op_path.read_text(encoding="utf-8", errors="replace").splitlines(), 1
        ):
            u = normalize_url(line.strip())
            if u.startswith(("http://", "https://")):
                op_rows.append(
                    {
                        "id": f"op-{i}",
                        "url": u,
                        "domain": registered_domain(u),
                        "category": "suspicious_unverified",
                        "source": "OpenPhish community feed",
                        "verification_status": "unverified_automated",
                        "confidence": 0.6,
                    }
                )
    op = pd.DataFrame(op_rows)
    if len(op):
        op, _ = dedupe_urls(op, "url", "category")
    op.to_csv(PROC / "openphish_suspicious.csv", index=False, encoding="utf-8")
    report["steps"].append(
        {
            "name": "openphish_suspicious",
            "final_rows": len(op),
            "note": "Automated feed, non-commercial use, NOT confirmed phishing.",
        }
    )

    # ---------------- Tranco popularity baseline ----------------
    tr_zip = RAW / "tranco_top1m.csv.zip"
    if tr_zip.exists():
        tr_path = _extract("tranco_top1m.csv.zip", ".csv", "top-1m.csv")
        tr = pd.read_csv(tr_path, header=None, names=["rank", "domain"], encoding="utf-8")
        tr["domain"] = tr["domain"].str.lower().str.strip()
        tranco_raw_rows = int(len(tr))
        tr = tr.head(100_000).copy()
        tr.to_csv(PROC / "tranco_domains.csv", index=False, encoding="utf-8")
        source_note = "extracted top-100k sample from raw Tranco top-1M ZIP"
    else:
        tr = pd.read_csv(PROC / "tranco_domains.csv", encoding="utf-8")
        tranco_raw_rows = int(len(tr))
        tr = tr.head(100_000).copy()
        source_note = "reused processed top-100k baseline (raw ZIP not present; offline fallback)"
    report["steps"].append(
        {
            "name": "tranco_popularity",
            "raw_rows": tranco_raw_rows,
            "processed_rows": int(len(tr)),
            "note": "Popularity is not proof of safety. " + source_note,
        }
    )

    # Add a disjoint Tranco control partition to URL training. A separate
    # validation partition guides model selection; an untouched partition is
    # reserved for the final false-positive diagnostic.
    excluded_domains = set(df["domain_group"].astype(str)) | set(pt["domain"].dropna().astype(str))
    tr_train, tr_validation, tr_holdout = _split_tranco_controls(tr, excluded_domains)
    tranco_hash = sha256_file(RAW / "tranco_top1m.csv.zip")
    tranco_rows = pd.DataFrame(
        {
            "url": [f"https://{domain}/" for domain in tr_train["domain"]],
            "label": 0,
            "domain_group": tr_train["domain_group"].tolist(),
            "source": "Tranco popularity control (not verified safe)",
            "origin": "control",
            "sha256": tranco_hash,
        }
    )
    df = pd.concat([df, tranco_rows], ignore_index=True)
    df.to_csv(PROC / "url_dataset.csv", index=False, encoding="utf-8")
    tr_validation.to_csv(PROC / "tranco_validation_domains.csv", index=False, encoding="utf-8")
    tr_holdout.to_csv(PROC / "tranco_holdout_domains.csv", index=False, encoding="utf-8")
    report["steps"].append(
        {
            "name": "tranco_url_controls",
            "training_control_rows_added": int(len(tr_train)),
            "validation_control_rows": int(len(tr_validation)),
            "untouched_control_rows": int(len(tr_holdout)),
            "overlapping_domains_excluded": int(
                len(tr) - len(tr_train) - len(tr_validation) - len(tr_holdout)
            ),
            "url_training_rows_after_controls": int(len(df)),
            "note": "Popularity is a weak benign-looking control only, not verified ground truth or proof of safety.",
        }
    )

    report["completed_at"] = utcnow()
    DATA_REPORTS.mkdir(parents=True, exist_ok=True)
    (DATA_REPORTS / "cleaning_report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False, default=str), encoding="utf-8"
    )
    return report


def write_markdown(r: dict) -> str:
    out = [
        "# Phase 4 - Dataset cleaning report",
        "",
        f"Executed: {r['started_at']} -> {r['completed_at']}",
        "",
        "| Step | Metric | Value |",
        "|---|---|---|",
    ]
    for st in r["steps"]:
        for k, v in st.items():
            if k in ("name", "warning"):
                continue
            out.append(f"| {st['name']} | {k} | {v} |")
    out += [
        "",
        "## Design decisions",
        "",
        "- PhiUSIIL `URLSimilarityIndex` (100 for every legitimate row), `IsHTTPS` (1 for every legitimate row) "
        "and all HTML/page-derived columns were discarded; only the raw URL string is used for ML features.",
        "- Exact duplicate URLs and URLs with conflicting labels are removed before splitting.",
        "- Registered domains with conflicting labels are removed entirely to prevent domain leakage.",
        "- Verified phishing, unverified suspicious and malware indicators are stored in separate files/categories.",
        "- Raw source files are unchanged; SHA-256 recorded for the URL dataset.",
        "- Synthetic Indian messages are labelled `origin=synthetic` and are never presented as real incidents.",
        "",
    ]
    if r["warnings"]:
        out += ["## Warnings", ""] + [f"- {w}" for w in r["warnings"]] + [""]
    return "\n".join(out)


def main() -> None:
    r = clean()
    (REPORTS / "04_cleaning_report.md").write_text(write_markdown(r), encoding="utf-8")
    for s in r["steps"]:
        print(f"  {s['name']:24s} final={s.get('final_rows', s.get('output_rows', '?'))}  {s}")
    print("cleaning complete")


if __name__ == "__main__":
    main()
