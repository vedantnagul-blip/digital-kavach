#!/usr/bin/env python3
"""Generate Phase 2 quality, provenance and group-disjoint split evidence.

Reads immutable UCI ZIP snapshots produced by phase2_acquire_uci.py. Exports
hashes/labels/locators only; message text and full URLs are not copied to reports.
No model training or evaluation occurs.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import ipaddress
import json
import re
import zipfile
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

VERSION = "1.0.0"
SEED = "digital-kavach-phase2-group-split-v1"
URL_ONLY = {
    "URL",
    "URLLength",
    "Domain",
    "DomainLength",
    "IsDomainIP",
    "TLD",
    "TLDLength",
    "NoOfSubDomain",
    "HasObfuscation",
    "NoOfObfuscatedChar",
    "ObfuscationRatio",
    "NoOfLettersInURL",
    "LetterRatioInURL",
    "CharContinuationRate",
    "NoOfDegitsInURL",
    "DegitRatioInURL",
    "NoOfEqualsInURL",
    "NoOfQMarkInURL",
    "NoOfAmpersandInURL",
    "NoOfOtherSpecialCharsInURL",
    "SpacialCharRatioInURL",
    "IsHTTPS",
}
AMBIGUOUS = {"URLSimilarityIndex", "TLDLegitimateProb", "URLCharProb"}
EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d[\d\s().-]{7,}\d)(?!\w)")


def sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def normalized_message(value: str) -> str:
    return " ".join(value.casefold().split())


def map_sms_label(label: str) -> str:
    if label == "spam":
        return "spam_message"
    if label == "ham":
        return "unknown"
    raise ValueError(f"unsupported SMS publisher label: {label!r}")


def map_phiusiil_label(label: str) -> str:
    if label == "0":
        return "phishing_url"
    if label == "1":
        return "benign_url_control_unverified"
    raise ValueError(f"unsupported PhiUSIIL publisher label: {label!r}")


def split_for_group(group: str) -> str:
    bucket = int(sha(f"{SEED}:{group}")[:8], 16) % 100
    return "train" if bucket < 70 else "validation" if bucket < 85 else "protected_test"


def assert_group_disjoint(group_splits: dict[str, set[str]], dataset_id: str) -> None:
    overlaps = {group: sorted(splits) for group, splits in group_splits.items() if len(splits) > 1}
    if overlaps:
        raise ValueError(
            f"{dataset_id}: leakage groups cross split boundaries: {list(overlaps.items())[:5]}"
        )


_TLD_EXTRACTOR = None


@lru_cache(maxsize=250000)
def registrable_domain(host: str) -> str:
    global _TLD_EXTRACTOR
    try:
        return "ip:" + str(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        pass
    try:
        import tldextract
    except ImportError as exc:
        raise RuntimeError(
            "tldextract is required for registrable-domain leakage grouping"
        ) from exc
    if _TLD_EXTRACTOR is None:
        _TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
    result = _TLD_EXTRACTOR(host)
    if not result.domain or not result.suffix:
        return "unregistered-host:" + host.casefold()
    return f"{result.domain}.{result.suffix}".casefold()


def load_zip_member(zip_path: Path, basename: str) -> bytes:
    with zipfile.ZipFile(zip_path) as archive:
        matches = [
            m
            for m in archive.infolist()
            if not m.is_dir() and Path(m.filename).name.casefold() == basename.casefold()
        ]
        if len(matches) != 1:
            raise ValueError(f"{zip_path}: expected one {basename}, found {len(matches)}")
        return archive.read(matches[0])


def write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_provenance(records: list[dict], path: Path) -> None:
    """Persist metadata only; reviewer excerpts are excluded from provenance."""
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        for row in records:
            metadata = {key: value for key, value in row.items() if key != "review_material"}
            stream.write(json.dumps(metadata, sort_keys=True) + "\n")


def redact_review_sms(message: str) -> str:
    """Create a reviewer-only excerpt; raw text never enters provenance output."""
    value = EMAIL_RE.sub("[EMAIL REDACTED]", message)
    value = PHONE_RE.sub("[PHONE REDACTED]", value)
    value = re.sub(
        r"(?i)\b(?:otp|one[ -]?time password)\s*[:#-]?\s*\d{4,8}\b", "[OTP REDACTED]", value
    )
    value = re.sub(r"(?<!\d)\d{9,}(?!\d)", "[LONG NUMBER REDACTED]", value)
    return value[:1200]


def defang_review_url(value: str) -> str:
    """Return a non-clickable URL excerpt with query and fragment removed."""
    try:
        parsed = urlsplit(value if "://" in value else "http://" + value)
        scheme = "hxxps" if parsed.scheme.casefold() == "https" else "hxxp"
        host = (parsed.hostname or "").replace(".", "[.]")
        path = parsed.path[:300].replace(".", "[.]")
        return f"{scheme}://{host}{path}"
    except ValueError:
        return "[URL REDACTED — malformed source value]"


def write_review_sample(dataset_id: str, records: list[dict], out: Path) -> str:
    review_dir = out / "review_package"
    review_dir.mkdir(parents=True, exist_ok=True)
    eligible = [row for row in records if row.get("split") in {"train", "validation"}]
    selected = []
    for label in sorted({row["original_label"] for row in eligible}):
        label_rows = [row for row in eligible if row["original_label"] == label]
        selected.extend(sorted(label_rows, key=lambda row: sha(row["record_id"]))[:25])
    payload = {
        "dataset_id": dataset_id,
        "sample_size": len(selected),
        "selection": "deterministic stratified SHA-256 sample (up to 25 per publisher class) from train/validation only; protected-test rows excluded; redacted SMS or defanged URL excerpts included; publisher labels hidden for blind review",
        "review_status": "pending_independent_review",
        "review_fields": [
            "reviewer_1_id",
            "reviewer_1_decision",
            "reviewer_1_confidence",
            "reviewer_1_reviewed_at_utc",
            "reviewer_2_id",
            "reviewer_2_decision",
            "reviewer_2_confidence",
            "reviewer_2_reviewed_at_utc",
            "disagreement",
            "adjudicator_id",
            "adjudicated_decision",
            "adjudicated_at_utc",
            "reason",
            "redaction_status",
        ],
        "samples": [
            {
                "record_id": row["record_id"],
                "source_record_locator": row["source_record_locator"],
                "source_row_sha256": row["source_row_sha256"],
                "review_status": "pending",
                "review_material": row.get("review_material", "[No safe review excerpt available]"),
            }
            for row in selected
        ],
        "reviewer_safety_notice": "Review material is heuristically redacted and URLs are defanged. Do not click, open, copy into a browser, or follow any URL. If personal data remains visible, mark needs_redaction and stop reviewing that sample.",
    }
    path = review_dir / f"{dataset_id}_review_sample.json"
    write_json(path, payload)
    return path.relative_to(out).as_posix()


def audit_sms(zip_path: Path, manifest: dict, out: Path) -> dict:
    raw = load_zip_member(zip_path, "SMSSpamCollection")
    text = raw.decode("utf-8-sig", errors="strict")
    labels, seen, normalized_counts = Counter(), defaultdict(set), Counter()
    records, splits = [], Counter()
    group_splits = defaultdict(set)
    pii_email = pii_phone = empty = 0
    for source_line, line in enumerate(io.StringIO(text), start=1):
        line = line.rstrip("\r\n")
        if not line:
            empty += 1
            continue
        label, sep, message = line.partition("\t")
        if not sep or label not in {"ham", "spam"} or not message.strip():
            raise ValueError(f"invalid SMS source row {source_line}")
        labels[label] += 1
        norm = normalized_message(message)
        record_hash = sha(label + "\t" + message)
        group = "message:" + sha(norm)
        split = split_for_group(group)
        group_splits[group].add(split)
        splits[split] += 1
        seen[norm].add(label)
        normalized_counts[norm] += 1
        pii_email += len(EMAIL_RE.findall(message))
        pii_phone += len(PHONE_RE.findall(message))
        records.append(
            {
                "record_id": f"uci_sms_spam_228:{source_line}",
                "source_id": "uci_sms_spam_228",
                "review_material": redact_review_sms(message),
                "acquisition_id": manifest["acquisition_id"],
                "raw_sha256": manifest["raw_snapshot"]["sha256"],
                "source_record_locator": f"SMSSpamCollection:{source_line}",
                "source_row_sha256": record_hash,
                "record_type": "message",
                "original_label": label,
                "normalized_label": map_sms_label(label),
                "label_mapping_version": "uci-sms-label-map-v1",
                "mapping_rationale": "Publisher spam remains spam_message; publisher ham maps to unknown, never safe_message.",
                "language": None,
                "origin": "public_dataset",
                "event_time_original": None,
                "event_time_utc": None,
                "observed_at": manifest["acquired_at"],
                "campaign_id": None,
                "registrable_domain": None,
                "template_id": None,
                "duplicate_group_id": group,
                "label_confidence": "unassessed",
                "review_status": "pending",
                "reviewer_ids": [],
                "preprocessing_version": "phase2-audit-1.0.0",
                "split": split,
            }
        )
    assert_group_disjoint(group_splits, "uci_sms_spam_228")
    conflict_groups = sum(1 for values in seen.values() if len(values) > 1)
    duplicate_groups = sum(1 for count in normalized_counts.values() if count > 1)
    if len(records) != manifest["record_count"]:
        raise ValueError("SMS parsed count differs from acquisition manifest")
    base = out / "uci_sms_spam"
    base.mkdir(parents=True, exist_ok=True)
    write_provenance(records, base / "row_provenance.jsonl")
    review_package = write_review_sample("uci_sms_spam_228", records, out)
    split_rows = defaultdict(list)
    for row in records:
        split_rows[row["split"]].append(row["source_record_locator"])
    for split, ids in split_rows.items():
        (base / f"{split}_manifest.json").write_text(
            json.dumps(
                {
                    "dataset_id": "uci_sms_spam_228",
                    "split": split,
                    "seed": SEED,
                    "raw_snapshot_sha256": manifest["raw_snapshot"]["sha256"],
                    "grouping": "exact casefold+whitespace normalized message hash",
                    "row_ids": ids,
                    "protected": split == "protected_test",
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    return {
        "dataset_id": "uci_sms_spam_228",
        "rows": len(records),
        "publisher_label_counts": dict(labels),
        "empty_rows": empty,
        "exact_normalized_duplicate_groups": duplicate_groups,
        "conflicting_label_groups": conflict_groups,
        "pii_pattern_occurrences": {"email_like": pii_email, "phone_like": pii_phone},
        "split_row_counts": dict(splits),
        "group_overlap": {
            "cross_split_group_count": 0,
            "grouping": "exact casefold+whitespace normalized message hash",
        },
        "limitations": [
            "Only exact normalized message duplicates are grouped; campaign/template/near-duplicate linkage is unavailable.",
            "Publisher ham maps to unknown, not safe_message.",
            "Spam remains spam_message, not scam/fraud.",
            "PII pattern counts are heuristic signals, not proof of absence.",
            "No source event timestamps; temporal evaluation is not claimed.",
        ],
        "provenance_file": "uci_sms_spam/row_provenance.jsonl",
        "review_package": review_package,
    }


def audit_phiusiil(zip_path: Path, manifest: dict, out: Path) -> dict:
    raw = load_zip_member(zip_path, "PhiUSIIL_Phishing_URL_Dataset.csv")
    reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig", errors="strict")))
    if not reader.fieldnames:
        raise ValueError("PhiUSIIL CSV header missing")
    fields = [name.strip() for name in reader.fieldnames]
    field_map = {name.casefold(): name for name in fields}
    if "url" not in field_map or "label" not in field_map:
        raise ValueError("PhiUSIIL URL or label column missing")
    labels, domains, url_hashes = Counter(), Counter(), defaultdict(set)
    rows, splits, domain_split = [], Counter(), defaultdict(set)
    missing_url = invalid_label = invalid_host = 0
    for row_no, row in enumerate(reader, start=2):
        url = (row.get(field_map["url"]) or "").strip()
        label = (row.get(field_map["label"]) or "").strip()
        if not url:
            missing_url += 1
            continue
        if label not in {"0", "1"}:
            invalid_label += 1
            continue
        try:
            parsed = urlsplit(url if "://" in url else "http://" + url)
            host = (parsed.hostname or "").strip(".").casefold()
        except ValueError:
            invalid_host += 1
            continue
        if not host:
            invalid_host += 1
            continue
        domain = registrable_domain(host)
        labels[label] += 1
        domains[domain] += 1
        url_hashes[sha(url.casefold())].add(label)
        group = "registrable_domain:" + domain
        split = split_for_group(group)
        splits[split] += 1
        domain_split[domain].add(split)
        rows.append(
            {
                "record_id": f"phiusiil_uci_967:{row_no}",
                "source_id": "phiusiil_uci_967",
                "review_material": defang_review_url(url),
                "acquisition_id": manifest["acquisition_id"],
                "raw_sha256": manifest["raw_snapshot"]["sha256"],
                "source_record_locator": f"PhiUSIIL_Phishing_URL_Dataset.csv:{row_no}",
                "source_row_sha256": sha(json.dumps(row, sort_keys=True, ensure_ascii=False)),
                "record_type": "url",
                "original_label": label,
                "normalized_label": map_phiusiil_label(label),
                "label_mapping_version": "phiusiil-label-map-v1",
                "mapping_rationale": "Publisher label 0 maps to phishing_url; publisher label 1 remains an unverified benign URL control.",
                "language": None,
                "origin": "public_dataset",
                "event_time_original": None,
                "event_time_utc": None,
                "observed_at": manifest["acquired_at"],
                "campaign_id": None,
                "registrable_domain": domain,
                "template_id": None,
                "duplicate_group_id": group,
                "label_confidence": "unassessed",
                "review_status": "pending",
                "reviewer_ids": [],
                "preprocessing_version": "phase2-audit-1.0.0",
                "split": split,
            }
        )
    conflicts = sum(1 for values in url_hashes.values() if len(values) > 1)
    duplicate_urls = len(url_hashes) - sum(1 for values in url_hashes.values() if len(values) == 1)
    overlap = [domain for domain, assigned in domain_split.items() if len(assigned) > 1]
    assert_group_disjoint(domain_split, "phiusiil_uci_967")
    if len(rows) != manifest["record_count"]:
        raise ValueError(
            f"PhiUSIIL usable rows {len(rows)} differ from acquisition manifest {manifest['record_count']}"
        )
    base = out / "phiusiil_uci_967"
    base.mkdir(parents=True, exist_ok=True)
    write_provenance(rows, base / "row_provenance.jsonl")
    review_package = write_review_sample("phiusiil_uci_967", rows, out)
    split_rows = defaultdict(list)
    for row in rows:
        split_rows[row["split"]].append(row["source_record_locator"])
    for split, ids in split_rows.items():
        (base / f"{split}_manifest.json").write_text(
            json.dumps(
                {
                    "dataset_id": "phiusiil_uci_967",
                    "split": split,
                    "seed": SEED,
                    "raw_snapshot_sha256": manifest["raw_snapshot"]["sha256"],
                    "grouping": "registrable domain via bundled Public Suffix List",
                    "row_ids": ids,
                    "protected": split == "protected_test",
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    excluded = {"FILENAME", "label"}
    url_features = sorted(set(fields) & URL_ONLY)
    ambiguous = sorted(set(fields) & AMBIGUOUS)
    page_features = sorted(set(fields) - set(url_features) - set(ambiguous) - excluded)
    return {
        "dataset_id": "phiusiil_uci_967",
        "rows": len(rows),
        "publisher_label_counts": dict(labels),
        "missing_url_rows": missing_url,
        "invalid_label_rows": invalid_label,
        "invalid_host_rows": invalid_host,
        "unique_registrable_domains": len(domains),
        "duplicate_url_groups": duplicate_urls,
        "conflicting_url_label_groups": conflicts,
        "registrable_domain_overlap_count": len(overlap),
        "split_row_counts": dict(splits),
        "group_overlap": {
            "cross_split_group_count": len(overlap),
            "grouping": "registrable domain",
        },
        "feature_inventory": {
            "excluded_identifier_and_target": sorted(excluded),
            "url_lexical_or_host_features": url_features,
            "ambiguous_engineered_or_population_features": ambiguous,
            "page_or_html_derived_or_not_proven_url_only": page_features,
            "policy": "Only URL lexical/host features are candidates for URL-only inference; ambiguous/page-derived features excluded pending review.",
        },
        "limitations": [
            "No source event timestamps; temporal generalization cannot be claimed.",
            "Many features require webpage/HTML access and are unavailable to a URL-string-only scanner.",
            "TLDLegitimateProb, URLSimilarityIndex and URLCharProb are conservatively ambiguous.",
            "Class-specific collection artefacts and source sampling bias require independent review.",
        ],
        "provenance_file": "phiusiil_uci_967/row_provenance.jsonl",
        "review_package": review_package,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=Path("artifacts/phase2"))
    parser.add_argument("--output", type=Path, default=Path("artifacts/phase2/audit"))
    args = parser.parse_args()
    manifest_paths = sorted((args.input / "manifests").glob("*.json"))
    if not manifest_paths:
        raise SystemExit("no acquisition manifests found")
    manifests = {}
    for path in manifest_paths:
        manifest = json.loads(path.read_text(encoding="utf-8"))
        source_id = path.stem
        if manifest.get("source_id") != source_id:
            raise SystemExit(f"manifest filename/source_id mismatch: {path}")
        if manifest.get("status") not in {"acquired_unvalidated", "validated"}:
            raise SystemExit(
                f"unexpected acquisition status for {source_id}: {manifest.get('status')}"
            )
        snapshot = manifest.get("raw_snapshot", {})
        raw_path = args.input / snapshot.get("relative_path", "")
        if not raw_path.is_file():
            raise SystemExit(f"raw snapshot missing for {source_id}: {raw_path}")
        if raw_path.stat().st_size != snapshot.get("bytes"):
            raise SystemExit(f"raw snapshot byte-size mismatch for {source_id}")
        if hashlib.sha256(raw_path.read_bytes()).hexdigest() != snapshot.get("sha256"):
            raise SystemExit(f"raw snapshot hash mismatch for {source_id}")
        if not isinstance(manifest.get("record_count"), int) or manifest["record_count"] <= 0:
            raise SystemExit(f"invalid record_count for {source_id}")
        manifests[source_id] = manifest
    reports = {}
    for source_id, manifest in manifests.items():
        raw_path = args.input / manifest["raw_snapshot"]["relative_path"]
        if source_id == "uci_sms_spam_228":
            reports[source_id] = audit_sms(raw_path, manifest, args.output)
        elif source_id == "phiusiil_uci_967":
            reports[source_id] = audit_phiusiil(raw_path, manifest, args.output)
        else:
            raise SystemExit(f"unapproved dataset encountered: {source_id}")
    if set(reports) != {"uci_sms_spam_228", "phiusiil_uci_967"}:
        raise SystemExit("both controlled UCI datasets are required for combined Phase 2 audit")
    result = {
        "schema_version": "1.0.0",
        "audit_version": VERSION,
        "split_seed": SEED,
        "technical_audit_status": "PASS",
        "acceptance_status": "BLOCKED_EXTERNAL_GOVERNANCE",
        "datasets": reports,
        "blockers": [
            {
                "gate": "independent_human_review",
                "status": "pending_external_reviewer",
                "reason": "No independent reviewer decisions or adjudication records have been supplied.",
            },
            {
                "gate": "source_legal_terms_approval",
                "status": "pending_qualified_owner_review",
                "reason": "Publisher attribution and licence metadata are recorded, but no qualified owner/legal reviewer has approved the intended training, retention and redistribution scope.",
            },
            {
                "gate": "sms_campaign_leakage",
                "status": "limited_by_source",
                "reason": "Publisher corpus lacks reliable campaign/template/near-duplicate identifiers; exact normalized-message groups are disjoint, but broader campaign leakage cannot be ruled out.",
            },
            {
                "gate": "phiusiil_feature_compatibility",
                "status": "pending_independent_review",
                "reason": "URL-only feature candidates are inventoried; compatibility and collection artefacts require independent review.",
            },
            {
                "gate": "protected_test_custody",
                "status": "pending_owner_authorization",
                "reason": "Protected-test partitions are generated as manifests only; access custody and authorization are not established.",
            },
        ],
        "known_limitations": [
            {
                "limitation": "temporal_generalization",
                "status": "not_supported_by_source",
                "reason": "Source event timestamps are unavailable; no temporal claim is made.",
            }
        ],
        "notice": "Technical provenance and split checks passed for the acquired snapshots. This is not legal sign-off, human-review completion, training authorization, or Phase 2 acceptance. No model training or accuracy claims.",
    }
    write_json(args.output / "phase2_quality_and_leakage_report.json", result)
    lines = [
        "# Phase 2 dataset quality and leakage audit",
        "",
        f"Audit version: {VERSION}",
        f"Split seed: {SEED}",
        "",
        "**Technical audit: PASS. Acceptance: BLOCKED_EXTERNAL_GOVERNANCE.** This report does not authorize training.",
        "",
    ]
    for key, report in reports.items():
        lines += [
            f"## {key}",
            "",
            f"- Rows: {report['rows']}",
            f"- Publisher labels: {json.dumps(report['publisher_label_counts'], sort_keys=True)}",
            f"- Split rows: {json.dumps(report['split_row_counts'], sort_keys=True)}",
            f"- Provenance: {report['provenance_file']}",
            "",
        ]
        if key == "phiusiil_uci_967":
            inv = report["feature_inventory"]
            lines += [
                "### Feature availability",
                "",
                f"- URL lexical/host candidates: {len(inv['url_lexical_or_host_features'])}",
                f"- Ambiguous engineered features: {len(inv['ambiguous_engineered_or_population_features'])}",
                f"- Page-derived or unproven URL-only features: {len(inv['page_or_html_derived_or_not_proven_url_only'])}",
                "",
            ]
    lines += ["## Mandatory external gates", ""] + [
        f"- **{item['gate']}** ({item['status']}): {item['reason']}" for item in result["blockers"]
    ]
    lines += ["", "## Known source limitations", ""] + [
        f"- **{item['limitation']}** ({item['status']}): {item['reason']}"
        for item in result["known_limitations"]
    ]
    (args.output / "PHASE2_AUDIT_SUMMARY.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "technical_audit_status": result["technical_audit_status"],
                "acceptance_status": result["acceptance_status"],
                "datasets": {
                    k: {"rows": v["rows"], "split_row_counts": v["split_row_counts"]}
                    for k, v in reports.items()
                },
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
