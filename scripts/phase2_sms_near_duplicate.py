#!/usr/bin/env python3
"""Deterministic SMS near-duplicate candidate generation; never auto-adjudicates campaigns."""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import math
import re
import zipfile
from collections import defaultdict
from pathlib import Path

SPLIT_SEED = "digital-kavach-phase2-group-split-v1"
TOKEN_RE = re.compile(r"[a-z0-9]+")
MAX_MESSAGE_CHARS = 10000
URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)\S+")
PHONE_RE = re.compile(r"(?<!\w)\+?\d[\d\s().-]{7,}\d(?!\w)")


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def normalize(message: str) -> str:
    value = URL_RE.sub(" URLTOKEN ", message.casefold())
    value = PHONE_RE.sub(" NUMTOKEN ", value)
    return " ".join(value.split())


def shingles(value: str, width: int = 4) -> set[str]:
    tokens = TOKEN_RE.findall(value)
    if len(tokens) < width:
        return {" ".join(tokens)} if tokens else set()
    return {" ".join(tokens[i : i + width]) for i in range(len(tokens) - width + 1)}


def jaccard(left: set[str], right: set[str]) -> float:
    union = left | right
    return len(left & right) / len(union) if union else 1.0


def split_for_message(message: str) -> str:
    """Mirror the exact normalized-message split assignment in phase2_audit_acquired.py."""
    exact_normalized = " ".join(message.casefold().split())
    group = "message:" + digest(exact_normalized)
    bucket = int(digest(f"{SPLIT_SEED}:{group}")[:8], 16) % 100
    return "train" if bucket < 70 else "validation" if bucket < 85 else "protected_test"


def candidate_pairs(
    messages: list[tuple[str, str]], threshold: float = 0.72, max_pairs: int = 100000
) -> list[dict]:
    """Return hashed candidate edges. No content or automatic campaign labels are emitted."""
    if (
        not isinstance(threshold, (int, float))
        or not math.isfinite(threshold)
        or not 0.0 <= threshold <= 1.0
    ):
        raise ValueError("threshold must be a finite number between 0 and 1")
    if not isinstance(max_pairs, int) or isinstance(max_pairs, bool) or max_pairs < 1:
        raise ValueError("max_pairs must be a positive integer")
    if not isinstance(messages, list):
        raise TypeError("messages must be a list of (record_id, message) tuples")
    seen_ids = set()
    normalized = []
    for item in messages:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            raise ValueError("each SMS record must contain exactly a record ID and message")
        record_id, message = item
        if not isinstance(record_id, str) or not record_id.strip() or record_id in seen_ids:
            raise ValueError("record IDs must be non-empty and unique strings")
        if not isinstance(message, str):
            raise TypeError("SMS message content must be a string")
        if not message.strip():
            raise ValueError("empty SMS messages are not valid near-duplicate inputs")
        if len(message) > MAX_MESSAGE_CHARS:
            raise ValueError(f"SMS message exceeds {MAX_MESSAGE_CHARS} characters")
        seen_ids.add(record_id)
        normalized.append((record_id, normalize(message)))
    features = {record_id: shingles(text) for record_id, text in normalized}
    splits = {record_id: split_for_message(message) for record_id, message in messages}
    postings = defaultdict(list)
    for record_id, grams in features.items():
        for gram in sorted(grams):
            postings[gram].append(record_id)
    pairs = set()
    for gram in sorted(postings):
        ids = sorted(postings[gram])
        for i, left in enumerate(ids):
            for right in ids[i + 1 :]:
                pairs.add((left, right))
                if len(pairs) > max_pairs:
                    raise ValueError(
                        f"candidate pair cap exceeded ({max_pairs}); narrow the audit explicitly"
                    )
    results = []
    for left, right in sorted(pairs):
        score = jaccard(features[left], features[right])
        if score >= threshold:
            results.append(
                {
                    "left_record_sha256": digest(left),
                    "right_record_sha256": digest(right),
                    "token_shingle_jaccard": round(score, 6),
                    "left_split": splits[left],
                    "right_split": splits[right],
                    "cross_partition_candidate": splits[left] != splits[right],
                    "review_status": "PENDING_HUMAN_ADJUDICATION",
                    "candidate_only": True,
                }
            )
    return results


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=Path("artifacts/phase2"))
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("artifacts/phase2/audit/sms_near_duplicate_candidates.json"),
    )
    parser.add_argument(
        "--csv-output", type=Path, default=Path("artifacts/phase2/sms_candidate_review.csv")
    )
    parser.add_argument("--threshold", type=float, default=0.72)
    parser.add_argument("--max-pairs", type=int, default=100000)
    args = parser.parse_args(argv)
    manifests = sorted((args.input / "manifests").glob("*.json"))
    matches = [
        p
        for p in manifests
        if json.loads(p.read_text(encoding="utf-8")).get("source_id") == "uci_sms_spam_228"
    ]
    if len(matches) != 1:
        raise SystemExit("expected exactly one SMS acquisition manifest")
    manifest = json.loads(matches[0].read_text(encoding="utf-8"))
    raw_path = args.input / manifest["raw_snapshot"]["relative_path"]
    with zipfile.ZipFile(raw_path) as archive:
        members = [m for m in archive.namelist() if Path(m).name == "SMSSpamCollection"]
        if len(members) != 1:
            raise SystemExit("expected one SMSSpamCollection member")
        text = archive.read(members[0]).decode("utf-8-sig")
    messages = []
    for line_no, line in enumerate(io.StringIO(text), start=1):
        label, sep, message = line.rstrip("\r\n").partition("\t")
        if not sep or label not in {"ham", "spam"}:
            raise SystemExit(f"invalid SMS row {line_no}")
        messages.append((f"uci_sms_spam_228:{line_no}", message))
    candidates = candidate_pairs(messages, args.threshold, args.max_pairs)
    payload = {
        "schema_version": "1.0.0",
        "dataset_id": "uci_sms_spam_228",
        "raw_snapshot_sha256": manifest["raw_snapshot"]["sha256"],
        "algorithm": "casefold+whitespace normalization; URL/phone token substitution; token 4-shingle Jaccard",
        "algorithm_version": "1.0.0",
        "threshold": args.threshold,
        "candidate_pair_cap": args.max_pairs,
        "input_rows": len(messages),
        "candidate_pair_count": len(candidates),
        "candidates": candidates,
        "interpretation": "Candidates are triage signals only, not confirmed campaigns/templates. No automatic merging or relabeling. Independent human adjudication is required.",
        "status": "PENDING_INDEPENDENT_REVIEW",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.csv_output.parent.mkdir(parents=True, exist_ok=True)
    with args.csv_output.open("w", encoding="utf-8", newline="") as stream:
        fields = [
            "left_record_sha256",
            "right_record_sha256",
            "token_shingle_jaccard",
            "left_split",
            "right_split",
            "cross_partition_candidate",
            "review_status",
            "candidate_only",
        ]
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(candidates)
    print(json.dumps({k: v for k, v in payload.items() if k != "candidates"}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
