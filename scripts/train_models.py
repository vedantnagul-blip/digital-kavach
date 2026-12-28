#!/usr/bin/env python3
"""Train the four independent Digital Kavach specialist models."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from config.settings import DATA_REPORTS, KB, MODELS  # noqa: E402
from datasets.downloaders import utcnow  # noqa: E402
from models.training.train_all import (  # noqa: E402
    train_brand_model,
    train_category_model,
    train_message_models,
    train_url_models,
)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "task_positional", nargs="?", choices=["all", "url", "message", "brand", "category"]
    )
    ap.add_argument(
        "--task", dest="task_option", choices=["all", "url", "message", "brand", "category"]
    )
    args = ap.parse_args()
    task = args.task_option or args.task_positional or "all"
    fns = {
        "url": train_url_models,
        "message": train_message_models,
        "brand": train_brand_model,
        "category": train_category_model,
    }
    todo = fns.keys() if task == "all" else [task]
    summary = {}
    for t in todo:
        print(f"\n=== training {t} ===", flush=True)
        try:
            r = fns[t]()
        except Exception as exc:  # noqa: BLE001 - record and continue independent tasks
            r = {
                "task": t,
                "status": "failed",
                "error_type": type(exc).__name__,
                "reason": str(exc),
            }
            print(f"  {t}: FAILED — {type(exc).__name__}: {exc}")
        if r.get("status") in {"skipped", "evaluated_not_promoted", "failed"}:
            print(f"  {t}: {r['status']} — {r.get('reason', 'promotion guardrail not met')}")
            summary[t] = r
        elif t == "brand":
            print(
                f"  {t}: F1={r['f1']} PR-AUC={r['pr_auc']} FPR={r['false_positive_rate']} rows={r['support']}"
            )
            summary[t] = {
                "status": "trained",
                "f1": r["f1"],
                "pr_auc": r["pr_auc"],
                "fpr": r["false_positive_rate"],
            }
        elif t == "category":
            print(
                f"  {t}: {r['status']} macro-F1={r.get('metrics', {}).get('macro_f1_test_categories')}"
            )
            summary[t] = r
        else:
            b = r["selected"]
            print(
                f"  selected={b['model']} F1={b.get('f1', b.get('test_f1'))} "
                f"PR-AUC={b.get('pr_auc', b.get('test_pr_auc'))} "
                f"FPR={b.get('false_positive_rate', b.get('test_false_positive_rate'))}"
            )
            summary[t] = {
                "status": "trained",
                "selected": b["model"],
                "f1": b.get("f1", b.get("test_f1")),
                "pr_auc": b.get("pr_auc", b.get("test_pr_auc")),
                "fpr": b.get("false_positive_rate", b.get("test_false_positive_rate")),
            }
    (DATA_REPORTS / "training_summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )

    # Inventory every knowledge-base file with a content hash and safe schema summary.
    import hashlib

    inventory = []
    for path in sorted(KB.rglob("*")):
        if not path.is_file():
            continue
        item = {
            "path": path.relative_to(KB).as_posix(),
            "size_bytes": path.stat().st_size,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "format": path.suffix.lower().lstrip(".") or "unknown",
        }
        if path.suffix.lower() == ".json":
            try:
                document = json.loads(path.read_text(encoding="utf-8"))
                item["valid_json"] = True
                item["top_level_keys"] = sorted(document) if isinstance(document, dict) else []
                item["record_counts"] = {
                    key: len(document[key])
                    for key in ("records", "patterns", "categories", "indicator_library")
                    if isinstance(document, dict) and isinstance(document.get(key), list)
                }
            except (OSError, ValueError, TypeError) as exc:
                item.update({"valid_json": False, "error_type": type(exc).__name__})
        inventory.append(item)

    model_metadata = {}
    for model_name in ("url_model", "message_model", "brand_model", "category_model"):
        metadata_path = MODELS / f"{model_name}.metadata.json"
        if metadata_path.is_file():
            try:
                model_metadata[model_name] = json.loads(metadata_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                model_metadata[model_name] = {"status": "metadata_unreadable"}
        else:
            model_metadata[model_name] = {"status": "artifact_not_present"}

    statuses = [item.get("status", "trained") for item in summary.values()]
    overall = (
        "completed"
        if statuses and all(value in {"trained", "trained_and_promoted"} for value in statuses)
        else "completed_with_gaps"
    )
    report = {
        "schema_version": 1,
        "architecture": "digital_kavach_four_specialist_models_v1",
        "generated_at": utcnow(),
        "overall_status": overall,
        "models": summary,
        "model_metadata": model_metadata,
        "knowledge_base_inventory": inventory,
        "limitations": [
            "A completed training run does not certify production readiness.",
            "Category classification is descriptive and must not independently determine fraud verdicts.",
            "Synthetic and weakly labelled records must be evaluated separately from independently verified real-world data.",
            "Review dataset licences and source restrictions before redistribution or commercial use.",
        ],
    }
    (DATA_REPORTS / "unified_training_report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    lines = [
        "# Digital Kavach — Unified Four-Model Training Report",
        "",
        f"- Generated: {report['generated_at']}",
        f"- Overall status: **{overall}**",
        "- Architecture: URL, Message, Brand, Category → Evidence Aggregation",
        "",
        "## Model run status",
        "",
        "| Model | Status | Details |",
        "|---|---|---|",
    ]
    for name, result in summary.items():
        detail = result.get("reason") or result.get("selected") or result.get("model") or ""
        lines.append(
            f"| {name} | {result.get('status', 'trained')} | {str(detail).replace('|', '/')} |"
        )
    lines += [
        "",
        "## Knowledge-base inventory",
        "",
        "| File | Format | SHA-256 | Record counts |",
        "|---|---|---|---|",
    ]
    for item in inventory:
        lines.append(
            f"| {item['path']} | {item['format']} | {item['sha256']} | {item.get('record_counts', {})} |"
        )
    lines += ["", "## Limitations", ""] + [f"- {value}" for value in report["limitations"]]
    (DATA_REPORTS / "unified_training_report.md").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )
    print("\nTraining run finished. See data/reports/unified_training_report.json and .md.")


if __name__ == "__main__":
    main()
