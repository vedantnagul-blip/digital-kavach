#!/usr/bin/env python3
"""Train the four independent Digital Kavach specialist models."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from config.settings import DATA_REPORTS                                  # noqa: E402
from models.training.train_all import (train_url_models, train_message_models,  # noqa: E402
                                       train_brand_model, train_category_model)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("task_positional", nargs="?", choices=["all", "url", "message", "brand", "category"])
    ap.add_argument("--task", dest="task_option", choices=["all", "url", "message", "brand", "category"])
    args = ap.parse_args()
    task = args.task_option or args.task_positional or "all"
    fns = {"url": train_url_models, "message": train_message_models,
           "brand": train_brand_model, "category": train_category_model}
    todo = fns.keys() if task == "all" else [task]
    summary = {}
    for t in todo:
        print(f"\n=== training {t} ===", flush=True)
        r = fns[t]()
        if r.get("status") in {"skipped", "evaluated_not_promoted"}:
            print(f"  {t}: {r['status']} — {r.get('reason', 'promotion guardrail not met')}")
            summary[t] = r
        elif t == "brand":
            print(f"  {t}: F1={r['f1']} PR-AUC={r['pr_auc']} FPR={r['false_positive_rate']} rows={r['support']}")
            summary[t] = {"status": "trained", "f1": r["f1"], "pr_auc": r["pr_auc"], "fpr": r["false_positive_rate"]}
        elif t == "category":
            print(f"  {t}: {r['status']} macro-F1={r.get('metrics', {}).get('macro_f1_test_categories')}")
            summary[t] = r
        else:
            b = r["selected"]
            print(f"  selected={b['model']} F1={b.get('f1', b.get('test_f1'))} "
                  f"PR-AUC={b.get('pr_auc', b.get('test_pr_auc'))} "
                  f"FPR={b.get('false_positive_rate', b.get('test_false_positive_rate'))}")
            summary[t] = {"status": "trained", "selected": b["model"], "f1": b.get("f1", b.get("test_f1")),
                          "pr_auc": b.get("pr_auc", b.get("test_pr_auc")),
                          "fpr": b.get("false_positive_rate", b.get("test_false_positive_rate"))}
    (DATA_REPORTS / "training_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print("\nTraining complete. Metrics written to data/reports/")


if __name__ == "__main__":
    main()
