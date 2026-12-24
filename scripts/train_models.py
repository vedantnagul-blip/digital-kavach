#!/usr/bin/env python3
"""Phase 8 - train and compare all three models. Usage: python scripts/train_models.py [url|message|brand|all]"""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from config.settings import DATA_REPORTS                                  # noqa: E402
from models.training.train_all import (train_url_models, train_message_models,  # noqa: E402
                                       train_brand_model)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("task", nargs="?", default="all", choices=["all", "url", "message", "brand"])
    args = ap.parse_args()
    fns = {"url": train_url_models, "message": train_message_models, "brand": train_brand_model}
    todo = fns.keys() if args.task == "all" else [args.task]
    summary = {}
    for t in todo:
        print(f"\n=== training {t} ===", flush=True)
        r = fns[t]()
        if t == "brand":
            print(f"  {t}: F1={r['f1']} PR-AUC={r['pr_auc']} FPR={r['false_positive_rate']} rows={r['support']}")
            summary[t] = {"f1": r["f1"], "pr_auc": r["pr_auc"], "fpr": r["false_positive_rate"]}
        else:
            b = r["selected"]
            print(f"  selected={b['model']} F1={b.get('f1', b.get('test_f1'))} "
                  f"PR-AUC={b.get('pr_auc', b.get('test_pr_auc'))} "
                  f"FPR={b.get('false_positive_rate', b.get('test_false_positive_rate'))}")
            summary[t] = {"selected": b["model"], "f1": b.get("f1", b.get("test_f1")),
                          "pr_auc": b.get("pr_auc", b.get("test_pr_auc")),
                          "fpr": b.get("false_positive_rate", b.get("test_false_positive_rate"))}
    (DATA_REPORTS / "training_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print("\nTraining complete. Metrics written to data/reports/")


if __name__ == "__main__":
    main()
