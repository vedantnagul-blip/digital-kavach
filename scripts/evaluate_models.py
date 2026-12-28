#!/usr/bin/env python3
"""Phase 8/10 - evaluation, confusion matrices, FP/FN and end-to-end tests.

Usage: python scripts/evaluate_models.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from config.settings import DATA, DATA_REPORTS, MODELS, REPORTS  # noqa: E402
from datasets.downloaders import utcnow  # noqa: E402
from detection.risk_engine import RiskEngine  # noqa: E402
from features.url_features import ML_FEATURES, extract_url_features  # noqa: E402
from models.evaluation.metrics import compute_metrics, plot_confusion_matrix  # noqa: E402
from tests.eval_cases import CASES  # noqa: E402

PROC = DATA / "processed"


def _fmt(x) -> str:
    return f"{x:.4f}" if isinstance(x, float) else str(x)


def evaluate() -> dict:
    out: dict = {"evaluated_at": utcnow(), "models": {}, "external": {}, "end_to_end": {}}

    # ---------------- model comparisons ----------------
    url_cmp = json.loads((DATA_REPORTS / "url_model_comparison.json").read_text(encoding="utf-8"))
    msg_cmp = json.loads(
        (DATA_REPORTS / "message_model_comparison.json").read_text(encoding="utf-8")
    )
    br_cmp = json.loads((DATA_REPORTS / "brand_model_comparison.json").read_text(encoding="utf-8"))
    out["models"]["url"] = url_cmp
    out["models"]["message"] = msg_cmp
    out["models"]["brand"] = br_cmp

    plot_confusion_matrix(
        url_cmp["selected"]["confusion_matrix"],
        REPORTS / "confusion_matrix_url.png",
        "URL model (domain-grouped test)",
    )
    plot_confusion_matrix(
        [
            [msg_cmp["selected"]["test_tn"], msg_cmp["selected"]["test_fp"]],
            [msg_cmp["selected"]["test_fn"], msg_cmp["selected"]["test_tp"]],
        ],
        REPORTS / "confusion_matrix_message.png",
        "Message model (held-out split)",
    )
    plot_confusion_matrix(
        [
            [msg_cmp["selected"]["holdout_tn"], msg_cmp["selected"]["holdout_fp"]],
            [msg_cmp["selected"]["holdout_fn"], msg_cmp["selected"]["holdout_tp"]],
        ],
        REPORTS / "confusion_matrix_message_holdout.png",
        "Message model (untouched hard-negative holdout)",
    )
    plot_confusion_matrix(
        br_cmp["confusion_matrix"],
        REPORTS / "confusion_matrix_brand.png",
        "Brand model (synthetic .example test)",
    )

    # ---------------- external / distribution-shift evaluation ----------------
    model = joblib.load(MODELS / "url_model.joblib")
    pt = pd.read_csv(PROC / "phishtank_verified.csv", encoding="utf-8", dtype=str).sort_values(
        "submission_time"
    )
    recent = pt.tail(max(1, int(len(pt) * 0.2))).sample(min(4000, len(pt) // 5), random_state=42)
    Xp = np.asarray(
        [[extract_url_features(u)[k] for k in ML_FEATURES] for u in recent["url"]], dtype=np.float32
    )
    recall = float(model.predict(Xp).mean())
    tranco = (
        pd.read_csv(PROC / "tranco_domains.csv", encoding="utf-8")["domain"]
        .sample(4000, random_state=42)
        .tolist()
    )
    bare = ["https://" + d + "/" for d in tranco]
    realistic = ["https://www." + d + "/index.html" for d in tranco]
    Xb = np.asarray(
        [[extract_url_features(u)[k] for k in ML_FEATURES] for u in bare], dtype=np.float32
    )
    Xr = np.asarray(
        [[extract_url_features(u)[k] for k in ML_FEATURES] for u in realistic], dtype=np.float32
    )
    out["external"] = {
        "recent_phishtank_sample": len(recent),
        "recent_phishtank_recall": round(recall, 4),
        "recent_phishtank_window": [
            str(recent["submission_time"].min()),
            str(recent["submission_time"].max()),
        ],
        "tranco_control_sample": len(tranco),
        "tranco_bare_url_flag_rate": round(float(model.predict(Xb).mean()), 4),
        "tranco_www_index_url_flag_rate": round(float(model.predict(Xr).mean()), 4),
        "interpretation": (
            "The URL model generalises to recent verified phishing URLs but is badly "
            "miscalibrated on legitimate-looking bare/structured URLs. This is a "
            "distribution-shift failure: PhiUSIIL's legitimate class was collected as "
            "full www. homepage URLs. The risk engine suppresses the ML signal for bare "
            "homepages and bounds ML evidence so it cannot produce a SCAM verdict alone."
        ),
        "limitation": "Tranco popularity is not ground truth for safety; these are diagnostic flag rates.",
    }

    # ---------------- false positive / negative analysis ----------------
    preds = pd.read_csv(PROC / "url_test_predictions.csv", encoding="utf-8")
    fp = preds[(preds.label == 0) & (preds.pred == 1)]
    fn = preds[(preds.label == 1) & (preds.pred == 0)]
    fp_domains = fp["domain_group"].value_counts().head(10).to_dict()
    fn_domains = fn["domain_group"].value_counts().head(10).to_dict()
    out["false_positive_analysis"] = {
        "url_test_false_positives": int(len(fp)),
        "url_test_false_negatives": int(len(fn)),
        "top_fp_domains": fp_domains,
        "top_fn_domains": fn_domains,
        "sample_fp_urls": fp["url"].head(8).tolist(),
        "sample_fn_urls": fn["url"].head(8).tolist(),
        "note": "FP and FN are reported separately; accuracy is not the optimisation target.",
    }
    msg_model = joblib.load(MODELS / "message_model.joblib")
    hold = pd.read_csv(PROC / "holdout_eval.csv", encoding="utf-8")
    hp = msg_model.predict(hold["text"].astype(str).tolist())
    hm = compute_metrics(hold["label_bin"].to_numpy(), hp)
    safe_flagged = [
        t for t, y, p in zip(hold["text"], hold["label_bin"], hp, strict=False) if y == 0 and p == 1
    ]
    out["false_negative_analysis"] = {
        "holdout_metrics": hm,
        "holdout_safe_messages_flagged": safe_flagged,
        "note": "Hard-negative banking/OTP messages are the dominant failure mode of the message model.",
    }

    # ---------------- end-to-end system evaluation ----------------
    engine = RiskEngine(log_predictions=False)
    rows = []
    for c in CASES:
        r = (
            engine.scan_url(c["value"])
            if c["type"] == "url"
            else engine.scan_message(c["value"])
            if c["type"] == "message"
            else engine.scan_qr_payload(c["value"])
        )
        rows.append(
            {
                **c,
                "verdict": r.verdict,
                "score": r.risk_score,
                "confidence": r.confidence,
                "evidence": r.evidence_sources,
            }
        )
    safe_cases = [r for r in rows if r["expected"] == "safe"]
    risk_cases = [r for r in rows if r["expected"] in ("suspicious_or_scam", "scam")]
    scam_cases = [r for r in rows if r["expected"] == "scam"]
    fp_sys = [r for r in safe_cases if r["verdict"] != "SAFE"]
    fn_sys = [r for r in risk_cases if r["verdict"] == "SAFE"]
    scam_missed = [r for r in scam_cases if r["verdict"] != "SCAM"]
    out["end_to_end"] = {
        "cases": rows,
        "total_cases": len(rows),
        "safe_cases": len(safe_cases),
        "risk_cases": len(risk_cases),
        "false_positives": len(fp_sys),
        "false_negatives": len(fn_sys),
        "false_positive_rate": round(len(fp_sys) / len(safe_cases), 4),
        "false_negative_rate": round(len(fn_sys) / len(risk_cases), 4),
        "scam_cases_expected": len(scam_cases),
        "scam_cases_not_verdict_scam": len(scam_missed),
        "false_positive_cases": [r["label"] for r in fp_sys],
        "false_negative_cases": [r["label"] for r in fn_sys],
        "scam_missed_cases": [r["label"] for r in scam_missed],
        "note": "End-to-end verdicts, not raw model predictions. All cases are synthetic.",
    }
    (DATA_REPORTS / "evaluation_results.json").write_text(
        json.dumps(out, indent=2, ensure_ascii=False, default=str), encoding="utf-8"
    )
    return out


def write_reports(o: dict) -> None:
    u, m, b = o["models"]["url"], o["models"]["message"], o["models"]["brand"]
    ext, e2e = o["external"], o["end_to_end"]
    # 06 model comparison
    lines = [
        "# 06 - Model comparison report",
        "",
        f"Evaluated: {o['evaluated_at']}",
        "",
        "## A. Phishing URL detection (PhiUSIIL, domain-grouped split)",
        "",
        "All features are computed from the URL string only. `is_https` and `has_www` were "
        "excluded because they are collection artifacts in PhiUSIIL.",
        "",
        "| Model | Accuracy | Precision | Recall | F1 | FPR | FNR | Train (s) | Infer (ms/1000) | Size (bytes) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in u["comparison"]:
        lines.append(
            f"| {r['model']} | {r['accuracy']} | {r['precision']} | {r['recall']} | {r['f1']} | "
            f"{r['false_positive_rate']} | {r['false_negative_rate']} | {r['training_seconds']} | "
            f"{r['inference_ms_per_1000']} | {r['model_size_bytes']:,} |"
        )
    lines += [
        "",
        f"**Selected:** `{u['selected']['model']}` (best F1 subject to FPR <= 5%).",
        "",
        "## B. Scam-message classification",
        "",
        "| Model | Test F1 | Test FPR | Holdout F1 | Holdout FPR | Holdout FNR | Size (bytes) |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for r in m["comparison"]:
        lines.append(
            f"| {r['model']} | {r['test_f1']} | {r['test_false_positive_rate']} | {r['holdout_f1']} | "
            f"{r['holdout_false_positive_rate']} | {r['holdout_false_negative_rate']} | {r['model_size_bytes']:,} |"
        )
    lines += [
        "",
        f"**Selected:** `{m['selected']['model']}` (lowest holdout FPR, then highest holdout F1).",
        "",
        "Selection deliberately prioritises low false positives over raw accuracy.",
        "",
        "## C. Brand-impersonation auxiliary model",
        "",
        f"Synthetic `.example` corpus: {b['positive_examples']} positives / {b['negative_examples']} negatives. "
        f"F1={b['f1']}, FPR={b['false_positive_rate']}, size={b['model_size_bytes']:,} bytes.",
        "",
        "> This model is trained on 100% synthetic data. A perfect score here only shows it "
        "learned the generator. It is used as a weak corroborating signal only.",
        "",
    ]
    (REPORTS / "06_model_comparison.md").write_text("\n".join(lines), encoding="utf-8")

    # 07 training/evaluation
    lines = [
        "# 07 - Training and evaluation report",
        "",
        f"Evaluated: {o['evaluated_at']}",
        "",
        "## URL model",
        "",
        f"- Train rows: {u['train_rows']:,}; test rows: {u['test_rows']:,}",
        f"- Split: {u['split']}",
        f"- Selected: `{u['selected']['model']}`",
        f"- Test F1={u['selected']['f1']}, FPR={u['selected']['false_positive_rate']}, FNR={u['selected']['false_negative_rate']}",
        "",
        "## External, time-separated evaluation (not used for model selection)",
        "",
        f"- Recent verified PhishTank URLs ({ext['recent_phishtank_window'][0]} to {ext['recent_phishtank_window'][1]}): "
        f"n={ext['recent_phishtank_sample']:,}, detection rate={ext['recent_phishtank_recall']}",
        f"- Tranco control, bare `https://domain/` URLs: n={ext['tranco_control_sample']:,}, "
        f"flag rate=**{ext['tranco_bare_url_flag_rate']}**",
        f"- Tranco control, `https://www.domain/index.html`: flag rate=**{ext['tranco_www_index_url_flag_rate']}**",
        "",
        f"> ⚠ {ext['interpretation']}",
        "",
        f"> {ext['limitation']}",
        "",
        "## Message model",
        "",
        f"- Combined rows: {m['rows']:,}; train={m['train_rows']:,}, test={m['test_rows']:,}, "
        f"untouched holdout={m['holdout_rows']:,}",
        f"- Holdout FPR of selected model: {m['selected']['holdout_false_positive_rate']}",
        "",
        "> The message model's in-distribution test FPR is low, but its hard-negative holdout "
        "FPR is high. This is why the risk engine never lets an ML score alone produce a SCAM verdict.",
        "",
        "## Confusion matrices",
        "",
        "![URL](confusion_matrix_url.png) ![Message](confusion_matrix_message.png) "
        "![Message holdout](confusion_matrix_message_holdout.png) ![Brand](confusion_matrix_brand.png)",
        "",
    ]
    (REPORTS / "07_training_evaluation.md").write_text("\n".join(lines), encoding="utf-8")

    # 08 / 09 FP-FN
    fpa, fna = o["false_positive_analysis"], o["false_negative_analysis"]
    lines = [
        "# 08 - False-positive analysis",
        "",
        "## URL model (in-distribution test set)",
        "",
        f"- False positives: {fpa['url_test_false_positives']:,}",
        f"- False negatives: {fpa['url_test_false_negatives']:,}",
        "- Most frequent FP domains:",
        "",
    ]
    for d, n in fpa["top_fp_domains"].items():
        lines.append(f"  - `{d}`: {n}")
    lines += [
        "",
        "## Highest-risk false positives (investigated)",
        "",
        "1. **Bare legitimate homepage URLs.** " + ext["interpretation"],
        "2. **Hard-negative banking/OTP messages.** " + str(fna["note"]),
        "",
        "### Safe messages incorrectly flagged by the message model (holdout)",
        "",
    ]
    for t in fna["holdout_safe_messages_flagged"]:
        lines.append(f"- {t}")
    lines += [
        "",
        "## Mitigations implemented",
        "",
        "- `ml_applicability=low_bare_homepage` suppresses the URL ML signal for out-of-distribution links.",
        '- Negation-aware indicator matching: "do not share your OTP" is a warning, not a credential request.',
        "- Legitimate-context guard with a bounded score credit.",
        "- ML evidence is bounded and cannot produce SCAM alone; verified feed matches are separate.",
        "",
        "## End-to-end system",
        "",
        f"- Safe cases: {e2e['safe_cases']}, false positives: {e2e['false_positives']} (rate {e2e['false_positive_rate']})",
        f"- Cases: {e2e['false_positive_cases']}",
        "",
    ]
    (REPORTS / "08_false_positive_analysis.md").write_text("\n".join(lines), encoding="utf-8")
    lines = [
        "# 09 - False-negative analysis",
        "",
        f"- URL test false negatives: {fpa['url_test_false_negatives']:,}",
        "- Most frequent FN domains:",
        "",
    ]
    for d, n in fpa["top_fn_domains"].items():
        lines.append(f"  - `{d}`: {n}")
    lines += [
        "",
        "## End-to-end system",
        "",
        f"- Risk-bearing cases: {e2e['risk_cases']}, false negatives: {e2e['false_negatives']} "
        f"(rate {e2e['false_negative_rate']})",
        f"- Cases missed: {e2e['false_negative_cases']}",
        f"- Cases expected SCAM that did not reach SCAM: {e2e['scam_cases_not_verdict_scam']} "
        f"{e2e['scam_missed_cases']}",
        "",
        "## Remaining limitations",
        "",
        "- No licensed real Indian scam-message corpus was available; Hindi/Marathi coverage is synthetic.",
        "- No real QR-code image dataset; only UPI/URL payloads are analysed.",
        "- Unknown/newly registered phishing domains absent from feeds can be missed.",
        "- Deepfake audio/video analysis is out of scope (text patterns only).",
        "",
    ]
    (REPORTS / "09_false_negative_analysis.md").write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    o = evaluate()
    write_reports(o)
    e, x = o["end_to_end"], o["external"]
    print(
        f"End-to-end: {e['total_cases']} cases | FP={e['false_positives']}/{e['safe_cases']} "
        f"| FN={e['false_negatives']}/{e['risk_cases']} | scam missed={e['scam_cases_not_verdict_scam']}"
    )
    print(
        f"External: recent PhishTank recall={x['recent_phishtank_recall']}, "
        f"Tranco bare flag rate={x['tranco_bare_url_flag_rate']}, www/index flag rate={x['tranco_www_index_url_flag_rate']}"
    )
    print("reports written to reports/")


if __name__ == "__main__":
    main()
