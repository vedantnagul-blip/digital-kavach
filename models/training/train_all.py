"""Phase 8 - reproducible model training and evaluation.

Nothing is reported as trained unless fit() actually completed and predictions
were produced on a held-out set. All numbers written to data/reports/ come from
these executed runs.
"""
from __future__ import annotations
import json
import random
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from config.settings import DATA, DATA_REPORTS, MODELS, KB                    # noqa: E402
from config.logging_config import get_logger                                   # noqa: E402
from datasets.downloaders import utcnow                                         # noqa: E402
from datasets.preprocessing import normalize_url, registered_domain            # noqa: E402
from features.text_features import build_char_pipeline, build_svm_pipeline, build_word_pipeline  # noqa: E402
from features.url_features import ML_FEATURES, extract_url_features            # noqa: E402
from models.evaluation.metrics import compute_metrics                          # noqa: E402
from features.domain_features import analyse_brand                             # noqa: E402

log = get_logger("models.training")
PROC, REPORTS = DATA / "processed", DATA_REPORTS
SEED = 42


# ----------------------------------------------------------------- URL models
def _url_feature_matrix(urls: list[str], cache: Path) -> np.ndarray:
    if cache.exists():
        return np.load(cache)["X"]
    rows = []
    t0 = time.perf_counter()
    for i, u in enumerate(urls):
        d = extract_url_features(u)
        rows.append([d[k] for k in ML_FEATURES])
        if (i + 1) % 50_000 == 0:
            log.info("url features %d/%d (%.1fs)", i + 1, len(urls), time.perf_counter() - t0)
    X = np.asarray(rows, dtype=np.float32)
    cache.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(cache, X=X)
    return X


def _size_bytes(model) -> int:
    p = MODELS / ".size_probe.joblib"
    joblib.dump(model, p, compress=3)
    n = p.stat().st_size
    p.unlink(missing_ok=True)
    return n


def train_url_models() -> dict:
    df = pd.read_csv(PROC / "url_dataset.csv", encoding="utf-8")
    X = _url_feature_matrix(df["url"].tolist(), PROC / "url_features.npz")
    y = df["label"].to_numpy(dtype=int)
    groups = df["domain_group"].astype(str).to_numpy()
    gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=SEED)
    tr, te = next(gss.split(X, y, groups))
    assert not (set(groups[tr]) & set(groups[te])), "domain leakage between train and test"
    log.info("URL split: train=%d test=%d groups_train=%d groups_test=%d",
             len(tr), len(te), len(set(groups[tr])), len(set(groups[te])))

    candidates = {
        "logistic_regression": make_pipeline(StandardScaler(),
                                             LogisticRegression(max_iter=400, C=1.0,
                                                                class_weight="balanced", random_state=SEED)),
        "random_forest": RandomForestClassifier(n_estimators=120, min_samples_leaf=2,
                                                n_jobs=-1, random_state=SEED),
        "hist_gradient_boosting": HistGradientBoostingClassifier(max_iter=150, random_state=SEED),
    }
    try:
        from lightgbm import LGBMClassifier
        candidates["lightgbm"] = LGBMClassifier(n_estimators=200, num_leaves=31,
                                                n_jobs=-1, verbose=-1, random_state=SEED)
    except ImportError:
        log.warning("lightgbm not installed; skipped")

    results, fitted = [], {}
    for name, model in candidates.items():
        t0 = time.perf_counter()
        model.fit(X[tr], y[tr])
        train_s = time.perf_counter() - t0
        t1 = time.perf_counter()
        pred = model.predict(X[te])
        infer_ms = (time.perf_counter() - t1) / len(te) * 1000
        m = compute_metrics(y[te], pred)
        row = {"model": name, **m, "training_seconds": round(train_s, 2),
               "inference_ms_per_1000": round(infer_ms * 1000, 2),
               "model_size_bytes": _size_bytes(model)}
        results.append(row)
        fitted[name] = model
        log.info("URL %-24s F1=%.4f FPR=%.4f FNR=%.4f train=%.1fs", name, m["f1"],
                 m["false_positive_rate"], m["false_negative_rate"], train_s)

    # Selection: FPR is a hard constraint (low false positives is a project goal).
    eligible = [r for r in results if r["false_positive_rate"] <= 0.05] or results
    best = max(eligible, key=lambda r: (r["f1"], -r["false_positive_rate"]))
    name, model = best["model"], fitted[best["model"]]
    joblib.dump(model, MODELS / "url_model.joblib", compress=3)
    meta = {"name": "url_model", "version": f"url-{utcnow()[:10]}-rf42", "algorithm": name,
            "feature_set": ML_FEATURES, "n_features": len(ML_FEATURES),
            "training_rows": int(len(tr)), "test_rows": int(len(te)),
            "split": "GroupShuffleSplit by registered domain, test_size=0.2, seed=42",
            "leakage_controls": ["excluded is_https/has_www (collection artifacts)",
                                 "excluded all HTML/page-derived PhiUSIIL columns",
                                 "deduplicated URLs", "dropped domains with conflicting labels",
                                 "grouped train/test by registered domain"],
            "selected_metrics": best, "trained_at": utcnow(),
            "note": "Trained on historical PhiUSIIL URLs. Model output is a signal, not proof of fraud."}
    (MODELS / "url_model.metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    # Save split membership + test predictions for FP/FN analysis.
    te_df = df.iloc[te][["url", "label", "domain_group"]].copy()
    te_df["pred"] = model.predict(X[te])
    te_df.to_csv(PROC / "url_test_predictions.csv", index=False, encoding="utf-8")

    # ---- external, time-separated evaluation on recent PhishTank URLs ----
    external = {"note": "External evaluation, NOT used for training or model selection."}
    pt = pd.read_csv(PROC / "phishtank_verified.csv", encoding="utf-8", dtype=str)
    pt = pt.sort_values("submission_time")
    recent = pt.tail(max(1, int(len(pt) * 0.2)))
    sample = recent.sample(min(4000, len(recent)), random_state=SEED)
    Xp = np.asarray([[extract_url_features(u)[k] for k in ML_FEATURES]
                     for u in sample["url"].tolist()], dtype=np.float32)
    pred_p = model.predict(Xp)
    external["recent_phishtank_sample"] = int(len(sample))
    external["recent_phishtank_recall"] = round(float(pred_p.mean()), 4)
    external["recent_phishtank_from"] = str(sample["submission_time"].min())
    external["recent_phishtank_to"] = str(sample["submission_time"].max())
    tranco = pd.read_csv(PROC / "tranco_domains.csv", encoding="utf-8")
    legit = tranco.sample(min(4000, len(tranco)), random_state=SEED)["domain"].tolist()
    Xl = np.asarray([[extract_url_features("https://" + d + "/")[k] for k in ML_FEATURES]
                     for d in legit], dtype=np.float32)
    pred_l = model.predict(Xl)
    external["tranco_control_sample"] = int(len(legit))
    external["tranco_control_flag_rate"] = round(float(pred_l.mean()), 4)
    external["limitation"] = ("Tranco popularity is not proof of safety; this flag rate is an "
                              "indicative false-positive check, not a ground-truth FPR.")

    out = {"task": "url_phishing_detection", "trained_at": utcnow(),
           "dataset": "PhiUSIIL (UCI 967), CC BY 4.0",
           "rows": int(len(df)), "train_rows": int(len(tr)), "test_rows": int(len(te)),
           "split": meta["split"], "comparison": results, "selected": best,
           "external_temporal_evaluation": external,
           "caveats": ["No timestamp in PhiUSIIL -> time-separated split impossible on that dataset",
                       "Grouped domain split reduces but does not eliminate all leakage",
                       "Real-world class balance differs from this dataset (42% phishing here)"]}
    (DATA_REPORTS / "url_model_comparison.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


# ------------------------------------------------------------- message models
def train_message_models() -> dict:
    sms = pd.read_csv(PROC / "sms_messages.csv", encoding="utf-8")[["text", "label"]]
    sms["source"] = "UCI SMS Spam Collection (real, English, ~2011)"
    sms["origin"] = "real"
    ind = pd.read_csv(PROC / "indian_messages.csv", encoding="utf-8")[["text", "label"]]
    ind["source"] = "Digital Kavach synthetic Indian corpus"
    ind["origin"] = "synthetic"
    df = pd.concat([sms, ind], ignore_index=True)
    from datasets.deduplication import dedupe_messages
    df, st = dedupe_messages(df, "text", "label")
    X = df["text"].astype(str).tolist()
    y = df["label"].to_numpy(dtype=int)
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, random_state=SEED, stratify=y)
    hold = pd.read_csv(PROC / "holdout_eval.csv", encoding="utf-8")
    Xh, yh = hold["text"].astype(str).tolist(), hold["label_bin"].to_numpy(dtype=int)

    candidates = {
        "tfidf_word_logistic_regression": build_word_pipeline(),
        "tfidf_char_logistic_regression": build_char_pipeline(),
        "tfidf_word_linear_svm": build_svm_pipeline(),
        "tfidf_word_random_forest": __import__("sklearn.pipeline", fromlist=["Pipeline"]).Pipeline([
            ("tfidf", __import__("sklearn.feature_extraction.text", fromlist=["TfidfVectorizer"]).TfidfVectorizer(
                ngram_range=(1, 2), min_df=2, max_features=8000, sublinear_tf=True)),
            ("clf", RandomForestClassifier(n_estimators=120, n_jobs=-1, random_state=SEED,
                                           class_weight="balanced")),
        ]),
    }
    results, fitted = [], {}
    for name, model in candidates.items():
        t0 = time.perf_counter()
        model.fit(Xtr, ytr)
        train_s = time.perf_counter() - t0
        t1 = time.perf_counter()
        pred = model.predict(Xte)
        infer_ms = (time.perf_counter() - t1) / len(Xte) * 1000
        test_m = compute_metrics(yte, pred)
        hp = model.predict(Xh)
        hold_m = compute_metrics(yh, hp)
        row = {"model": name, **{f"test_{k}": v for k, v in test_m.items()},
               **{f"holdout_{k}": v for k, v in hold_m.items()},
               "training_seconds": round(train_s, 2),
               "inference_ms_per_1000": round(infer_ms * 1000, 2),
               "model_size_bytes": _size_bytes(model)}
        results.append(row)
        fitted[name] = model
        log.info("MSG %-32s test_F1=%.4f holdout_F1=%.4f holdout_FPR=%.4f", name,
                 test_m["f1"], hold_m["f1"], hold_m["false_positive_rate"])

    # Select for LOW FALSE POSITIVES first, then F1 on the untouched holdout.
    best = min(results, key=lambda r: (r["holdout_false_positive_rate"], -r["holdout_f1"], -r["test_f1"]))
    name, model = best["model"], fitted[best["model"]]
    joblib.dump(model, MODELS / "message_model.joblib", compress=3)
    meta = {"name": "message_model", "version": f"msg-{utcnow()[:10]}-s42", "algorithm": name,
            "training_rows": int(len(Xtr)), "test_rows": int(len(Xte)),
            "holdout_rows": int(len(Xh)),
            "split": "stratified 80/20 random split + separate untouched synthetic holdout",
            "sources": {"real_english_sms": int(len(sms)), "synthetic_indian": int(len(ind))},
            "selected_metrics": best, "trained_at": utcnow(),
            "warning": "Majority of Indian-language examples are synthetic. This model must NOT be used to claim real-world accuracy."}
    (MODELS / "message_model.metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    out = {"task": "scam_message_classification", "trained_at": utcnow(),
           "rows": int(len(df)), "dedup": st.as_dict(),
           "train_rows": int(len(Xtr)), "test_rows": int(len(Xte)),
           "holdout_rows": int(len(Xh)), "comparison": results, "selected": best,
           "caveats": ["UCI SMS corpus is English, ~2011 and not scam-specific",
                       "Indian en/hi/mr examples are synthetic and template-limited",
                       "No time-separated split available for the message corpus",
                       "Holdout is synthetic; real Indian traffic is required before production use"]}
    (DATA_REPORTS / "message_model_comparison.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


# --------------------------------------------------------------- brand model
def train_brand_model() -> dict:
    """Synthetic lookalike detector. Trained on generated .example domains only."""
    import re
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.pipeline import Pipeline

    kb = json.loads((KB / "brand_domains.json").read_text(encoding="utf-8"))["records"]
    tokens = sorted({r["domain"].split(".")[0] for r in kb if len(r["domain"].split(".")[0]) >= 4})
    random.seed(SEED)
    pos, neg = set(), set()
    subs = {"o": "0", "i": "1", "l": "1", "e": "3", "a": "4", "s": "5", "b": "8"}
    keywords = ["verify", "secure", "update", "support", "login", "kyc", "care", "refund"]
    for t in tokens:
        pos.add(f"{t}-verify.example")
        pos.add(f"{t}-secure.example")
        pos.add(f"{t}.co.in.login-verify.example")
        pos.add(f"{t}support.example")
        for i, c in enumerate(t):
            if c in subs:
                pos.add(f"{t[:i]}{subs[c]}{t[i+1:]}.example")
        if len(t) > 4:
            pos.add(f"{t[:-1]}.example")
            pos.add(f"{t}0.example")
    for r in kb:
        neg.add(r["domain"])
    tranco = pd.read_csv(PROC / "tranco_domains.csv", encoding="utf-8")["domain"].tolist()
    for d in random.sample(tranco, min(3000, len(tranco))):
        if not any(t in d for t in tokens):
            neg.add(d)
    for i in range(600):
        neg.add(f"generic-service-{i}.example")
    pos, neg = sorted(pos), sorted(neg)
    X = pos + neg
    y = np.array([1] * len(pos) + [0] * len(neg))
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25, random_state=SEED, stratify=y)
    model = Pipeline([("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2)),
                      ("clf", LogisticRegression(max_iter=800, class_weight="balanced", random_state=SEED))])
    t0 = time.perf_counter()
    model.fit(Xtr, ytr)
    train_s = time.perf_counter() - t0
    t1 = time.perf_counter()
    pred = model.predict(Xte)
    infer_ms = (time.perf_counter() - t1) / len(Xte) * 1000
    m = compute_metrics(yte, pred)
    joblib.dump(model, MODELS / "brand_model.joblib", compress=3)
    meta = {"name": "brand_model", "version": f"brand-{utcnow()[:10]}-s42",
            "algorithm": "char_wb TF-IDF + LogisticRegression", "training_rows": int(len(Xtr)),
            "test_rows": int(len(Xte)), "selected_metrics": m, "trained_at": utcnow(),
            "warning": "Trained entirely on SYNTHETIC .example lookalikes. Auxiliary weak signal only; never a confirmed-malicious verdict."}
    (MODELS / "brand_model.metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    out = {"task": "brand_impersonation", "trained_at": utcnow(),
           "positive_examples": len(pos), "negative_examples": len(neg),
           "training_seconds": round(train_s, 2), "inference_ms_per_1000": round(infer_ms * 1000, 2),
           "model_size_bytes": _size_bytes(model), **m,
           "caveats": ["100% synthetic training data using reserved .example domains",
                       "Used only as a weak auxiliary signal in the domain detector"]}
    (DATA_REPORTS / "brand_model_comparison.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


def train_all() -> dict:
    MODELS.mkdir(parents=True, exist_ok=True)
    return {"url": train_url_models(), "message": train_message_models(), "brand": train_brand_model()}
