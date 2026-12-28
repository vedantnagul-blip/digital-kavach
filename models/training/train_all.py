"""Phase 8 - reproducible model training and evaluation.

Nothing is reported as trained unless fit() actually completed and predictions
were produced on a held-out set. All numbers written to data/reports/ come from
these executed runs.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import shutil
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from config.logging_config import get_logger  # noqa: E402
from config.settings import DATA, DATA_REPORTS, KB, MODELS  # noqa: E402
from datasets.downloaders import utcnow  # noqa: E402
from datasets.preprocessing import PREPROCESSING_VERSION  # noqa: E402
from datasets.registry import SOURCES  # noqa: E402
from features.text_features import (  # noqa: E402
    build_char_pipeline,
    build_svm_pipeline,
    build_word_pipeline,  # noqa: E402
    build_word_rf_pipeline,
)
from features.url_features import ML_FEATURES, extract_url_features  # noqa: E402
from models.evaluation.metrics import compute_metrics  # noqa: E402

log = get_logger("models.training")
PROC, REPORTS = DATA / "processed", DATA_REPORTS
SEED = 42


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _training_provenance(
    dataset_paths: list[Path],
    model_path: Path,
    source_keys: list[str] | None = None,
) -> dict:
    """Record hashes, preprocessing version and declared source terms."""
    source_manifest = []
    for key in source_keys or []:
        spec = SOURCES.get(key)
        if spec is None:
            raise ValueError(f"Unknown dataset source registry key: {key}")
        source_manifest.append(
            {
                "source_key": key,
                "name": spec.name,
                "official_url": spec.official_url,
                "licence": spec.licence,
                "usage_restrictions": spec.usage_restrictions,
                "verification_status": spec.verification_status,
                "evidence_urls": list(spec.evidence_urls),
            }
        )
    dataset_manifest = []
    for path in dataset_paths:
        if not path.is_file():
            raise FileNotFoundError(f"Training dataset missing for provenance: {path}")
        dataset_manifest.append(
            {
                "file_name": path.name,
                "sha256": _sha256_file(path),
                "size_bytes": path.stat().st_size,
            }
        )
    return {
        "schema_version": 2,
        "random_seed": SEED,
        "code_commit": os.environ.get("GITHUB_SHA"),
        "preprocessing_version": PREPROCESSING_VERSION,
        "python_version": sys.version.split()[0],
        "numpy_version": np.__version__,
        "pandas_version": pd.__version__,
        "scikit_learn_version": sklearn.__version__,
        "dataset_sha256": {row["file_name"]: row["sha256"] for row in dataset_manifest},
        "dataset_manifest": dataset_manifest,
        "source_manifest": source_manifest,
        "model_sha256": _sha256_file(model_path),
    }


# ----------------------------------------------------------------- URL models
def _url_feature_matrix(urls: list[str], cache: Path) -> np.ndarray:
    # Cache validity must include both URL content and order; a same-length
    # refreshed dataset must never reuse stale features against new labels.
    url_digest = hashlib.sha256("\\n".join(urls).encode("utf-8")).hexdigest()
    if cache.exists():
        try:
            with np.load(cache, allow_pickle=False) as cached:
                cached_digest = str(cached["url_digest"].item())
                cached_features = cached["X"]
                cached_names = cached["feature_names"].tolist()
                if (
                    cached_digest == url_digest
                    and cached_names == list(ML_FEATURES)
                    and cached_features.shape == (len(urls), len(ML_FEATURES))
                ):
                    return cached_features
        except (OSError, ValueError, KeyError):
            log.warning("URL feature cache is stale or unreadable; rebuilding %s", cache)
    rows = []
    t0 = time.perf_counter()
    for i, u in enumerate(urls):
        d = extract_url_features(u)
        rows.append([d[k] for k in ML_FEATURES])
        if (i + 1) % 50_000 == 0:
            log.info("url features %d/%d (%.1fs)", i + 1, len(urls), time.perf_counter() - t0)
    X = np.asarray(rows, dtype=np.float32)
    cache.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(
        cache, X=X, url_digest=np.asarray(url_digest), feature_names=np.asarray(ML_FEATURES)
    )
    return X


def _phishing_flag_rate(predictions: np.ndarray) -> float:
    """Return the fraction predicted as phishing (internal positive label is 1)."""
    values = np.asarray(predictions, dtype=int)
    if values.size == 0:
        raise ValueError("Cannot calculate phishing flag rate for an empty prediction set")
    return float((values == 1).mean())


def _select_url_candidate(results: list[dict]) -> dict:
    """Prefer strong validation F1 only when URL and Tranco-control FPR pass."""
    if not results:
        raise ValueError("Cannot select a URL model from an empty candidate list")
    eligible = [
        row
        for row in results
        if row["validation_false_positive_rate"] <= 0.05
        and row["validation_tranco_control_flag_rate"] <= 0.10
    ]
    if eligible:
        return max(
            eligible,
            key=lambda row: (
                row["validation_f1"],
                -row["validation_false_positive_rate"],
                -row["validation_tranco_control_flag_rate"],
            ),
        )
    # Do not hide a failed guardrail: choose the least over-flagging candidate
    # and preserve the failed rate in the report for review.
    return min(
        results,
        key=lambda row: (
            row["validation_tranco_control_flag_rate"],
            row["validation_false_positive_rate"],
            -row["validation_f1"],
        ),
    )


def _positive_scores(model, X: np.ndarray) -> np.ndarray:
    """Return scores for internal positive label 1, independent of class order."""
    if hasattr(model, "predict_proba"):
        probabilities = np.asarray(model.predict_proba(X), dtype=float)
        classes = getattr(model, "classes_", None)
        if classes is None:
            raise ValueError(
                "Classifier does not expose classes_; cannot identify positive label 1"
            )
        labels = list(np.asarray(classes).tolist())
        if 1 not in labels:
            raise ValueError("Classifier does not expose internal positive class label 1")
        positive_index = labels.index(1)
        if (
            probabilities.ndim != 2
            or probabilities.shape[0] != len(X)
            or probabilities.shape[1] != len(labels)
            or positive_index >= probabilities.shape[1]
        ):
            raise ValueError("Classifier probability matrix does not match its class labels")
        return probabilities[:, positive_index]
    if hasattr(model, "decision_function"):
        margins = np.asarray(model.decision_function(X), dtype=float)
        classes = list(getattr(model, "classes_", []))
        if margins.ndim == 1:
            if len(classes) != 2 or 1 not in classes:
                raise ValueError("Binary decision model must expose classes_ containing label 1")
            if classes.index(1) == 0:
                margins = -margins
        elif margins.ndim == 2:
            if 1 not in classes:
                raise ValueError("Decision model does not expose internal positive class label 1")
            margins = margins[:, classes.index(1)]
        else:
            raise ValueError("Unsupported decision_function output shape")
        return margins.reshape(-1)
    return np.asarray(model.predict(X), dtype=float).reshape(-1)


def _atomic_joblib_dump(model, path: Path) -> None:
    """Promote a fitted model only after its complete artifact is written."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    try:
        joblib.dump(model, temporary, compress=3)
        if path.is_file():
            backup_dir = path.parent / "backups"
            backup_dir.mkdir(parents=True, exist_ok=True)
            backup = backup_dir / path.name
            shutil.copy2(path, backup)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _atomic_write_text(path: Path, content: str) -> None:
    """Atomically replace metadata/report text after a successful write."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    try:
        temporary.write_text(content, encoding="utf-8")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _size_bytes(model) -> int:
    p = MODELS / ".size_probe.joblib"
    joblib.dump(model, p, compress=3)
    n = p.stat().st_size
    p.unlink(missing_ok=True)
    return n


def _grouped_url_splits(
    y: np.ndarray, groups: np.ndarray
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Create disjoint domain-group train/validation/test partitions."""
    outer = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=SEED)
    train_val, test = next(outer.split(np.zeros(len(y)), y, groups))
    inner = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=SEED + 1)
    train_rel, val_rel = next(
        inner.split(np.zeros(len(train_val)), y[train_val], groups[train_val])
    )
    train, validation = train_val[train_rel], train_val[val_rel]
    for name, indices in (("train", train), ("validation", validation), ("test", test)):
        if len(indices) == 0 or len(set(y[indices])) < 2:
            raise ValueError(
                f"Grouped URL {name} partition must contain both labels; add labelled domain groups."
            )
    if (
        set(groups[train]) & set(groups[validation])
        or set(groups[train]) & set(groups[test])
        or set(groups[validation]) & set(groups[test])
    ):
        raise AssertionError("URL domain-group leakage across train/validation/test")
    return train, validation, test


def train_url_models() -> dict:
    df = pd.read_csv(PROC / "url_dataset.csv", encoding="utf-8")
    X = _url_feature_matrix(df["url"].tolist(), PROC / "url_features.npz")
    y = df["label"].to_numpy(dtype=int)
    groups = df["domain_group"].astype(str).to_numpy()
    tr, va, te = _grouped_url_splits(y, groups)
    tranco_validation = pd.read_csv(PROC / "tranco_validation_domains.csv", encoding="utf-8")
    validation_control_urls = [
        f"https://{domain}/" for domain in tranco_validation["domain"].astype(str)
    ]
    X_tranco_validation = _url_feature_matrix(
        validation_control_urls, PROC / "tranco_validation_features.npz"
    )
    log.info(
        "URL split: train=%d validation=%d test=%d groups=%d/%d/%d; Tranco validation controls=%d",
        len(tr),
        len(va),
        len(te),
        len(set(groups[tr])),
        len(set(groups[va])),
        len(set(groups[te])),
        len(X_tranco_validation),
    )

    candidates = {
        "logistic_regression": make_pipeline(
            StandardScaler(),
            LogisticRegression(max_iter=400, C=1.0, class_weight="balanced", random_state=SEED),
        ),
        "random_forest": RandomForestClassifier(
            n_estimators=120, min_samples_leaf=2, n_jobs=-1, random_state=SEED
        ),
        "hist_gradient_boosting": HistGradientBoostingClassifier(max_iter=150, random_state=SEED),
    }
    # LightGBM is intentionally disabled: all upstream versions through
    # 4.7.0 are affected by CVE-2026-92786 (crafted model parsing / SHAP OOB
    # write), and no upstream fixed release is currently available. The
    # scikit-learn HistGradientBoosting candidate remains the supported
    # gradient-boosting implementation. Re-enable only after a verified
    # upstream release is outside the advisory's affected range.

    results, fitted = [], {}
    for name, model in candidates.items():
        t0 = time.perf_counter()
        model.fit(X[tr], y[tr])
        train_s = time.perf_counter() - t0
        t1 = time.perf_counter()
        val_pred = model.predict(X[va])
        infer_ms = (time.perf_counter() - t1) / max(len(va), 1) * 1000
        val_metrics = compute_metrics(y[va], val_pred, y_score=_positive_scores(model, X[va]))
        tranco_validation_flag_rate = _phishing_flag_rate(model.predict(X_tranco_validation))
        row = {
            "model": name,
            **{f"validation_{k}": v for k, v in val_metrics.items()},
            "validation_tranco_control_flag_rate": round(tranco_validation_flag_rate, 4),
            "training_seconds": round(train_s, 2),
            "inference_ms_per_1000": round(infer_ms * 1000, 2),
            "model_size_bytes": _size_bytes(model),
        }
        results.append(row)
        fitted[name] = model
        log.info(
            "URL %-24s validation_F1=%.4f FPR=%.4f FNR=%.4f train=%.1fs",
            name,
            val_metrics["f1"],
            val_metrics["false_positive_rate"],
            val_metrics["false_negative_rate"],
            train_s,
        )

    # Candidate selection uses validation only; the test set is touched once below.
    selected = _select_url_candidate(results)
    name = selected["model"]
    model = candidates[name]
    fit_indices = np.concatenate([tr, va])
    model.fit(X[fit_indices], y[fit_indices])
    test_pred = model.predict(X[te])
    test_metrics = compute_metrics(y[te], test_pred, y_score=_positive_scores(model, X[te]))
    best = {**selected, **{f"test_{k}": v for k, v in test_metrics.items()}}
    tranco = pd.read_csv(PROC / "tranco_holdout_domains.csv", encoding="utf-8")
    url_model_path = MODELS / "url_model.joblib"
    _atomic_joblib_dump(model, url_model_path)
    meta = {
        "name": "url_model",
        "training_provenance": _training_provenance(
            [PROC / "url_dataset.csv", KB / "brand_domains.json", KB / "verified_domains.json"],
            url_model_path,
            ["phiusiil", "tranco"],
        ),
        "version": f"url-{utcnow()[:10]}-group42",
        "algorithm": name,
        "feature_set": ML_FEATURES,
        "n_features": len(ML_FEATURES),
        "training_rows": int(len(fit_indices)),
        "validation_rows": int(len(va)),
        "test_rows": int(len(te)),
        "split": "GroupShuffleSplit by registered domain: 20% test groups, then 25% of remaining groups for validation; seed=42; disjoint Tranco 60/20/20 train/validation/holdout controls",
        "train_groups": int(len(set(groups[tr]))),
        "validation_groups": int(len(set(groups[va]))),
        "test_groups": int(len(set(groups[te]))),
        "group_overlap": False,
        "leakage_controls": [
            "excluded is_https/has_www (collection artifacts)",
            "excluded all HTML/page-derived PhiUSIIL columns",
            "deduplicated URLs",
            "dropped domains with conflicting labels",
            "grouped train/validation/test by registered domain",
            "Tranco training, validation and untouched holdout controls are domain-disjoint",
            "candidate selection uses URL validation and separate Tranco validation controls; test is evaluation-only",
        ],
        "selected_metrics": best,
        "trained_at": utcnow(),
        "tranco_validation_control_rows": int(len(tranco_validation)),
        "tranco_holdout_control_rows": int(len(tranco)),
        "note": "Trained on historical PhiUSIIL URLs plus Tranco popularity controls. Tranco is not verified safe ground truth; model output is a signal, not proof of fraud.",
    }
    _atomic_write_text(
        MODELS / "url_model.metadata.json", json.dumps(meta, indent=2, ensure_ascii=False)
    )

    te_df = df.iloc[te][["url", "label", "domain_group"]].copy()
    te_df["pred"] = test_pred
    te_df.to_csv(PROC / "url_test_predictions.csv", index=False, encoding="utf-8")

    # External diagnostic samples are not used for training or model selection.
    external = {"note": "External evaluation, NOT used for training or model selection."}
    pt = pd.read_csv(PROC / "phishtank_verified.csv", encoding="utf-8", dtype=str)
    pt = pt.sort_values("submission_time")
    recent = pt.tail(max(1, int(len(pt) * 0.2))) if len(pt) else pt
    sample = recent.sample(min(4000, len(recent)), random_state=SEED) if len(recent) else recent
    external["recent_phishtank_sample"] = int(len(sample))
    if len(sample):
        Xp = np.asarray(
            [[extract_url_features(u)[k] for k in ML_FEATURES] for u in sample["url"].tolist()],
            dtype=np.float32,
        )
        pred_p = model.predict(Xp)
        external["recent_phishtank_phishing_recall_estimate"] = round(
            _phishing_flag_rate(pred_p), 4
        )
        external["recent_phishtank_from"] = str(sample["submission_time"].min())
        external["recent_phishtank_to"] = str(sample["submission_time"].max())
        external["recent_phishtank_status"] = "diagnostic_available"
    else:
        external["recent_phishtank_phishing_recall_estimate"] = None
        external["recent_phishtank_from"] = None
        external["recent_phishtank_to"] = None
        external["recent_phishtank_status"] = "unavailable_empty_feed"
    external["recent_phishtank_label_note"] = (
        "Verified PhishTank rows are phishing positives; flag rate is a recall-like diagnostic, not a full benchmark."
    )
    legit = tranco.sample(min(4000, len(tranco)), random_state=SEED)["domain"].tolist()
    Xl = np.asarray(
        [[extract_url_features("https://" + d + "/")[k] for k in ML_FEATURES] for d in legit],
        dtype=np.float32,
    )
    pred_l = model.predict(Xl)
    tranco_holdout_flag_rate = _phishing_flag_rate(pred_l)
    external["tranco_control_sample"] = int(len(legit))
    external["tranco_control_phishing_flag_rate"] = round(tranco_holdout_flag_rate, 4)
    external["tranco_control_guardrail_passed"] = bool(tranco_holdout_flag_rate <= 0.10)
    external["limitation"] = (
        "Tranco popularity is not proof of safety. The held-out popularity list is a separate "
        "false-positive control, not a verified benign ground-truth benchmark."
    )
    best["tranco_holdout_control_flag_rate"] = round(tranco_holdout_flag_rate, 4)
    best["tranco_holdout_control_guardrail_passed"] = bool(tranco_holdout_flag_rate <= 0.10)

    out = {
        "task": "url_phishing_detection",
        "trained_at": utcnow(),
        "dataset": "PhiUSIIL (UCI 967), CC BY 4.0 + disjoint Tranco popularity controls (not verified safe)",
        "rows": int(len(df)),
        "train_rows": int(len(tr)),
        "validation_rows": int(len(va)),
        "test_rows": int(len(te)),
        "split": meta["split"],
        "comparison": results,
        "selected": best,
        "external_temporal_evaluation": external,
        "caveats": [
            "No timestamp in PhiUSIIL -> time-separated split impossible on that dataset",
            "Grouped domain split reduces but does not eliminate all leakage",
            "Candidate selection uses validation only; test is evaluation-only",
            "Real-world class balance differs from this dataset",
            "Tranco popularity controls are weak benign-looking examples, not verified safe ground truth",
            "Tranco validation and untouched holdout domains are disjoint from training domains",
            "A Tranco holdout flag rate above 10% fails the false-positive control guardrail",
        ],
    }
    (DATA_REPORTS / "url_model_comparison.json").write_text(
        json.dumps(out, indent=2), encoding="utf-8"
    )
    return out


# ------------------------------------------------------------- message models
def _message_group_keys(frame: pd.DataFrame) -> np.ndarray:
    """Keep synthetic template variants together and isolate real SMS duplicates."""
    from datasets.preprocessing import dedup_key_message

    groups = []
    for row in frame.to_dict("records"):
        if row.get("origin") == "synthetic":
            template_id = row.get("template_id")
            source = str(row.get("source", "synthetic")).strip().lower()
            if template_id is not None and not pd.isna(template_id) and str(template_id).strip():
                # Explicit template IDs identify generated message families.
                groups.append(f"synthetic:{source}:template:{str(template_id).strip().lower()}")
            else:
                # The committed Indian corpus predates template_id and carries
                # pattern_id instead. Group all language/wording variants of a
                # scam pattern together so near-duplicate templates cannot
                # leak across train, validation and test partitions.
                pattern_id = row.get("pattern_id")
                if pattern_id is not None and not pd.isna(pattern_id) and str(pattern_id).strip():
                    groups.append(f"synthetic:{source}:pattern:{str(pattern_id).strip().lower()}")
                else:
                    # Legitimate examples without a family identifier use an
                    # exact normalized-text fallback.
                    groups.append(
                        f"synthetic:{source}:text:{dedup_key_message(str(row.get('text', '')))}"
                    )
        else:
            groups.append(f"real:{dedup_key_message(str(row.get('text', '')))}")
    return np.asarray(groups, dtype=object)


def _grouped_message_splits(
    y: np.ndarray, groups: np.ndarray
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Create train/validation/test partitions with no group crossing."""
    outer = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED)
    train_val, test = next(outer.split(np.zeros(len(y)), y, groups))
    inner = StratifiedGroupKFold(n_splits=4, shuffle=True, random_state=SEED + 1)
    train_rel, val_rel = next(
        inner.split(np.zeros(len(train_val)), y[train_val], groups[train_val])
    )
    train, val = train_val[train_rel], train_val[val_rel]
    if len(set(y[train])) < 2 or len(set(y[val])) < 2 or len(set(y[test])) < 2:
        raise ValueError(
            "Grouped message split produced a partition without both classes; add labelled groups."
        )
    if (
        set(groups[train]) & set(groups[val])
        or set(groups[train]) & set(groups[test])
        or set(groups[val]) & set(groups[test])
    ):
        raise AssertionError("message template group leakage across train/validation/test")
    return train, val, test


def _select_message_candidate(results: list[dict]) -> dict:
    """Prefer strong F1 among candidates meeting the validation FPR guardrail."""
    if not results:
        raise ValueError("Cannot select a message model from an empty candidate list")
    eligible = [r for r in results if r["validation_false_positive_rate"] <= 0.05] or results
    return max(
        eligible,
        key=lambda r: (
            r["validation_f1"],
            -r["validation_false_positive_rate"],
            -r["validation_false_negative_rate"],
        ),
    )


def _filter_message_holdout_overlap(
    train_frame: pd.DataFrame, holdout_frame: pd.DataFrame
) -> tuple[pd.DataFrame, int]:
    """Remove exact-text and identifiable synthetic-family overlap from holdout."""
    from datasets.preprocessing import dedup_key_message

    if holdout_frame.empty:
        return holdout_frame.copy(), 0
    if "text" not in train_frame.columns or "text" not in holdout_frame.columns:
        raise ValueError("Training and holdout message frames must contain a text column")

    train_texts = {
        dedup_key_message(str(value))
        for value in train_frame["text"].fillna("").tolist()
        if dedup_key_message(str(value))
    }
    overlap = (
        holdout_frame["text"]
        .fillna("")
        .map(
            lambda value: (
                bool(dedup_key_message(str(value))) and dedup_key_message(str(value)) in train_texts
            )
        )
    )

    # If both datasets expose a family identifier, remove any family already
    # represented in training, even when its wording differs.
    if "pattern_id" in train_frame.columns and "pattern_id" in holdout_frame.columns:
        train_families = {
            str(value).strip().casefold()
            for value in train_frame["pattern_id"].dropna().tolist()
            if str(value).strip()
        }
        family_overlap = (
            holdout_frame["pattern_id"]
            .fillna("")
            .map(
                lambda value: (
                    bool(str(value).strip()) and str(value).strip().casefold() in train_families
                )
            )
        )
        overlap = overlap | family_overlap

    removed = int(overlap.sum())
    return holdout_frame.loc[~overlap].copy().reset_index(drop=True), removed


def train_message_models() -> dict:
    sms = pd.read_csv(PROC / "sms_messages.csv", encoding="utf-8")
    sms = sms[[column for column in ("text", "label", "language") if column in sms.columns]].copy()
    if "language" not in sms.columns:
        sms["language"] = "en"
    sms["source"] = "UCI SMS Spam Collection (real, English, ~2011)"
    sms["origin"] = "real"
    ind = pd.read_csv(PROC / "indian_messages.csv", encoding="utf-8")
    required = {"text", "label"}
    if not required.issubset(ind.columns):
        raise ValueError("indian_messages.csv must contain text and label columns")
    ind["source"] = "Digital Kavach synthetic Indian corpus"
    ind["origin"] = "synthetic"
    df = pd.concat([sms, ind], ignore_index=True, sort=False)
    from datasets.deduplication import dedupe_messages

    df, st = dedupe_messages(df, "text", "label")
    df["language"] = df.get("language", pd.Series("unknown", index=df.index)).fillna("unknown")
    df["category"] = df.get("category", pd.Series("uncategorized", index=df.index)).fillna(
        "uncategorized"
    )
    X = df["text"].astype(str).to_numpy()
    y = df["label"].to_numpy(dtype=int)
    groups = _message_group_keys(df)
    tr, va, te = _grouped_message_splits(y, groups)

    hold = pd.read_csv(PROC / "holdout_eval.csv", encoding="utf-8")
    hold, holdout_overlap_removed = _filter_message_holdout_overlap(df, hold)
    Xh, yh = hold["text"].astype(str).to_numpy(), hold["label_bin"].to_numpy(dtype=int)

    candidates = {
        "tfidf_word_logistic_regression": build_word_pipeline(),
        "tfidf_char_logistic_regression": build_char_pipeline(),
        "tfidf_word_linear_svm": build_svm_pipeline(),
        "tfidf_word_random_forest": build_word_rf_pipeline(),
    }
    results, validation_fitted = [], {}
    for name, model in candidates.items():
        t0 = time.perf_counter()
        model.fit(X[tr], y[tr])
        train_s = time.perf_counter() - t0
        t1 = time.perf_counter()
        val_pred = model.predict(X[va])
        infer_ms = (time.perf_counter() - t1) / max(len(va), 1) * 1000
        val_m = compute_metrics(y[va], val_pred, y_score=_positive_scores(model, X[va]))
        row = {
            "model": name,
            **{f"validation_{k}": v for k, v in val_m.items()},
            "training_seconds": round(train_s, 2),
            "inference_ms_per_1000": round(infer_ms * 1000, 2),
            "model_size_bytes": _size_bytes(model),
        }
        results.append(row)
        validation_fitted[name] = model
        log.info(
            "MSG %-32s validation_F1=%.4f validation_FPR=%.4f validation_FNR=%.4f",
            name,
            val_m["f1"],
            val_m["false_positive_rate"],
            val_m["false_negative_rate"],
        )

    # Model choice uses validation data only. Test and holdout remain evaluation-only.
    best = _select_message_candidate(results)
    name = best["model"]
    final_model = candidates[name]
    fit_indices = np.concatenate([tr, va])
    final_model.fit(X[fit_indices], y[fit_indices])
    test_pred = final_model.predict(X[te])
    test_scores = _positive_scores(final_model, X[te])
    test_metrics = compute_metrics(y[te], test_pred, y_score=test_scores)
    test_by_language = {}
    test_frame = df.iloc[te].copy()
    test_frame["_prediction"] = test_pred
    test_frame["_score"] = test_scores
    for language, part in test_frame.groupby("language"):
        test_by_language[str(language)] = compute_metrics(
            part["label"].to_numpy(dtype=int),
            part["_prediction"].to_numpy(dtype=int),
            y_score=part["_score"].to_numpy(dtype=float),
        )
    hold_metrics = {}
    holdout_by_language = {}
    if len(Xh):
        hold_pred = final_model.predict(Xh)
        hold_scores = _positive_scores(final_model, Xh)
        hold_metrics = compute_metrics(yh, hold_pred, y_score=hold_scores)
        if "language" in hold.columns:
            hold_scored = hold.assign(_pred=hold_pred, _score=hold_scores)
            for language, part in hold_scored.groupby("language"):
                holdout_by_language[str(language)] = compute_metrics(
                    part["label_bin"].to_numpy(dtype=int),
                    part["_pred"].to_numpy(dtype=int),
                    y_score=part["_score"].to_numpy(dtype=float),
                )

    best = {
        **best,
        **{f"test_{k}": v for k, v in test_metrics.items()},
        **{f"holdout_{k}": v for k, v in hold_metrics.items()},
    }
    message_model_path = MODELS / "message_model.joblib"
    _atomic_joblib_dump(final_model, message_model_path)
    split_meta = {
        "strategy": "StratifiedGroupKFold: 20% test groups, then 25% of remaining groups for validation",
        "grouping": "synthetic rows grouped by source+template_id, then source+pattern_id, then normalized text; real UCI SMS rows grouped by normalized text",
        "train_rows": int(len(tr)),
        "validation_rows": int(len(va)),
        "test_rows": int(len(te)),
        "train_groups": int(len(set(groups[tr]))),
        "validation_groups": int(len(set(groups[va]))),
        "test_groups": int(len(set(groups[te]))),
        "group_overlap": False,
    }
    meta = {
        "name": "message_model",
        "feature_schema_version": "message-kb-taxonomy-v1",
        "version": f"msg-{utcnow()[:10]}-group42",
        "algorithm": name,
        "training_provenance": _training_provenance(
            [
                PROC / "sms_messages.csv",
                PROC / "indian_messages.csv",
                PROC / "holdout_eval.csv",
                KB / "indian_scam_patterns.json",
                KB / "scam_taxonomy.json",
            ],
            message_model_path,
            ["sms_spam_collection", "curated_indian_messages"],
        ),
        "training_rows": int(len(fit_indices)),
        "validation_rows": int(len(va)),
        "test_rows": int(len(te)),
        "holdout_rows": int(len(Xh)),
        "holdout_rows_removed_overlap": holdout_overlap_removed,
        "split": split_meta,
        "sources": {"real_english_sms": int(len(sms)), "synthetic_indian": int(len(ind))},
        "selected_metrics": best,
        "test_by_language": test_by_language,
        "holdout_by_language": holdout_by_language,
        "holdout_evaluation_status": (
            "available_after_overlap_filtering"
            if len(Xh)
            else "unavailable_after_leakage_filtering"
        ),
        "trained_at": utcnow(),
        "warning": "Indian-language data is synthetic. Holdout metrics are diagnostic only and do not establish real-world accuracy.",
    }
    _atomic_write_text(
        MODELS / "message_model.metadata.json", json.dumps(meta, indent=2, ensure_ascii=False)
    )

    out = {
        "task": "scam_message_classification",
        "trained_at": utcnow(),
        "rows": int(len(df)),
        "dedup": st.as_dict(),
        "split": split_meta,
        "train_rows": int(len(tr)),
        "validation_rows": int(len(va)),
        "test_rows": int(len(te)),
        "holdout_rows": int(len(Xh)),
        "holdout_rows_removed_overlap": holdout_overlap_removed,
        "comparison": results,
        "selected": best,
        "test_by_language": test_by_language,
        "holdout_by_language": holdout_by_language,
        "holdout_evaluation_status": (
            "available_after_overlap_filtering"
            if len(Xh)
            else "unavailable_after_leakage_filtering"
        ),
        "caveats": [
            "UCI SMS corpus is English, ~2011 and not scam-specific",
            "Synthetic Indian template families are grouped by template_id, then pattern_id, then normalized-text fallback",
            "Model selection uses validation data only; test and holdout are not used for selection",
            "Holdout is synthetic and cannot estimate deployed performance",
            "Holdout rows sharing exact training messages or identifiable synthetic pattern families are removed; metrics are omitted if none remain",
            "Independent, human-labelled Indian-language traffic is required before production claims",
        ],
    }
    (DATA_REPORTS / "message_model_comparison.json").write_text(
        json.dumps(out, indent=2), encoding="utf-8"
    )
    return out


# --------------------------------------------------------------- brand model
def train_brand_model() -> dict:
    """Synthetic lookalike detector with brand-family grouped evaluation."""
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.pipeline import Pipeline

    all_brand_records = json.loads((KB / "brand_domains.json").read_text(encoding="utf-8"))[
        "records"
    ]
    # Candidate/unreviewed records are not trusted negatives or official anchors.
    kb = [
        r
        for r in all_brand_records
        if r.get("verification_status") in {"curated_official_reference", "reviewed_official"}
    ]
    tokens = sorted({r["domain"].split(".")[0] for r in kb if len(r["domain"].split(".")[0]) >= 4})
    random.seed(SEED)
    positive: dict[str, str] = {}
    negative: dict[str, str] = {}
    subs = {"o": "0", "i": "1", "l": "1", "e": "3", "a": "4", "s": "5", "b": "8"}
    for token in tokens:
        variants = {
            f"{token}-verify.example",
            f"{token}-secure.example",
            f"{token}.co.in.login-verify.example",
            f"{token}support.example",
        }
        for i, char in enumerate(token):
            if char in subs:
                variants.add(f"{token[:i]}{subs[char]}{token[i + 1 :]}.example")
        if len(token) > 4:
            variants.update({f"{token[:-1]}.example", f"{token}0.example"})
        for domain in variants:
            positive[domain] = f"brand:{token}"
    for record in kb:
        domain = record["domain"].lower()
        token = domain.split(".")[0]
        negative[domain] = f"brand:{token}"
    tranco = pd.read_csv(PROC / "tranco_domains.csv", encoding="utf-8")["domain"].tolist()
    # Sampling domains for feature analysis; randomness is not used for security (B311).
    for domain in random.sample(tranco, min(3000, len(tranco))):  # nosec B311
        if not any(token in domain for token in tokens):
            negative[domain] = f"tranco:{domain}"
    for i in range(600):
        domain = f"generic-service-{i}.example"
        negative[domain] = f"generic:{i}"

    # Keep every generated lookalike for one brand in the same partition.
    X = list(positive) + list(negative)
    y = np.asarray([1] * len(positive) + [0] * len(negative), dtype=int)
    groups = np.asarray(list(positive.values()) + list(negative.values()), dtype=object)
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=SEED)
    train_idx, test_idx = next(splitter.split(X, y, groups))
    if set(groups[train_idx]) & set(groups[test_idx]):
        raise AssertionError("brand-family leakage across train/test split")
    if len(set(y[train_idx])) < 2 or len(set(y[test_idx])) < 2:
        raise ValueError(
            "Grouped brand split must contain both classes in train and test; add labelled brand families."
        )

    model = Pipeline(
        [
            ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2)),
            ("clf", LogisticRegression(max_iter=800, class_weight="balanced", random_state=SEED)),
        ]
    )
    t0 = time.perf_counter()
    model.fit([X[i] for i in train_idx], y[train_idx])
    train_s = time.perf_counter() - t0
    t1 = time.perf_counter()
    pred = model.predict([X[i] for i in test_idx])
    infer_ms = (time.perf_counter() - t1) / max(len(test_idx), 1) * 1000
    test_scores = _positive_scores(model, [X[i] for i in test_idx])
    metrics = compute_metrics(y[test_idx], pred, y_score=test_scores)
    brand_model_path = MODELS / "brand_model.joblib"
    _atomic_joblib_dump(model, brand_model_path)
    meta = {
        "name": "brand_model",
        "training_policy_version": "curated-official-domain-negatives-v1",
        "training_provenance": _training_provenance(
            [KB / "brand_domains.json", PROC / "tranco_domains.csv"], brand_model_path, ["tranco"]
        ),
        "version": f"brand-{utcnow()[:10]}-group42",
        "algorithm": "char_wb TF-IDF + LogisticRegression",
        "training_rows": int(len(train_idx)),
        "test_rows": int(len(test_idx)),
        "split": "GroupShuffleSplit by brand family; generated variants of one brand never cross partitions",
        "train_groups": int(len(set(groups[train_idx]))),
        "test_groups": int(len(set(groups[test_idx]))),
        "selected_metrics": metrics,
        "trained_at": utcnow(),
        "warning": "Positive lookalikes are synthetic .example domains; negatives include curated official references, Tranco popularity controls, and generic .example controls. Tranco is not verified safe ground truth. Auxiliary weak signal only; never a confirmed-malicious verdict.",
    }
    _atomic_write_text(
        MODELS / "brand_model.metadata.json", json.dumps(meta, indent=2, ensure_ascii=False)
    )
    out = {
        "task": "brand_impersonation",
        "trained_at": utcnow(),
        "positive_examples": len(positive),
        "negative_examples": len(negative),
        "training_seconds": round(train_s, 2),
        "inference_ms_per_1000": round(infer_ms * 1000, 2),
        "model_size_bytes": _size_bytes(model),
        "split": meta["split"],
        **metrics,
        "caveats": [
            "100% synthetic .example lookalike positives; no live malicious-domain labels",
            "negative examples include curated official references and weak Tranco popularity controls; Tranco is not verified safe ground truth",
            "unreviewed candidate brand records are excluded from legitimate negatives",
            "brand-family grouping prevents same-brand generated variants crossing the split",
            "used only as a weak auxiliary signal in the domain detector",
        ],
    }
    (DATA_REPORTS / "brand_model_comparison.json").write_text(
        json.dumps(out, indent=2), encoding="utf-8"
    )
    return out


# ---------------------------------------------------------- category model
def train_category_model() -> dict:
    """Train the fourth specialist only from explicit, taxonomy-backed labels.

    The taxonomy defines the allowed vocabulary; it does not manufacture
    training examples. Pattern/template families remain grouped to prevent
    synthetic wording variants leaking across train and test partitions.
    """
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.metrics import accuracy_score, classification_report, f1_score
    from sklearn.model_selection import GroupShuffleSplit
    from sklearn.pipeline import FeatureUnion, Pipeline

    from datasets.preprocessing import dedup_key_message
    from features.text_features import KnowledgeBaseTextFeatures

    source_path = PROC / "indian_messages.csv"
    taxonomy_path = KB / "scam_taxonomy.json"
    report_path = REPORTS / "category_model_comparison.json"

    if not source_path.is_file():
        result = {
            "task": "scam_category_classification",
            "status": "skipped",
            "reason": "indian_messages.csv is missing; category labels cannot be invented.",
        }
        report_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        return result

    frame = pd.read_csv(source_path, encoding="utf-8-sig")
    if not {"text", "category"}.issubset(frame.columns):
        result = {
            "task": "scam_category_classification",
            "status": "skipped",
            "reason": "The labelled dataset must contain text and category columns. Taxonomy descriptions are not converted into labels.",
        }
        report_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        return result

    taxonomy = json.loads(taxonomy_path.read_text(encoding="utf-8"))
    category_lookup = {}
    for item in taxonomy.get("categories", []):
        category_id = str(item.get("id", "")).strip()
        if category_id:
            category_lookup[category_id.casefold()] = category_id
        category_name = str(item.get("name", "")).strip()
        if category_name:
            category_lookup[category_name.casefold()] = category_id
    allowed = set(category_lookup.values()) - {""}
    keep = ["text", "category"] + [
        col for col in ("pattern_id", "template_id", "origin", "source") if col in frame.columns
    ]
    frame = frame[keep].copy()
    frame["text"] = frame["text"].fillna("").astype(str).str.strip()
    frame["category"] = frame["category"].fillna("").astype(str).str.strip()
    frame["category"] = frame["category"].map(
        lambda value: category_lookup.get(value.casefold(), "")
    )
    frame = frame[(frame["text"] != "") & frame["category"].isin(allowed)].copy()
    conflicting_texts = set(
        frame.groupby("text")["category"].nunique().loc[lambda values: values > 1].index
    )
    conflict_rows_removed = int(frame["text"].isin(conflicting_texts).sum())
    if conflicting_texts:
        frame = frame[~frame["text"].isin(conflicting_texts)].copy()
    frame = frame.drop_duplicates(subset=["text", "category"]).reset_index(drop=True)
    counts = {str(k): int(v) for k, v in frame["category"].value_counts().items()}
    if len(counts) < 2:
        result = {
            "task": "scam_category_classification",
            "status": "skipped",
            "reason": "At least two taxonomy categories with explicit labelled examples are required.",
            "category_counts": counts,
            "conflicting_text_rows_removed": conflict_rows_removed,
        }
        report_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        return result

    groups = []
    for row in frame.to_dict("records"):
        family = row.get("template_id")
        if family is None or pd.isna(family) or not str(family).strip():
            family = row.get("pattern_id")
        if family is None or pd.isna(family) or not str(family).strip():
            family = dedup_key_message(row["text"])
        groups.append(str(family).strip().casefold())
    groups = np.asarray(groups, dtype=object)
    labels = frame["category"].to_numpy(dtype=str)
    unique_labels = set(labels)

    # Deterministically find a group-disjoint split that retains every class
    # in training and at least two classes in the independent test partition.
    split = None
    for split_seed in range(SEED, SEED + 100):
        splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=split_seed)
        train_idx, test_idx = next(splitter.split(frame["text"], labels, groups))
        if set(labels[train_idx]) == unique_labels and len(set(labels[test_idx])) >= 2:
            split = (train_idx, test_idx, split_seed)
            break

    if split is None:
        group_counts = frame.assign(_family=groups).groupby("category")["_family"].nunique()
        result = {
            "task": "scam_category_classification",
            "status": "skipped",
            "reason": "Insufficient independent pattern/template families for leakage-safe category evaluation. Add reviewed examples across multiple families per category.",
            "category_counts": counts,
            "conflicting_text_rows_removed": conflict_rows_removed,
            "category_family_counts": {str(k): int(v) for k, v in group_counts.items()},
            "model_promoted": False,
        }
        report_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        return result

    train_idx, test_idx, split_seed = split
    model = Pipeline(
        [
            (
                "features",
                FeatureUnion(
                    [
                        (
                            "char_tfidf",
                            TfidfVectorizer(
                                analyzer="char_wb",
                                ngram_range=(3, 5),
                                min_df=1,
                                max_features=30000,
                                sublinear_tf=True,
                            ),
                        ),
                        ("knowledge_base", KnowledgeBaseTextFeatures()),
                    ]
                ),
            ),
            ("clf", LogisticRegression(max_iter=1200, class_weight="balanced", random_state=SEED)),
        ]
    )
    model.fit(frame.iloc[train_idx]["text"].tolist(), labels[train_idx])
    predictions = model.predict(frame.iloc[test_idx]["text"].tolist())
    test_labels = sorted(set(labels[test_idx]))
    metrics = {
        "accuracy": float(accuracy_score(labels[test_idx], predictions)),
        "macro_f1_test_categories": float(
            f1_score(
                labels[test_idx], predictions, labels=test_labels, average="macro", zero_division=0
            )
        ),
        "test_categories": test_labels,
        "classification_report": classification_report(
            labels[test_idx], predictions, labels=test_labels, output_dict=True, zero_division=0
        ),
    }

    # Do not promote a classifier whose independent test omits any training
    # category; a partial diagnostic is not sufficient production evidence.
    if set(test_labels) != unique_labels:
        result = {
            "task": "scam_category_classification",
            "status": "evaluated_not_promoted",
            "reason": "The independent test partition does not cover every category; collect more independent families before production promotion.",
            "metrics": metrics,
            "category_counts": counts,
            "train_rows": int(len(train_idx)),
            "test_rows": int(len(test_idx)),
            "split_seed": split_seed,
            "group_overlap": False,
            "model_promoted": False,
        }
        report_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        return result

    MODELS.mkdir(parents=True, exist_ok=True)
    # Evaluation is complete; refit the deployable artifact on all approved
    # labelled rows while preserving the independent test metrics above.
    model.fit(frame["text"].tolist(), labels)
    model_path = MODELS / "category_model.joblib"
    _atomic_joblib_dump(model, model_path)
    metadata = {
        "name": "category_model",
        "feature_schema_version": "category-kb-taxonomy-v1",
        "version": f"category-{utcnow()[:10]}-group{split_seed}",
        "algorithm": "character TF-IDF + LogisticRegression",
        "taxonomy_version": taxonomy.get("version"),
        "categories": sorted(unique_labels),
        "training_rows": int(len(frame)),
        "evaluation_train_rows": int(len(train_idx)),
        "test_rows": int(len(test_idx)),
        "category_counts": counts,
        "split_seed": split_seed,
        "group_overlap": False,
        "metrics": metrics,
        "trained_at": utcnow(),
        "training_provenance": _training_provenance(
            [source_path, taxonomy_path, KB / "indian_scam_patterns.json"], model_path
        ),
        "warning": "Category labels are not fraud verdict labels. Inspect dataset origin and human-review status before deployment.",
    }
    _atomic_write_text(
        MODELS / "category_model.metadata.json",
        json.dumps(metadata, indent=2, ensure_ascii=False),
    )
    result = {
        "task": "scam_category_classification",
        "status": "trained_and_promoted",
        "model": "category_model",
        "metrics": metrics,
        "train_rows": int(len(train_idx)),
        "test_rows": int(len(test_idx)),
        "group_overlap": False,
        "model_promoted": True,
        "warning": metadata["warning"],
    }
    report_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def train_all() -> dict:
    MODELS.mkdir(parents=True, exist_ok=True)
    return {
        "url": train_url_models(),
        "message": train_message_models(),
        "brand": train_brand_model(),
        "category": train_category_model(),
    }
