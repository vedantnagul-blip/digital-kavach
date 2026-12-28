"""Message normalisation, behavioural indicators and TF-IDF builders.

Single words (bank, KYC, OTP, payment, urgent) are NEVER sufficient. Only
multi-group behavioural evidence counts.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, cast

import numpy as np
from scipy.sparse import csr_matrix
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.svm import LinearSVC

from config.settings import KB
from datasets.preprocessing import normalize_message

# Context markers typical of GENUINE Indian banking/OTP/customer-care messages.
LEGITIMATE_GUARDS = [
    "do not share your otp",
    "never share",
    "do not share this",
    "no action is required",
    "no action needed",
    "ignore if already",
    "already valid",
    "has been processed",
    "available balance",
    "statement is ready",
    "official app",
    "authorised centre",
    "back of your card",
    "if you did not initiate",
    "thank you for contacting",
    "official website",
    "not you?",
    "has been credited",
    "was credited",
    "debited from your account",
    "statement for",
    "no further action",
    "already completed",
    "track it in the app",
    "ओटीपी साझा न करें",
    "किसी के साथ साझा न करें",
    "कार्रवाई की आवश्यकता नहीं",
    "उपलब्ध शेष",
    "ओटीपी देऊ नका",
    "कोणालाही देऊ नका",
    "कारवाई आवश्यक नाही",
    "उपलब्ध शिल्लक",
]


NEGATION_MARKERS = (
    "do not ",
    "don't ",
    "never ",
    "should not ",
    "avoid ",
    "must not ",
    "साझा न ",
    "न करें",
    "देऊ नका",
    "सांगू नका",
    "किसी को न ",
)


@dataclass
class IndicatorHit:
    id: str
    group: str
    weight: float
    phrase: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_kb(path: Path | None = None) -> dict[str, Any]:
    p = path or KB / "indian_scam_patterns.json"
    return cast("dict[str, Any]", json.loads(p.read_text(encoding="utf-8")))


def match_indicators(text: str, kb: dict[str, Any] | None = None) -> list[IndicatorHit]:
    kb = kb or load_kb()
    low = normalize_message(text).lower()
    hits: list[IndicatorHit] = []
    for ind in kb["indicator_library"]:
        for phrase in ind["any_of"]:
            idx = low.find(phrase.lower())
            if idx < 0:
                continue
            # "do not share your OTP" is a WARNING, not a credential request.
            # Only inspect the current CLAUSE: a negation in a previous clause
            # ("...do not tell anyone, and transfer the deposit") must not
            # suppress the payment indicator in the following clause.
            window = low[max(0, idx - 45) : idx]
            for sep in (". ", "।", ", ", "; ", " व ", " और ", " and ", " then ", " परंतु "):
                j = window.rfind(sep)
                if j >= 0:
                    window = window[j + len(sep) :]
            if any(n in window for n in NEGATION_MARKERS):
                continue
            hits.append(IndicatorHit(ind["id"], ind["group"], float(ind["weight"]), phrase))
            break
    return hits


def legitimate_guards(text: str) -> list[str]:
    low = normalize_message(text).lower()
    return [g for g in LEGITIMATE_GUARDS if g in low]


def pattern_hits(text: str, kb: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Patterns fire only when their structured conditions are satisfied."""
    kb = kb or load_kb()
    hits = match_indicators(text, kb)
    by_id = {h.id: h for h in hits}
    out = []
    for p in kb["patterns"]:
        cond = p["detection_conditions"]
        have = [by_id[i] for i in p["indicators"] if i in by_id]
        have_groups = {h.group for h in have}
        required = set(cond.get("required_groups", []))
        excluded_ids = set(cond.get("excluded_indicators", []))
        excluded_groups = set(cond.get("excluded_groups", []))
        must_have = set(cond.get("required_indicators", []))
        all_ids = {h.id for h in hits}
        all_groups = {h.group for h in hits}
        # Exclusions look at ALL matched indicators, not just this pattern's
        # subset, so a broad pattern cannot double-count a more specific one.
        if (
            len(have) >= cond["min_indicators"]
            and len(have_groups) >= cond["min_indicator_groups"]
            and required.issubset(have_groups)
            and must_have.issubset(all_ids)
            and not (excluded_ids & all_ids)
            and not (excluded_groups & all_groups)
        ):
            out.append(
                {
                    "pattern_id": p["id"],
                    "category": p["category"],
                    "risk_level": p["risk_level"],
                    "confidence": p["confidence"],
                    "source": p["source"],
                    "verification_status": p["verification_status"],
                    "matched_indicators": [h.as_dict() for h in have],
                    "description": p["description"],
                }
            )
    return out


class KnowledgeBaseTextFeatures(BaseEstimator, TransformerMixin):
    """Stable offline features derived from the pattern library and taxonomy.

    The KB snapshot is fitted into the serialized model pipeline, ensuring the
    same feature definitions are used during training and inference. Retraining
    is required to adopt KB changes.
    """

    def fit(self, X, y=None):
        self.kb_ = load_kb()
        taxonomy_path = KB / "scam_taxonomy.json"
        self.taxonomy_ = (
            json.loads(taxonomy_path.read_text(encoding="utf-8"))
            if taxonomy_path.is_file()
            else {"categories": []}
        )
        self.indicator_ids_ = sorted(
            {str(item["id"]) for item in self.kb_.get("indicator_library", [])}
        )
        self.group_ids_ = sorted(
            {str(item["group"]) for item in self.kb_.get("indicator_library", [])}
        )
        self.pattern_ids_ = sorted({str(item["id"]) for item in self.kb_.get("patterns", [])})
        self.category_ids_ = sorted(
            {str(item["id"]) for item in self.taxonomy_.get("categories", [])}
        )
        self.feature_names_ = (
            [f"indicator:{value}" for value in self.indicator_ids_]
            + [f"group:{value}" for value in self.group_ids_]
            + [f"pattern:{value}" for value in self.pattern_ids_]
            + [f"taxonomy:{value}" for value in self.category_ids_]
        )
        self.columns_ = {name: index for index, name in enumerate(self.feature_names_)}
        return self

    def transform(self, X):
        if not hasattr(self, "columns_"):
            raise RuntimeError("KnowledgeBaseTextFeatures must be fitted before transform")
        matrix = np.zeros((len(X), len(self.feature_names_)), dtype=np.float32)
        category_terms = {}
        for item in self.taxonomy_.get("categories", []):
            category = str(item.get("id", ""))
            terms = set(
                re.findall(
                    r"[a-z0-9]{3,}",
                    (str(item.get("name", "")) + " " + str(item.get("description", ""))).lower(),
                )
            )
            category_terms[category] = terms
        for row_index, value in enumerate(X):
            text = str(value or "")
            for hit in match_indicators(text, self.kb_):
                key = f"indicator:{hit.id}"
                if key in self.columns_:
                    matrix[row_index, self.columns_[key]] = 1.0
                group_key = f"group:{hit.group}"
                if group_key in self.columns_:
                    matrix[row_index, self.columns_[group_key]] += 1.0
            for pattern_hit in pattern_hits(text, self.kb_):
                key = f"pattern:{pattern_hit['pattern_id']}"
                if key in self.columns_:
                    matrix[row_index, self.columns_[key]] = 1.0
            low = normalize_message(text).lower()
            for category, terms in category_terms.items():
                if any(term in low for term in terms):
                    key = f"taxonomy:{category}"
                    if key in self.columns_:
                        matrix[row_index, self.columns_[key]] = 1.0
        return csr_matrix(matrix)

    def get_feature_names_out(self, input_features=None):
        return np.asarray(self.feature_names_, dtype=object)


def _text_feature_union(vectorizer: TfidfVectorizer) -> FeatureUnion:
    return FeatureUnion(
        [
            ("text_tfidf", vectorizer),
            ("knowledge_base", KnowledgeBaseTextFeatures()),
        ]
    )


def build_word_pipeline(C: float = 1.0) -> Pipeline:
    vectorizer = TfidfVectorizer(
        ngram_range=(1, 2),
        min_df=2,
        max_features=20000,
        sublinear_tf=True,
        strip_accents="unicode",
        lowercase=True,
    )
    return Pipeline(
        [
            ("features", _text_feature_union(vectorizer)),
            (
                "clf",
                LogisticRegression(C=C, max_iter=1000, class_weight="balanced", random_state=42),
            ),
        ]
    )


def build_char_pipeline(C: float = 1.0) -> Pipeline:
    vectorizer = TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 5),
        min_df=2,
        max_features=40000,
        sublinear_tf=True,
        lowercase=True,
    )
    return Pipeline(
        [
            ("features", _text_feature_union(vectorizer)),
            (
                "clf",
                LogisticRegression(C=C, max_iter=1000, class_weight="balanced", random_state=42),
            ),
        ]
    )


def build_svm_pipeline() -> Pipeline:
    vectorizer = TfidfVectorizer(
        ngram_range=(1, 2), min_df=2, max_features=20000, sublinear_tf=True
    )
    return Pipeline(
        [
            ("features", _text_feature_union(vectorizer)),
            ("clf", LinearSVC(C=0.8, class_weight="balanced", random_state=42)),
        ]
    )


def build_word_rf_pipeline() -> Pipeline:
    from sklearn.ensemble import RandomForestClassifier

    vectorizer = TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=8000, sublinear_tf=True)
    return Pipeline(
        [
            ("features", _text_feature_union(vectorizer)),
            (
                "clf",
                RandomForestClassifier(
                    n_estimators=120, n_jobs=-1, random_state=42, class_weight="balanced"
                ),
            ),
        ]
    )
