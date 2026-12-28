"""Duplicate removal with explicit conflicting-label handling."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

import pandas as pd

from datasets.preprocessing import dedup_key_message, dedup_key_url


@dataclass
class DedupStats:
    input_rows: int = 0
    output_rows: int = 0
    exact_duplicates_removed: int = 0
    empty_removed: int = 0
    conflicting_label_groups: int = 0
    conflicting_rows_removed: int = 0

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def dedupe_urls(
    frame: pd.DataFrame, url_col: str = "url", label_col: str = "label"
) -> tuple[pd.DataFrame, DedupStats]:
    st = DedupStats(input_rows=len(frame))
    df = frame.copy()
    df["_key"] = df[url_col].map(dedup_key_url)
    st.empty_removed = int((df["_key"] == "").sum())
    df = df[df["_key"] != ""]
    if label_col in df.columns:
        nun = df.groupby("_key")[label_col].nunique()
        conflict_keys = set(nun[nun > 1].index)
        st.conflicting_label_groups = len(conflict_keys)
        st.conflicting_rows_removed = int(df["_key"].isin(conflict_keys).sum())
        df = df[~df["_key"].isin(conflict_keys)]  # never silently pick a label
    before = len(df)
    df = df.drop_duplicates(subset="_key", keep="first")
    st.exact_duplicates_removed = before - len(df)
    st.output_rows = len(df)
    return df.drop(columns="_key").reset_index(drop=True), st


def dedupe_messages(
    frame: pd.DataFrame, text_col: str = "text", label_col: str = "label"
) -> tuple[pd.DataFrame, DedupStats]:
    st = DedupStats(input_rows=len(frame))
    df = frame.copy()
    df["_key"] = df[text_col].map(dedup_key_message)
    st.empty_removed = int((df["_key"] == "").sum())
    df = df[df["_key"] != ""]
    if label_col in df.columns:
        nun = df.groupby("_key")[label_col].nunique()
        conflict_keys = set(nun[nun > 1].index)
        st.conflicting_label_groups = len(conflict_keys)
        st.conflicting_rows_removed = int(df["_key"].isin(conflict_keys).sum())
        df = df[~df["_key"].isin(conflict_keys)]
    before = len(df)
    df = df.drop_duplicates(subset="_key", keep="first")
    st.exact_duplicates_removed = before - len(df)
    st.output_rows = len(df)
    return df.drop(columns="_key").reset_index(drop=True), st
