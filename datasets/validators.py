"""Phase 4 - source response / file validation and label consistency checks."""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import pandas as pd


@dataclass
class ValidationReport:
    source: str
    path: str
    ok: bool = False
    fmt: str = ""
    rows: int = 0
    columns: list[str] = field(default_factory=list)
    missing_values: dict[str, int] = field(default_factory=dict)
    invalid_labels: int = 0
    duplicate_rows: int = 0
    conflicting_labels: int = 0
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def validate_csv(
    path: Path,
    source: str,
    *,
    expected_columns: Iterable[str] = (),
    label_column: str | None = None,
    allowed_labels: Iterable[Any] = (),
    min_rows: int = 1,
    encoding: str = "utf-8-sig",
) -> ValidationReport:
    path = Path(path)
    rep = ValidationReport(source=source, path=str(path), fmt="csv")
    if not path.exists():
        rep.errors.append("file missing")
        return rep
    try:
        df = pd.read_csv(path, encoding=encoding, nrows=0)
        rep.columns = list(df.columns)
        expected = list(expected_columns)
        missing = [c for c in expected if c not in df.columns]
        if missing:
            rep.errors.append(f"missing required columns: {missing}")
        frame = pd.read_csv(path, encoding=encoding)
        rep.rows = len(frame)
        rep.missing_values = {c: int(n) for c, n in frame.isna().sum().items() if n}
        rep.duplicate_rows = int(frame.duplicated().sum())
        if label_column and label_column in frame.columns:
            allowed = set(allowed_labels)
            if allowed:
                rep.invalid_labels = int((~frame[label_column].isin(allowed)).sum())
            rep.conflicting_labels = int(_conflicts(frame, label_column))
        if rep.rows < min_rows:
            rep.errors.append(f"only {rep.rows} rows (minimum {min_rows})")
        rep.ok = not rep.errors
    except Exception as exc:  # noqa: BLE001
        rep.errors.append(f"{type(exc).__name__}: {exc}")
    return rep


def _conflicts(frame: pd.DataFrame, label_column: str) -> int:
    text_cols = [c for c in frame.columns if c != label_column and frame[c].dtype == object]
    if not text_cols:
        return 0
    key = text_cols[0]
    grp = frame.groupby(key, dropna=True)[label_column].nunique()
    return int((grp > 1).sum())


def validate_delimited(
    path: Path,
    source: str,
    sep: str = "\t",
    expected_fields: int = 2,
    min_rows: int = 1,
    encoding: str = "utf-8",
) -> ValidationReport:
    path = Path(path)
    rep = ValidationReport(source=source, path=str(path), fmt="tsv")
    if not path.exists():
        rep.errors.append("file missing")
        return rep
    bad = 0
    with path.open(encoding=encoding, errors="replace") as f:
        for i, line in enumerate(f, 1):
            parts = line.rstrip("\r\n").split(sep, expected_fields - 1)
            if len(parts) < expected_fields or not parts[0].strip():
                bad += 1
            rep.rows = i
    rep.invalid_labels = bad
    rep.columns = ["label", "text"][:expected_fields]
    if bad:
        rep.warnings.append(f"{bad} malformed/blank lines")
    if rep.rows < min_rows:
        rep.errors.append(f"only {rep.rows} rows")
    rep.ok = not rep.errors
    return rep


def validate_text_feed(
    path: Path, source: str, *, prefix: str = "", min_rows: int = 1
) -> ValidationReport:
    path = Path(path)
    rep = ValidationReport(source=source, path=str(path), fmt="txt")
    if not path.exists():
        rep.errors.append("file missing")
        return rep
    lines = [
        line.strip()
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip()
    ]
    rep.rows = len(lines)
    bad = sum(1 for line in lines if prefix and not line.startswith(prefix))
    rep.invalid_labels = bad
    rep.columns = ["url"]
    if bad:
        rep.warnings.append(f"{bad} lines do not look like URLs")
    if rep.rows < min_rows:
        rep.errors.append(f"only {rep.rows} lines")
    rep.ok = not rep.errors
    return rep


def validate_json(path: Path, source: str, *, min_rows: int = 1) -> ValidationReport:
    path = Path(path)
    rep = ValidationReport(source=source, path=str(path), fmt="json")
    if not path.exists():
        rep.errors.append("file missing")
        return rep
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
        rep.rows = len(obj) if isinstance(obj, (list, dict)) else 1
        rep.columns = (
            list(obj[0].keys())
            if isinstance(obj, list) and obj and isinstance(obj[0], dict)
            else []
        )
        rep.ok = rep.rows >= min_rows
    except Exception as exc:  # noqa: BLE001
        rep.errors.append(f"{type(exc).__name__}: {exc}")
    return rep
