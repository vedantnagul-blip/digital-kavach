from pathlib import Path

import pandas as pd

from scripts.update_intelligence import _read_optional_feed_csv


def test_optional_feed_csv_returns_empty_frame_for_whitespace_snapshot(tmp_path: Path):
    path = tmp_path / "empty-feed.csv"
    path.write_text("\n  \n", encoding="utf-8")

    result = _read_optional_feed_csv(path, encoding="utf-8", dtype=str)

    assert isinstance(result, pd.DataFrame)
    assert result.empty


def test_optional_feed_csv_returns_empty_frame_for_header_only_snapshot(tmp_path: Path):
    path = tmp_path / "header-only-feed.csv"
    path.write_text("url,domain\n", encoding="utf-8")

    result = _read_optional_feed_csv(path, encoding="utf-8", dtype=str)

    assert list(result.columns) == ["url", "domain"]
    assert result.empty


def test_optional_feed_csv_reads_valid_snapshot(tmp_path: Path):
    path = tmp_path / "feed.csv"
    path.write_text("url,domain\nhttps://example.test,a.example\n", encoding="utf-8")

    result = _read_optional_feed_csv(path, encoding="utf-8", dtype=str)

    assert len(result) == 1
    assert result.iloc[0]["domain"] == "a.example"


def test_optional_feed_csv_returns_empty_frame_for_comment_only_feed(tmp_path: Path):
    path = tmp_path / "comment-only-urlhaus.csv"
    path.write_text("# feed metadata\\n# no indicators\\n", encoding="utf-8")

    result = _read_optional_feed_csv(path, encoding="utf-8", dtype=str, comment="#")

    assert isinstance(result, pd.DataFrame)
    assert result.empty
