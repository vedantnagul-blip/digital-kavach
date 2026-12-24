from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[1]


def test_streamlit_entrypoint_is_valid_python():
    source = (ROOT / "app.py").read_text(encoding="utf-8")
    ast.parse(source)


def test_streamlit_app_starts_without_script_exception():
    from streamlit.testing.v1 import AppTest

    app_test = AppTest.from_file(str(ROOT / "app.py"), default_timeout=15).run()
    assert not app_test.exception


def test_streamlit_engine_disables_prediction_logging(monkeypatch):
    import detection.risk_engine
    import app

    calls = []

    class FakeRiskEngine:
        def __init__(self, *, log_predictions):
            calls.append(log_predictions)

    monkeypatch.setattr(detection.risk_engine, "RiskEngine", FakeRiskEngine)
    app.get_engine.clear()
    try:
        app.get_engine()
        app.get_engine()
        assert calls == [False]
    finally:
        app.get_engine.clear()


@pytest.mark.parametrize("scan_type", ["auto", "message", "url", "qr"])
def test_scan_input_uses_existing_engine_without_opening_urls(monkeypatch, scan_type):
    import app

    calls = []
    expected = {"verdict": "UNVERIFIED", "risk_score": 0.0}

    class FakeEngine:
        def scan(self, value, input_type, sender=None):
            calls.append((value, input_type, sender))
            return SimpleNamespace(as_dict=lambda: expected)

    monkeypatch.setattr(app, "get_engine", lambda: FakeEngine())
    result = app.scan_input("https://untrusted.example/login", scan_type, " BANK ")

    assert result == expected
    assert calls == [("https://untrusted.example/login", scan_type, "BANK")]


def test_scan_input_rejects_empty_or_non_text_input(monkeypatch):
    import app

    class UnexpectedEngine:
        def scan(self, *args, **kwargs):
            pytest.fail("The detector must not run for invalid input")

    monkeypatch.setattr(app, "get_engine", lambda: UnexpectedEngine())
    with pytest.raises(ValueError, match="Enter a message"):
        app.scan_input("   ", "message")
    with pytest.raises(TypeError, match="must be text"):
        app.scan_input(None, "message")


def test_scan_input_propagates_detector_error_for_safe_ui_handling(monkeypatch):
    import app

    class BrokenEngine:
        def scan(self, *args, **kwargs):
            raise RuntimeError("private input must not appear in UI error")

    monkeypatch.setattr(app, "get_engine", lambda: BrokenEngine())
    with pytest.raises(RuntimeError):
        app.scan_input("sensitive test payload", "message")


def test_runtime_status_survives_missing_models_and_database(monkeypatch):
    import database.repository
    import models.prediction
    import app

    monkeypatch.setattr(models.prediction, "available_models", lambda: [])
    monkeypatch.setattr(
        database.repository.Repository,
        "counts",
        lambda self: (_ for _ in ()).throw(RuntimeError("database unavailable")),
    )

    status = app.get_runtime_status()
    assert status["models"] == []
    assert status["database_counts"] == {}
    assert status["database_status"] == "Unavailable (RuntimeError)"


def test_cli_help_remains_available_after_ui_addition():
    completed = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "--help"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert "usage:" in completed.stdout.lower()
