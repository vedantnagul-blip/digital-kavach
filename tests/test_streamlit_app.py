from __future__ import annotations

import ast
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_streamlit_entrypoint_is_valid_python():
    source = (ROOT / "app.py").read_text(encoding="utf-8")
    ast.parse(source)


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
        assert calls == [False]
    finally:
        app.get_engine.clear()
