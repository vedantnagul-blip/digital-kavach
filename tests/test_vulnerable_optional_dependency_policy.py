"""Security regression tests for optional ML dependencies without upstream fixes."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_vulnerable_lightgbm_is_not_installed_by_project_requirements():
    requirements = (ROOT / "requirements.txt").read_text(encoding="utf-8").lower()
    active_requirements = [
        line.split("#", 1)[0].strip()
        for line in requirements.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    assert not any(
        line.split(";", 1)[0].strip().startswith("lightgbm") for line in active_requirements
    )


def test_training_pipeline_does_not_import_or_execute_lightgbm():
    source = (ROOT / "models" / "training" / "train_all.py").read_text(encoding="utf-8")
    assert "from lightgbm import" not in source
    assert "LGBMClassifier" not in source
    assert '"hist_gradient_boosting"' in source
    assert "CVE-2026-92786" in source
