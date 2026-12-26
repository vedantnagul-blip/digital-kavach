from scripts.phase1_dependency_audit import is_unresolved_project_import


def test_known_project_module_is_not_unresolved():
    modules = {"digital_kavach", "digital_kavach.detection", "digital_kavach.detection.url"}
    top_levels = {"digital_kavach"}
    assert not is_unresolved_project_import("digital_kavach.detection.url", modules, top_levels)


def test_project_package_root_is_not_unresolved():
    modules = {"digital_kavach", "digital_kavach.detection"}
    top_levels = {"digital_kavach"}
    assert not is_unresolved_project_import("digital_kavach", modules, top_levels)


def test_missing_dotted_project_module_is_reported():
    modules = {"digital_kavach", "digital_kavach.detection"}
    top_levels = {"digital_kavach"}
    assert is_unresolved_project_import("digital_kavach.detectors.missing", modules, top_levels)


def test_external_import_is_not_misclassified_as_project_import():
    modules = {"digital_kavach", "digital_kavach.detection"}
    top_levels = {"digital_kavach"}
    assert not is_unresolved_project_import("requests.sessions", modules, top_levels)


def test_namespace_subpackage_with_tracked_descendant_is_resolvable():
    modules = {"digital_kavach", "digital_kavach.plugins", "digital_kavach.plugins.email"}
    top_levels = {"digital_kavach"}
    assert not is_unresolved_project_import("digital_kavach.plugins", modules, top_levels)


def test_model_training_workflow_requires_explicit_manual_dispatch():
    from pathlib import Path

    workflow = Path(".github/workflows/train-models.yml").read_text(encoding="utf-8")
    trigger_block = workflow.split("\non:", 1)[1].split("\npermissions:", 1)[0]
    assert "workflow_dispatch:" in trigger_block
    assert "push:" not in trigger_block
    assert "schedule:" not in trigger_block


def test_lightgbm_is_not_installed_as_a_project_dependency():
    from pathlib import Path

    requirements = Path("requirements.txt").read_text(encoding="utf-8")
    declared = [
        line.split("#", 1)[0].strip().lower()
        for line in requirements.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    assert not any(line.startswith(("lightgbm", "lightgbm[")) for line in declared)


def test_pillow_uses_immutable_upstream_commit_with_cve_fix():
    from pathlib import Path

    requirements = Path("requirements.txt").read_text(encoding="utf-8")
    assert "Pillow @ git+https://github.com/python-pillow/Pillow.git@f1d7ae17507a9131ee5f7599dd045a6ef4d40e08" in requirements
