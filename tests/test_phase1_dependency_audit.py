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
