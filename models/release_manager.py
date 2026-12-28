"""Hash-verified model release archiving and rollback primitives."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from datetime import UTC, datetime
from pathlib import Path

_RELEASE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _validate_release_id(value: str) -> str:
    if not isinstance(value, str) or not _RELEASE_ID.fullmatch(value) or value in {".", ".."}:
        raise ValueError(
            "Invalid release ID; use 1-64 letters, digits, dots, underscores or hyphens."
        )
    return value


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def archive_current_models(models_dir: Path, releases_dir: Path, release_id: str) -> dict:
    release_id = _validate_release_id(release_id)
    models_dir, releases_dir = models_dir.resolve(), releases_dir.resolve()
    release_dir = (releases_dir / release_id).resolve()
    if release_dir.parent != releases_dir or release_dir.exists():
        raise FileExistsError("Release directory already exists or escapes the release root.")
    artifacts = sorted(models_dir.glob("*.joblib")) if models_dir.is_dir() else []
    if not artifacts:
        raise FileNotFoundError("No model artifacts found to archive.")
    release_dir.mkdir(parents=True)
    files = {}
    for artifact in artifacts:
        for source in (
            artifact,
            artifact.with_name(artifact.stem + ".metadata.json"),
            artifact.with_name(artifact.stem + ".calibration.json"),
        ):
            if source.is_file():
                destination = release_dir / source.name
                shutil.copy2(source, destination)
                files[source.name] = _sha256(destination)
    manifest = {
        "schema_version": 1,
        "release_id": release_id,
        "created_at": datetime.now(UTC).isoformat(),
        "files": files,
    }
    (release_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    return manifest


def restore_model_release(
    models_dir: Path, releases_dir: Path, release_id: str, snapshots_dir: Path
) -> dict:
    release_id = _validate_release_id(release_id)
    models_dir, releases_dir, snapshots_dir = (
        models_dir.resolve(),
        releases_dir.resolve(),
        snapshots_dir.resolve(),
    )
    release_dir = (releases_dir / release_id).resolve()
    if release_dir.parent != releases_dir or not release_dir.is_dir():
        raise FileNotFoundError("Requested model release does not exist.")
    manifest_path = release_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != 1 or manifest.get("release_id") != release_id:
        raise ValueError("Invalid model release manifest.")
    files = manifest.get("files")
    if not isinstance(files, dict) or not any(name.endswith(".joblib") for name in files):
        raise ValueError("Release manifest contains no model artifact.")
    for name, expected_hash in files.items():
        if Path(name).name != name or not isinstance(expected_hash, str):
            raise ValueError("Invalid file entry in model release manifest.")
        source = release_dir / name
        if not source.is_file() or _sha256(source) != expected_hash:
            raise ValueError(f"Model release integrity check failed for {name}.")

    # Preserve the currently active set before changing anything.
    snapshot_id = datetime.now(UTC).strftime("pre-rollback-%Y%m%dT%H%M%S%fZ")
    archive_current_models(models_dir, snapshots_dir, snapshot_id)
    models_dir.mkdir(parents=True, exist_ok=True)
    staged = []
    try:
        for name, expected_hash in files.items():
            source = release_dir / name
            temporary = models_dir / (name + ".rollback.tmp")
            shutil.copy2(source, temporary)
            if _sha256(temporary) != expected_hash:
                raise ValueError(f"Staged model integrity check failed for {name}.")
            staged.append((temporary, models_dir / name))
        for temporary, destination in staged:
            temporary.replace(destination)
    finally:
        for temporary, _ in staged:
            temporary.unlink(missing_ok=True)
    return {
        "release_id": release_id,
        "restored_files": sorted(files),
        "pre_rollback_snapshot": snapshot_id,
    }
