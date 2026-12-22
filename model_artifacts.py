"""Integrity checks for local model artifacts before deserialization.

Checksums detect unexpected changes only when the manifest itself is protected.
They are not a replacement for signed artifacts, restricted write permissions,
or trusted model provenance.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any


MANIFEST_NAME = "manifest.json"
MODE_FILES = {
    "synthetic": ("isolation_forest.pkl", "autoencoder.keras", "pipeline.pkl", "thresholds.pkl"),
    "cert": ("cert_isolation_forest.pkl", "cert_autoencoder.keras", "cert_pipeline.pkl", "cert_thresholds.pkl"),
    "wazuh": ("isolation_forest.pkl", "autoencoder.pkl", "preprocessor.pkl", "thresholds.json", "metadata.json"),
}


class ModelArtifactError(RuntimeError):
    """Raised before an artifact is deserialized if its integrity is unknown."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as artifact:
        for chunk in iter(lambda: artifact.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _mode_files(mode: str) -> tuple[str, ...]:
    try:
        return MODE_FILES[mode]
    except KeyError as error:
        raise ModelArtifactError(f"unsupported model mode: {mode}") from error


def create_manifest_entry(model_dir: str | Path, mode: str) -> dict[str, Any]:
    """Hash expected files after a trusted local training run."""
    directory = Path(model_dir).resolve()
    files: dict[str, str] = {}
    for name in _mode_files(mode):
        path = directory / name
        if not path.is_file() or path.is_symlink():
            raise ModelArtifactError(f"expected regular artifact is missing: {name}")
        files[name] = _sha256(path)
    return {"files": files}


def update_manifest(model_dir: str | Path, mode: str) -> None:
    """Atomically replace one trusted mode's checksums after training completes."""
    directory = Path(model_dir).resolve()
    manifest_path = directory / MANIFEST_NAME
    if manifest_path.is_symlink():
        raise ModelArtifactError("manifest must be a regular file")
    document: dict[str, Any] = {"schema_version": 1, "models": {}}
    if manifest_path.exists():
        try:
            document = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise ModelArtifactError("cannot update invalid manifest") from error
    if document.get("schema_version") != 1 or not isinstance(document.get("models"), dict):
        raise ModelArtifactError("manifest schema is invalid")
    document["models"][mode] = create_manifest_entry(directory, mode)
    temporary = manifest_path.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temporary, manifest_path)


def verify_model_artifacts(model_dir: str | Path, mode: str) -> None:
    """Verify expected local files before calling joblib or Keras loaders."""
    directory = Path(model_dir).resolve()
    manifest_path = directory / MANIFEST_NAME
    if manifest_path.is_symlink():
        raise ModelArtifactError("manifest must be a regular file")
    try:
        document = json.loads(manifest_path.read_text(encoding="utf-8"))
        expected = document["models"][mode]["files"]
    except (OSError, KeyError, TypeError, json.JSONDecodeError) as error:
        raise ModelArtifactError("trusted artifact manifest is missing or invalid") from error
    names = _mode_files(mode)
    if not isinstance(expected, dict) or set(expected) != set(names):
        raise ModelArtifactError("manifest file list is invalid")
    for name in names:
        path = directory / name
        if not path.is_file() or path.is_symlink():
            raise ModelArtifactError(f"expected regular artifact is missing: {name}")
        if not isinstance(expected[name], str) or not hmac.compare_digest(_sha256(path), expected[name]):
            raise ModelArtifactError(f"artifact checksum mismatch: {name}")
