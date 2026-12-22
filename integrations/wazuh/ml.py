"""Reproducible Wazuh-specific anomaly model training and inference.

The model is intentionally separate from upstream Access Sentinel artifacts.
It accepts the minimal profile from ``dataset.py`` and requires an explicit
reviewed-normal baseline for unsupervised fitting.
"""

from __future__ import annotations

import argparse
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, f1_score, precision_recall_fscore_support, roc_auc_score
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import MinMaxScaler

from model_artifacts import update_manifest, verify_model_artifacts

from .dataset import FEATURE_COLUMNS


MODEL_VERSION = "wazuh-profile-v1"


class WazuhModelError(ValueError):
    """Raised for invalid Wazuh ML datasets or model inputs."""


@dataclass(frozen=True)
class Dataset:
    features: np.ndarray
    labels: np.ndarray | None
    baseline: np.ndarray


def _load_csv(path: Path) -> list[dict[str, str]]:
    import csv

    with path.open(newline="", encoding="utf-8") as source:
        return list(csv.DictReader(source))


def load_dataset(path: str | Path, require_labels: bool = False) -> Dataset:
    """Validate feature schema and convert a prepared CSV to finite numeric data."""
    rows = _load_csv(Path(path))
    if not rows:
        raise WazuhModelError("dataset is empty")
    required = {"baseline_candidate", "is_anomaly", *FEATURE_COLUMNS}
    missing = required - set(rows[0])
    if missing:
        raise WazuhModelError(f"dataset is missing required columns: {sorted(missing)}")
    try:
        features = np.asarray([[float(row[column]) for column in FEATURE_COLUMNS] for row in rows], dtype=float)
        baseline = np.asarray([int(row["baseline_candidate"]) for row in rows], dtype=bool)
    except (TypeError, ValueError) as error:
        raise WazuhModelError("dataset has invalid numeric values") from error
    if not np.isfinite(features).all() or not np.isin(baseline, [False, True]).all():
        raise WazuhModelError("dataset has non-finite values or invalid baseline flags")
    labels_raw = [row["is_anomaly"] for row in rows]
    if all(value == "" for value in labels_raw):
        if require_labels:
            raise WazuhModelError("labels are required for this operation")
        labels = None
    elif any(value not in {"0", "1"} for value in labels_raw):
        raise WazuhModelError("is_anomaly must be blank, 0, or 1")
    else:
        labels = np.asarray([int(value) for value in labels_raw], dtype=int)
    return Dataset(features=features, labels=labels, baseline=baseline)


def _reconstruction_error(model: MLPRegressor, values: np.ndarray) -> np.ndarray:
    return np.mean((values - model.predict(values)) ** 2, axis=1)


def _normalization(values: np.ndarray) -> tuple[float, float]:
    low, high = np.percentile(values, [5, 95])
    return float(low), float(max(high - low, 1e-9))


def _normalize(values: np.ndarray, parameters: tuple[float, float]) -> np.ndarray:
    low, width = parameters
    return np.clip((values - low) / width, 0.0, 1.0)


def _threshold(scores: np.ndarray, labels: np.ndarray | None) -> float:
    if labels is None or len(np.unique(labels)) < 2:
        return float(np.percentile(scores, 99))
    candidates = np.linspace(0.05, 0.99, 95)
    return float(max(candidates, key=lambda value: f1_score(labels, scores >= value, zero_division=0)))


def _metrics(labels: np.ndarray | None, scores: np.ndarray, threshold: float) -> dict[str, float | None]:
    if labels is None or len(np.unique(labels)) < 2:
        return {"precision": None, "recall": None, "f1": None, "pr_auc": None, "roc_auc": None}
    predicted = scores >= threshold
    precision, recall, f1, _ = precision_recall_fscore_support(labels, predicted, average="binary", zero_division=0)
    return {
        "precision": float(precision), "recall": float(recall), "f1": float(f1),
        "pr_auc": float(average_precision_score(labels, scores)), "roc_auc": float(roc_auc_score(labels, scores)),
    }


def _rule_scores(features: np.ndarray) -> np.ndarray:
    columns = {name: index for index, name in enumerate(FEATURE_COLUMNS)}
    failures = features[:, columns["is_authentication_failure"]]
    frequency = features[:, columns["login_count_1h_before_event"]]
    return ((failures == 1) & (frequency >= 4)).astype(float)


def train(train_path: str | Path, validation_path: str | Path, test_path: str | Path, artifacts_dir: str | Path) -> dict[str, Any]:
    """Fit on reviewed-normal rows; calibrate only on validation rows; test once."""
    train_set = load_dataset(train_path)
    validation_set = load_dataset(validation_path)
    test_set = load_dataset(test_path)
    if not train_set.baseline.any():
        raise WazuhModelError("training requires at least one reviewed-normal baseline event")
    if train_set.labels is not None and train_set.labels[train_set.baseline].any():
        raise WazuhModelError("reviewed baseline contains labelled anomalies")
    normal = train_set.features[train_set.baseline]
    if len(normal) < 20:
        raise WazuhModelError("at least 20 reviewed-normal events are required for fixture training")

    scaler = MinMaxScaler().fit(normal)
    X_train = scaler.transform(normal)
    isolation_forest = IsolationForest(n_estimators=100, max_samples=min(256, len(X_train)), contamination="auto", random_state=42, n_jobs=1).fit(X_train)
    autoencoder = MLPRegressor(
        hidden_layer_sizes=(max(4, len(FEATURE_COLUMNS) // 2),), activation="relu", solver="adam",
        learning_rate_init=0.001, max_iter=500, early_stopping=True, validation_fraction=0.2,
        n_iter_no_change=20, random_state=42,
    ).fit(X_train, X_train)

    train_if = -isolation_forest.score_samples(X_train)
    train_ae = _reconstruction_error(autoencoder, X_train)
    if_params, ae_params = _normalization(train_if), _normalization(train_ae)

    def score(values: np.ndarray) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        transformed = scaler.transform(values)
        if_score = _normalize(-isolation_forest.score_samples(transformed), if_params)
        ae_score = _normalize(_reconstruction_error(autoencoder, transformed), ae_params)
        return if_score, ae_score, (if_score + ae_score) / 2

    validation_if, validation_ae, validation_ensemble = score(validation_set.features)
    thresholds = {
        "isolation_forest": _threshold(validation_if, validation_set.labels),
        "autoencoder": _threshold(validation_ae, validation_set.labels),
        "ensemble": _threshold(validation_ensemble, validation_set.labels),
    }
    validation_rule = _rule_scores(validation_set.features)
    validation_metrics = {
        "rule_based": _metrics(validation_set.labels, validation_rule, 0.5),
        "isolation_forest": _metrics(validation_set.labels, validation_if, thresholds["isolation_forest"]),
        "autoencoder": _metrics(validation_set.labels, validation_ae, thresholds["autoencoder"]),
        "ensemble": _metrics(validation_set.labels, validation_ensemble, thresholds["ensemble"]),
    }
    test_if, test_ae, test_ensemble = score(test_set.features)
    rule_test = _rule_scores(test_set.features)
    test_metrics = {
        "rule_based": _metrics(test_set.labels, rule_test, 0.5),
        "isolation_forest": _metrics(test_set.labels, test_if, thresholds["isolation_forest"]),
        "autoencoder": _metrics(test_set.labels, test_ae, thresholds["autoencoder"]),
        "ensemble": _metrics(test_set.labels, test_ensemble, thresholds["ensemble"]),
    }
    # Rules remain active independently. Choose only among ML candidates here;
    # this prevents an ensemble from being selected merely because it exists.
    candidates = {name: validation_metrics[name]["f1"] for name in ("isolation_forest", "autoencoder", "ensemble") if validation_metrics[name]["f1"] is not None}
    selected = max(candidates, key=candidates.get) if candidates else "ensemble"

    directory = Path(artifacts_dir)
    directory.mkdir(parents=True, exist_ok=True)
    joblib.dump(isolation_forest, directory / "isolation_forest.pkl")
    joblib.dump(autoencoder, directory / "autoencoder.pkl")
    joblib.dump({"scaler": scaler, "feature_columns": list(FEATURE_COLUMNS), "feature_baseline": X_train.mean(axis=0).tolist()}, directory / "preprocessor.pkl")
    (directory / "thresholds.json").write_text(json.dumps({"model_version": MODEL_VERSION, "selected_model": selected, "thresholds": thresholds, "normalization": {"if": if_params, "ae": ae_params}}, indent=2) + "\n", encoding="utf-8")
    metadata = {
        "model_version": MODEL_VERSION, "training_events": int(len(normal)), "validation_events": int(len(validation_set.features)),
        "test_events": int(len(test_set.features)), "selected_by_validation_f1": selected,
        "autoencoder_iterations": int(autoencoder.n_iter_), "autoencoder_converged_before_max_iterations": bool(autoencoder.n_iter_ < autoencoder.max_iter),
        "validation_metrics": validation_metrics,
        "test_metrics": test_metrics, "warning": "Synthetic fixture metrics are not live Wazuh validation.",
    }
    (directory / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    update_manifest(directory, "wazuh")
    return metadata


class WazuhInferenceEngine:
    """Load verified Wazuh artifacts and score one validated feature mapping."""

    def __init__(self, artifacts_dir: str | Path):
        directory = Path(artifacts_dir)
        verify_model_artifacts(directory, "wazuh")
        self.isolation_forest = joblib.load(directory / "isolation_forest.pkl")
        self.autoencoder = joblib.load(directory / "autoencoder.pkl")
        self.preprocessor = joblib.load(directory / "preprocessor.pkl")
        self.thresholds = json.loads((directory / "thresholds.json").read_text(encoding="utf-8"))

    def _transform(self, features: dict[str, float]) -> tuple[np.ndarray, np.ndarray]:
        if set(features) != set(FEATURE_COLUMNS):
            raise WazuhModelError("feature schema does not match model")
        raw = np.asarray([[float(features[column]) for column in FEATURE_COLUMNS]], dtype=float)
        if not np.isfinite(raw).all():
            raise WazuhModelError("features must be finite")
        values = self.preprocessor["scaler"].transform(raw)
        return raw, values

    def isolation_forest_shap(self, features: dict[str, float]) -> dict[str, Any]:
        """Calculate a local IF-only SHAP explanation for a flagged event.

        SHAP is optional because it is computationally expensive and does not
        explain the autoencoder or ensemble score.
        """
        raw, values = self._transform(features)
        try:
            import shap

            explanation = shap.TreeExplainer(self.isolation_forest)(values)
            contributions = np.asarray(explanation.values)
            if contributions.ndim > 1:
                contributions = contributions[0]
            indexes = np.argsort(np.abs(contributions))[::-1][:3]
            return {
                "status": "available", "scope": "Isolation Forest only; not the autoencoder or ensemble",
                "top_features": [
                    {"feature": FEATURE_COLUMNS[index], "shap_value": float(contributions[index]), "observed_value": float(raw[0, index])}
                    for index in indexes
                ],
            }
        except Exception as error:
            return {"status": "unavailable", "scope": "Isolation Forest only; not the autoencoder or ensemble", "reason": str(error)}

    def score(self, features: dict[str, float], include_shap: bool = False) -> dict[str, Any]:
        raw, values = self._transform(features)
        if_low, if_width = self.thresholds["normalization"]["if"]
        ae_low, ae_width = self.thresholds["normalization"]["ae"]
        if_score = float(np.clip(((-self.isolation_forest.score_samples(values)[0]) - if_low) / if_width, 0, 1))
        reconstruction = self.autoencoder.predict(values)[0]
        errors = (values[0] - reconstruction) ** 2
        ae_score = float(np.clip((errors.mean() - ae_low) / ae_width, 0, 1))
        ensemble_score = (if_score + ae_score) / 2
        selected_model = self.thresholds["selected_model"]
        selected_score = {"isolation_forest": if_score, "autoencoder": ae_score, "ensemble": ensemble_score}[selected_model]
        threshold = float(self.thresholds["thresholds"][selected_model])
        order = np.argsort(errors)[::-1][:3]
        reconstruction_features = [{"feature": FEATURE_COLUMNS[index], "squared_error": float(errors[index])} for index in order]
        result = {
            "model_version": self.thresholds["model_version"], "selected_model": selected_model, "risk_score": selected_score,
            "ensemble_score": ensemble_score, "isolation_forest_score": if_score,
            "autoencoder_score": ae_score, "decision_threshold": threshold, "is_anomaly": selected_score >= threshold,
            "explanation_method": "Selected model score; reconstruction errors explain only the autoencoder component (not SHAP)",
            "top_reconstruction_features": reconstruction_features,
            "observed_feature_values": {name: float(value) for name, value in zip(FEATURE_COLUMNS, raw[0])},
        }
        if include_shap:
            result["isolation_forest_shap"] = self.isolation_forest_shap(features)
        return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Train a Wazuh-specific model from reviewed-normal CSV data.")
    parser.add_argument("--train", required=True, type=Path)
    parser.add_argument("--validation", required=True, type=Path)
    parser.add_argument("--test", required=True, type=Path)
    parser.add_argument("--artifacts-dir", type=Path, default=Path("models/wazuh_synthetic"))
    args = parser.parse_args()
    started = time.perf_counter()
    metadata = train(args.train, args.validation, args.test, args.artifacts_dir)
    print(json.dumps(metadata, indent=2))
    print(f"Training elapsed seconds: {time.perf_counter() - started:.3f}")


if __name__ == "__main__":
    main()
