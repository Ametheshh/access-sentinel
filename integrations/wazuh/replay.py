"""Replay sanitized Wazuh alerts into canonical events and JSONL alerts."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from .adapter import WazuhAuthAdapter
from .detections import AuthenticationDetections
from .features import StatefulFeatureBuilder, model_feature_values
from .ml import WazuhInferenceEngine
from .schema import EventValidationError
from .state import PersistentDeduplicator

MAX_INPUT_LINE_CHARS = 1_000_000

def replay(
    input_path: Path, output_path: Path, model_artifacts: Path | None = None, state_path: Path | None = None, include_shap: bool = False
) -> tuple[int, int]:
    adapter, features, detections = WazuhAuthAdapter(), StatefulFeatureBuilder(), AuthenticationDetections()
    model = WazuhInferenceEngine(model_artifacts) if model_artifacts else None
    deduplicator = PersistentDeduplicator(state_path) if state_path else None
    processed = alerts = 0
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with input_path.open(encoding="utf-8") as source, output_path.open("w", encoding="utf-8") as target:
        for line_number, line in enumerate(source, 1):
            if not line.strip():
                continue
            if len(line) > MAX_INPUT_LINE_CHARS:
                target.write(json.dumps({"integration": "access-sentinel", "status": "rejected", "line": line_number, "reason": "input line exceeds limit"}) + "\n")
                continue
            try:
                event = adapter.parse_line(line)
            except EventValidationError as error:
                target.write(json.dumps({"integration": "access-sentinel", "status": "rejected", "line": line_number, "reason": str(error)}) + "\n")
                continue
            if event is None:
                continue
            if deduplicator and deduplicator.contains(event.event_id):
                continue
            processed += 1
            feature_values = model_feature_values(event, features.transform(event))
            for finding in detections.evaluate(event):
                alert_id = hashlib.sha256(
                    f"{event.event_id}:{finding['name']}".encode("utf-8")
                ).hexdigest()[:24]
                record = {
                    "integration": "access-sentinel", "alert_type": "rule",
                    "status": "alert",
                    "alert_id": alert_id,
                    "timestamp": event.timestamp,
                    "original_event_reference": event.original_event_reference,
                    "user": event.user_id,
                    "host": event.hostname,
                    "source_ip": event.source_ip,
                    "severity": "high" if finding["name"] in {"password_spraying", "brute_force"} else "medium",
                    "detection_name": finding["name"],
                    "detection_reason": finding["evidence"],
                    "mitre_techniques": [finding["mitre"]] if finding["mitre"] else [],
                    "model_version": "rules-only-wazuh-v1",
                    "decision_threshold": "rule-based",
                    "anomaly_score": None,
                    "data_quality": event.field_states,
                    "features": feature_values,
                    "recommended_investigation": "Verify the raw Wazuh event references, source IP ownership, and any successful logons after the failures.",
                }
                target.write(json.dumps(record, sort_keys=True) + "\n")
                alerts += 1
            if model:
                model_result = model.score(feature_values)
                if model_result["is_anomaly"]:
                    if include_shap:
                        model_result["isolation_forest_shap"] = model.isolation_forest_shap(feature_values)
                    alert_id = hashlib.sha256(f"{event.event_id}:ml_anomaly:{model_result['model_version']}".encode("utf-8")).hexdigest()[:24]
                    record = {
                        "integration": "access-sentinel", "status": "alert", "alert_type": "ml",
                        "alert_id": alert_id, "timestamp": event.timestamp,
                        "original_event_reference": event.original_event_reference, "user": event.user_id,
                        "host": event.hostname, "source_ip": event.source_ip, "severity": "medium",
                        "detection_name": "ml_anomaly", "detection_reason": "Wazuh-profile ensemble score exceeded its validation-selected threshold.",
                        "mitre_techniques": [], "data_quality": event.field_states, "features": feature_values,
                        "model": model_result, "recommended_investigation": "Validate raw event context and history. Anomaly scores are not compromise probabilities or ATT&CK proof.",
                    }
                    target.write(json.dumps(record, sort_keys=True) + "\n")
                    alerts += 1
            if deduplicator:
                deduplicator.add(event.event_id)
                if processed % 100 == 0:
                    deduplicator.flush()
    if deduplicator:
        deduplicator.flush()
    return processed, alerts


def main() -> None:
    parser = argparse.ArgumentParser(description="Replay sanitized Wazuh JSON alerts")
    parser.add_argument("input", type=Path)
    parser.add_argument("--output", type=Path, default=Path("data/access_sentinel_replay.jsonl"))
    parser.add_argument("--model-artifacts", type=Path, help="Verified Wazuh-profile artifacts; optional")
    parser.add_argument("--state-file", type=Path, help="Bounded durable duplicate state; optional")
    parser.add_argument("--include-shap", action="store_true", help="Compute expensive Isolation Forest-only SHAP values for flagged ML alerts")
    args = parser.parse_args()
    processed, alerts = replay(args.input, args.output, args.model_artifacts, args.state_file, args.include_shap)
    print(f"Processed {processed} authentication events; generated {alerts} evidence-based detections.")


if __name__ == "__main__":
    main()
