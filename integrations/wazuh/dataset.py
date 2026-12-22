"""Prepare minimal, causal feature datasets from sanitized Wazuh alert JSONL.

This module intentionally prepares data only. It does not train or load a
model: an unlabeled or unrepresentative Wazuh export must not become a trusted
baseline merely because it was parsed successfully.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterable

from .adapter import WazuhAuthAdapter
from .features import StatefulFeatureBuilder, model_feature_values
from .schema import CanonicalAuthEvent, EventValidationError


FEATURE_COLUMNS = (
    "hour",
    "is_business_hours",
    "time_since_last_login_hours",
    "login_count_1h_before_event",
    "failure_rate_24h_before_event",
    "new_device",
    "hour_deviation_from_prior_baseline",
    "cold_start",
    "late_or_out_of_order",
    "is_authentication_failure",
    "is_privileged_logon",
    "is_windows_event",
)
DATASET_COLUMNS = ("event_id", "timestamp", "authentication_result", "event_type", "baseline_candidate", "is_anomaly", *FEATURE_COLUMNS)


@dataclass(frozen=True)
class PreparationSummary:
    accepted: int
    rejected: int
    skipped: int
    duplicates: int


def _event_time(event: CanonicalAuthEvent) -> datetime:
    return datetime.fromisoformat(event.timestamp.replace("Z", "+00:00"))


def read_events(lines: Iterable[str]) -> tuple[list[CanonicalAuthEvent], PreparationSummary]:
    """Validate, deduplicate, and chronologically order supported events."""
    adapter = WazuhAuthAdapter()
    accepted: list[CanonicalAuthEvent] = []
    seen_ids: set[str] = set()
    rejected = skipped = duplicates = 0
    for line in lines:
        if not line.strip():
            continue
        try:
            event = adapter.parse_line(line)
        except EventValidationError:
            rejected += 1
            continue
        if event is None:
            skipped += 1
            continue
        if event.event_id in seen_ids:
            duplicates += 1
            continue
        seen_ids.add(event.event_id)
        accepted.append(event)
    accepted.sort(key=lambda event: (event.timestamp, event.event_id))
    return accepted, PreparationSummary(len(accepted), rejected, skipped, duplicates)


def build_rows(
    events: Iterable[CanonicalAuthEvent], known_normal_ids: set[str] | None = None, labels: dict[str, int] | None = None
) -> list[dict[str, str | float | int]]:
    """Create minimal model rows using only observed values and derived features."""
    features = StatefulFeatureBuilder()
    known_normal_ids = known_normal_ids or set()
    labels = labels or {}
    rows: list[dict[str, str | float | int]] = []
    for event in events:
        values = model_feature_values(event, features.transform(event))
        row: dict[str, str | float | int] = {
            "event_id": event.event_id,
            "timestamp": event.timestamp,
            "authentication_result": event.authentication_result,
            "event_type": event.event_type,
            # Empty means unknown; only an external, reviewed allow-list marks normal.
            "baseline_candidate": int(event.event_id in known_normal_ids),
            # Labels are optional and permitted only for clearly marked fixtures.
            "is_anomaly": labels.get(event.original_event_reference, ""),
        }
        row.update({column: values[column] for column in FEATURE_COLUMNS})
        rows.append(row)
    return rows


def write_csv(rows: Iterable[dict[str, str | float | int]], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=DATASET_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)


def split_rows_by_time(
    rows: list[dict[str, str | float | int]], train_fraction: float = 0.6, validation_fraction: float = 0.2
) -> tuple[list[dict[str, str | float | int]], list[dict[str, str | float | int]], list[dict[str, str | float | int]]]:
    """Split sorted rows chronologically without splitting equal timestamps.

    Features are computed before splitting so validation/test events retain only
    earlier context, exactly as they would when a service continues from a
    trained baseline. This function never shuffles data.
    """
    if not 0 < train_fraction < 1 or not 0 < validation_fraction < 1 or train_fraction + validation_fraction >= 1:
        raise ValueError("fractions must be positive and leave a test partition")
    if len(rows) < 3:
        raise ValueError("at least three events are required for train, validation, and test partitions")
    timestamps = [str(row["timestamp"]) for row in rows]
    if timestamps != sorted(timestamps):
        raise ValueError("rows must be ordered by timestamp")
    boundaries = [index for index in range(1, len(rows)) if timestamps[index - 1] != timestamps[index]]
    if len(boundaries) < 2:
        raise ValueError("at least three distinct timestamps are required")
    train_target = math.floor(len(rows) * train_fraction)
    train_end = min(boundaries[:-1], key=lambda index: abs(index - train_target))
    validation_target = math.floor(len(rows) * (train_fraction + validation_fraction))
    valid_boundaries = [index for index in boundaries if index > train_end]
    validation_end = min(valid_boundaries, key=lambda index: abs(index - validation_target))
    if validation_end == len(rows):
        raise ValueError("test partition would be empty")
    return rows[:train_end], rows[train_end:validation_end], rows[validation_end:]


def write_time_splits(rows: list[dict[str, str | float | int]], directory: Path) -> tuple[int, int, int]:
    """Write reproducible train/validation/test CSV files and return their sizes."""
    train, validation, test = split_rows_by_time(rows)
    directory.mkdir(parents=True, exist_ok=True)
    write_csv(train, directory / "train.csv")
    write_csv(validation, directory / "validation.csv")
    write_csv(test, directory / "test.csv")
    return len(train), len(validation), len(test)


def load_known_normal_ids(path: Path | None) -> set[str]:
    if path is None:
        return set()
    return {line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()}


def load_labels(path: Path | None) -> dict[str, int]:
    """Load fixture-only labels keyed by the original Wazuh event reference."""
    if path is None:
        return {}
    with path.open(newline="", encoding="utf-8") as source:
        reader = csv.DictReader(source)
        if reader.fieldnames != ["event_reference", "is_anomaly"]:
            raise ValueError("labels must contain event_reference,is_anomaly columns")
        labels: dict[str, int] = {}
        for row in reader:
            value = row["is_anomaly"]
            if value not in {"0", "1"}:
                raise ValueError("is_anomaly labels must be 0 or 1")
            labels[row["event_reference"]] = int(value)
    return labels


def main() -> None:
    parser = argparse.ArgumentParser(description="Prepare a minimal Wazuh feature dataset; does not train models.")
    parser.add_argument("input", type=Path, help="Sanitized Wazuh alert JSONL")
    parser.add_argument("--output", type=Path, required=True, help="CSV output path")
    parser.add_argument("--known-normal-event-ids", type=Path, help="Reviewed event IDs allowed as baseline candidates")
    parser.add_argument("--labels", type=Path, help="Clearly labelled synthetic-fixture CSV; never use for unlabelled live telemetry")
    parser.add_argument("--split-dir", type=Path, help="Write chronological train/validation/test CSV splits")
    args = parser.parse_args()

    events, summary = read_events(args.input.read_text(encoding="utf-8").splitlines())
    rows = build_rows(events, load_known_normal_ids(args.known_normal_event_ids), load_labels(args.labels))
    write_csv(rows, args.output)
    split_summary = ""
    if args.split_dir:
        train, validation, test = write_time_splits(rows, args.split_dir)
        split_summary = f" Temporal split: train={train}, validation={validation}, test={test}."
    print(
        f"Prepared {summary.accepted} events; rejected {summary.rejected}, "
        f"skipped {summary.skipped}, deduplicated {summary.duplicates}. "
        f"Baseline candidates: {sum(int(row['baseline_candidate']) for row in rows)}.{split_summary}"
    )


if __name__ == "__main__":
    main()
