"""Generate deterministic, clearly synthetic Wazuh authentication telemetry.

This is a local test fixture, not an imitation of collected endpoint evidence.
It creates reviewed baseline IDs and separate labels so the ML pipeline can be
validated without claiming genuine Wazuh performance.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path


def _canonical_id(reference: str) -> str:
    return hashlib.sha256(reference.encode("utf-8")).hexdigest()[:32]


def _event(reference: str, timestamp: datetime, user: str, agent_id: str, source_ip: str, success: bool) -> dict[str, object]:
    description = "sshd: Accepted password" if success else "sshd: authentication failed"
    return {
        "timestamp": timestamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        "id": reference,
        "rule": {"id": "5715" if success else "5710", "description": description, "groups": ["sshd", "authentication"]},
        "agent": {"id": agent_id, "name": f"lab-linux-{agent_id}"},
        "data": {"srcip": source_ip, "srcuser": user, "program_name": "sshd"},
    }


def generate(output_dir: Path) -> tuple[Path, Path, Path]:
    """Create 240 reviewed-normal train events and 160 labelled eval events."""
    output_dir.mkdir(parents=True, exist_ok=True)
    events_path = output_dir / "wazuh_synthetic_lab.jsonl"
    labels_path = output_dir / "wazuh_synthetic_labels.csv"
    normal_ids_path = output_dir / "wazuh_synthetic_reviewed_normal_ids.txt"
    users = (("alice", "001", "198.51.100.10"), ("bob", "002", "198.51.100.11"), ("carol", "003", "198.51.100.12"))
    start = datetime(2026, 1, 5, 8, tzinfo=timezone.utc)
    events: list[dict[str, object]] = []
    labels: list[tuple[str, int]] = []
    reviewed_ids: list[str] = []

    # Ten daily batches of 40. Days 1-6 are reviewed normal training data.
    for day in range(10):
        for index in range(40):
            user, agent_id, source_ip = users[index % len(users)]
            reference = f"lab-{day:02d}-{index:02d}"
            timestamp = start + timedelta(days=day, minutes=index * 12)
            is_anomaly = day >= 6 and index < 5
            if is_anomaly:
                # Isolated, authorised test anomaly: off-hours + a new agent/IP.
                timestamp = start + timedelta(days=day, hours=-6, minutes=index * 3)
                agent_id = "099"
                source_ip = "203.0.113.99"
                success = index % 2 == 0
            else:
                # A small number of legitimate failures remain part of normal behavior.
                success = index % 17 != 0
            events.append(_event(reference, timestamp, user, agent_id, source_ip, success))
            labels.append((reference, int(is_anomaly)))
            if day < 6:
                reviewed_ids.append(_canonical_id(reference))

    events.sort(key=lambda value: (str(value["timestamp"]), str(value["id"])))
    with events_path.open("w", encoding="utf-8") as target:
        for event in events:
            target.write(json.dumps(event, sort_keys=True) + "\n")
    with labels_path.open("w", newline="", encoding="utf-8") as target:
        writer = csv.writer(target)
        writer.writerow(["event_reference", "is_anomaly"])
        writer.writerows(labels)
    normal_ids_path.write_text("\n".join(reviewed_ids) + "\n", encoding="utf-8")
    return events_path, labels_path, normal_ids_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a labelled synthetic Wazuh lab fixture.")
    parser.add_argument("--output-dir", type=Path, default=Path("data/wazuh_synthetic_lab"))
    args = parser.parse_args()
    events, labels, normal = generate(args.output_dir)
    print(f"Generated synthetic fixture: {events}")
    print(f"Generated fixture labels: {labels}")
    print(f"Generated reviewed-normal IDs: {normal}")


if __name__ == "__main__":
    main()
