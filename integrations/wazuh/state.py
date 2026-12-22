"""Bounded, atomic local state for replay and live Wazuh collection."""

from __future__ import annotations

import json
import os
from collections import OrderedDict
from pathlib import Path


class StateError(RuntimeError):
    """Raised when durable state cannot be safely read or written."""


def _atomic_json_write(path: Path, document: object) -> None:
    """Durably replace a small local state file before advancing collection."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("w", encoding="utf-8", newline="\n") as output:
        json.dump(document, output, sort_keys=True, separators=(",", ":"))
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, path)


class PersistentDeduplicator:
    """Persist a bounded insertion-ordered set of processed event IDs."""

    def __init__(self, path: str | Path, capacity: int = 10_000) -> None:
        if capacity < 1:
            raise ValueError("capacity must be positive")
        self.path = Path(path)
        self.capacity = capacity
        self._ids: OrderedDict[str, None] = OrderedDict()
        self._dirty = False
        if self.path.exists():
            self._load()

    def _load(self) -> None:
        try:
            document = json.loads(self.path.read_text(encoding="utf-8"))
            ids = document["event_ids"]
            if not isinstance(ids, list) or not all(isinstance(value, str) for value in ids):
                raise ValueError("invalid event IDs")
        except (OSError, ValueError, json.JSONDecodeError, KeyError) as error:
            raise StateError(f"invalid replay state: {self.path}") from error
        for event_id in ids[-self.capacity:]:
            self._ids[event_id] = None

    def contains(self, event_id: str) -> bool:
        return event_id in self._ids

    def add(self, event_id: str) -> None:
        self._ids[event_id] = None
        self._ids.move_to_end(event_id)
        while len(self._ids) > self.capacity:
            self._ids.popitem(last=False)
        self._dirty = True

    def flush(self) -> None:
        if not self._dirty:
            return
        _atomic_json_write(self.path, {"event_ids": list(self._ids)})
        self._dirty = False


class LiveCollectionState:
    """Atomic live checkpoint and one recoverable minimal event transaction."""

    VERSION = 2

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def load(self) -> dict[str, object]:
        if not self.path.exists():
            return {"version": self.VERSION, "checkpoint": None, "stats": {}, "inflight": None}
        try:
            value = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(value, dict) or value.get("version") not in {1, self.VERSION}:
                raise ValueError("invalid version")
            if value.get("checkpoint") is not None and not isinstance(value["checkpoint"], dict):
                raise ValueError("invalid checkpoint")
            if not isinstance(value.get("stats", {}), dict):
                raise ValueError("invalid stats")
            # Version 1 had no transaction journal. Keep its checkpoint and
            # stats intact so existing ignored live state remains usable.
            return {"version": self.VERSION, "checkpoint": value.get("checkpoint"), "stats": value.get("stats", {}), "inflight": value.get("inflight")}
        except (OSError, ValueError, json.JSONDecodeError) as error:
            raise StateError(f"invalid live collection state: {self.path}") from error

    def _write(self, checkpoint: dict[str, object] | None, stats: dict[str, object], inflight: dict[str, object] | None) -> None:
        document = {"version": self.VERSION, "checkpoint": checkpoint, "stats": stats, "inflight": inflight}
        _atomic_json_write(self.path, document)

    def save(self, checkpoint: dict[str, object] | None, stats: dict[str, object]) -> None:
        current = self.load()
        self._write(checkpoint, stats, current.get("inflight") if isinstance(current.get("inflight"), dict) else None)

    def begin_event(self, transaction: dict[str, object]) -> None:
        current = self.load()
        if current.get("inflight") is not None:
            raise StateError("an uncommitted live event must be recovered before collection")
        self._write(current.get("checkpoint"), current.get("stats", {}), transaction)

    def clear_inflight(self) -> None:
        current = self.load()
        self._write(current.get("checkpoint"), current.get("stats", {}), None)
