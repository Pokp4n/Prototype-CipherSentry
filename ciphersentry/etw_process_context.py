"""Bounded, read-only process context for ETW-reported candidate PIDs (M5).

Four different claims must never be merged (docs/ETW_EVIDENCE_INTEGRITY.md):

1. an ETW event header reported a PID;
2. a process with that PID existed when CipherSentry looked;
3. that process's metadata was stable during the snapshot;
4. that process performed the file operation.

This module can support claims 2 and 3 only. It never enumerates processes,
never reads command lines, never sets a verified writer, and never authorizes
containment. A snapshot is taken after the event, so the process seen may be a
later process that reused the PID: if it was created after the event it cannot
be the event's process, and otherwise event-time identity is still unproven.
"""
from __future__ import annotations

import math
import ntpath
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Callable

from .attribution import collect_process_context

MAX_TEXT = 260
MAX_EXECUTABLE = 1024
# A process created later than the event (beyond clock rounding between the
# ETW timestamp and the process creation time) cannot be the event's process.
CREATION_TOLERANCE_SECONDS = 0.1
CONTEXT_KEYS = frozenset({
    "pid", "name", "executable", "parent_pid", "create_time", "status",
    "metadata_identity_stable", "pid_relation_to_event", "snapshot_delay_ms",
    "event_time_identity", "missing",
})
CONTEXT_STATUSES = frozenset({
    "available", "partial", "unavailable", "identity_changed", "not_collected",
    "not_collected_cache_full",
})
PID_RELATIONS = frozenset({"created_before_event", "created_after_event", "unknown"})


def _redact_home(path: str | None) -> str | None:
    """Replace the current user's profile prefix so exports do not name the account."""
    if not isinstance(path, str) or not path:
        return None
    try:
        home = str(Path.home())
    except (RuntimeError, OSError):
        return path[:MAX_EXECUTABLE]
    normalized = ntpath.normcase(path)
    prefix = ntpath.normcase(home)
    if prefix and (normalized == prefix or normalized.startswith(prefix.rstrip("\\/") + "\\")):
        path = "%USERPROFILE%" + path[len(home):]
    return path[:MAX_EXECUTABLE]


def _text(value, limit: int = MAX_TEXT) -> str | None:
    return value[:limit] if isinstance(value, str) and value else None


def relation_to_event(create_time: float | None, event_time: datetime | None) -> str:
    if create_time is None or event_time is None:
        return "unknown"
    if create_time > event_time.timestamp() + CREATION_TOLERANCE_SECONDS:
        return "created_after_event"
    return "created_before_event"


class CandidateProcessContextCache:
    """Per-monitoring-session cache: at most one psutil snapshot per PID.

    ``prefetch`` is meant for the ETW reader thread (close to event time and
    off the GUI thread). ``describe`` never queries psutil unless ``collect``
    is true, so it is safe to call from the Qt thread.
    """

    def __init__(self, *, max_entries: int = 256,
                 collector: Callable[..., dict] = collect_process_context,
                 clock: Callable[[], float] = time.time):
        if type(max_entries) is not int or not 1 <= max_entries <= 4096:
            raise ValueError("max_entries must be between 1 and 4096")
        self.max_entries = max_entries
        self._collector = collector
        self._clock = clock
        self._entries: dict[int, dict] = {}
        self._lock = threading.Lock()
        self.snapshots_taken = 0
        self.cache_full_skips = 0

    @property
    def size(self) -> int:
        with self._lock:
            return len(self._entries)

    def prefetch(self, pid: int, event_time: datetime) -> None:
        """Take one bounded snapshot for a non-system PID (no-op if cached)."""
        if type(pid) is not int or pid <= 4 or not isinstance(event_time, datetime):
            return
        with self._lock:
            if pid in self._entries:
                return
            if len(self._entries) >= self.max_entries:
                self.cache_full_skips += 1
                return
            self._entries[pid] = {"_pending": True}
        try:
            raw = self._collector(pid, include_command_line=False)
        except Exception as exc:  # psutil/platform failure: record, never guess.
            raw = {"pid": pid, "status": "unavailable", "missing": [], "errors": [type(exc).__name__]}
        collected_at = raw.get("collected_at") if isinstance(raw, dict) else None
        if isinstance(collected_at, bool) or not isinstance(collected_at, (int, float)) or not math.isfinite(collected_at):
            collected_at = self._clock()
        entry = self._sanitize(pid, raw if isinstance(raw, dict) else {}, collected_at, event_time)
        with self._lock:
            self._entries[pid] = entry
            self.snapshots_taken += 1

    @staticmethod
    def _sanitize(pid: int, raw: dict, collected_at: float, event_time: datetime) -> dict:
        create_time = raw.get("create_time")
        if isinstance(create_time, bool) or not isinstance(create_time, (int, float)) or not math.isfinite(create_time):
            create_time = None
        parent = raw.get("parent_pid")
        status = raw.get("status") if raw.get("status") in CONTEXT_STATUSES else "unavailable"
        missing = [m for m in raw.get("missing", []) if isinstance(m, str)][:8]
        return {
            "pid": pid,
            "name": _text(raw.get("name")),
            "executable": _redact_home(raw.get("executable")),
            "parent_pid": parent if type(parent) is int and parent >= 0 else None,
            "create_time": create_time,
            "status": status,
            # attribution.py's identity check: metadata was stable DURING the
            # snapshot. It is not event-time identity and not file attribution.
            "metadata_identity_stable": raw.get("identity_verified") is True,
            "_collected_at": collected_at,
            "_first_event_time": event_time,
            "missing": missing,
        }

    def describe(self, pid: int, event_time: datetime | None) -> dict:
        """Return the public, bounded context for one candidate PID."""
        with self._lock:
            entry = self._entries.get(pid)
        if entry is None or entry.get("_pending"):
            status = "not_collected_cache_full" if entry is None and self.cache_full_skips else "not_collected"
            return {"pid": pid, "name": None, "executable": None, "parent_pid": None,
                    "create_time": None, "status": status, "metadata_identity_stable": False,
                    "pid_relation_to_event": "unknown", "snapshot_delay_ms": None,
                    "event_time_identity": "not_established", "missing": []}
        reference = event_time or entry["_first_event_time"]
        delay = (entry["_collected_at"] - reference.timestamp()) * 1000.0
        return {
            "pid": pid,
            "name": entry["name"],
            "executable": entry["executable"],
            "parent_pid": entry["parent_pid"],
            "create_time": entry["create_time"],
            "status": entry["status"],
            "metadata_identity_stable": entry["metadata_identity_stable"],
            "pid_relation_to_event": relation_to_event(entry["create_time"], reference),
            "snapshot_delay_ms": round(delay, 3) if math.isfinite(delay) else None,
            # Never upgraded: a later snapshot cannot prove who held the PID then.
            "event_time_identity": "not_established",
            "missing": list(entry["missing"]),
        }


def validate_context(value, allowed_pids: tuple[int, ...]) -> dict:
    """Strictly check one context dict before it enters the audit trail."""
    if not isinstance(value, dict) or set(value) != CONTEXT_KEYS:
        raise ValueError("process context has missing or unexpected fields")
    pid = value["pid"]
    if type(pid) is not int or pid not in allowed_pids:
        raise ValueError("process context PID is not an unverified candidate PID")
    if value["status"] not in CONTEXT_STATUSES or value["pid_relation_to_event"] not in PID_RELATIONS:
        raise ValueError("invalid process context status")
    if value["event_time_identity"] != "not_established":
        raise ValueError("event-time process identity cannot be claimed")
    if type(value["metadata_identity_stable"]) is not bool:
        raise ValueError("metadata_identity_stable must be boolean")
    for key, limit in (("name", MAX_TEXT), ("executable", MAX_EXECUTABLE)):
        if value[key] is not None and (not isinstance(value[key], str) or len(value[key]) > limit):
            raise ValueError(f"invalid {key}")
    if value["parent_pid"] is not None and (type(value["parent_pid"]) is not int or value["parent_pid"] < 0):
        raise ValueError("invalid parent_pid")
    for key in ("create_time", "snapshot_delay_ms"):
        item = value[key]
        if item is not None and (isinstance(item, bool) or not isinstance(item, (int, float)) or not math.isfinite(item)):
            raise ValueError(f"invalid {key}")
    if (not isinstance(value["missing"], list) or len(value["missing"]) > 8
            or any(not isinstance(m, str) or len(m) > 64 for m in value["missing"])):
        raise ValueError("invalid missing list")
    return dict(value)
