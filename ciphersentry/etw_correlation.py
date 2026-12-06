"""Bounded, read-only correlation of ETW writes with watchdog events.

Matches ETW event time and a normalized Windows path to a folder notification.
The result is observational evidence ONLY: matching a PID never verifies the
original writer, and this module cannot authorize process containment.

This is a prototype research aid. Path equality is lexical, not a proof of
underlying file identity (reparse points, renames, and races remain possible).
FileKey is never used as file identity here: the collector's prior-mapping
flag is carried through as a description of how its filename was available.

M5 additions (docs/ETW_EVIDENCE_INTEGRITY.md):

* every retained write gets a session-local reference (the collector sequence
  number when the stream is framed);
* a write that was already associated with an earlier folder notification is
  reported as *shared* instead of being silently deduplicated or recounted;
* writes removed by the capacity limit (not by normal age expiry) are counted
  separately, because they can make later correlations incomplete.
"""
from __future__ import annotations

import math
import ntpath
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime
from typing import Callable

from .engine import FileEvent
from .etw_evidence import EtwWriteEvidence, is_within_root

MAX_REFS_REPORTED = 64
ATTRIBUTION_STATUSES = frozenset({
    "single_unverified_pid", "multiple_unverified_pids", "no_usable_pid", "no_write_evidence",
})


@dataclass(frozen=True)
class FolderWriteCorrelation:
    """Non-authoritative evidence associated with one watchdog notification."""

    path: str
    operation: str
    matched_write_count: int
    unverified_event_pids: tuple[int, ...]
    system_pid4_writes: int
    reader_prior_key_candidates: int
    status: str
    # M5 evidence detail (defaults keep older constructions valid).
    etw_refs: tuple[int, ...] = ()
    etw_refs_truncated: bool = False
    shared_write_count: int = 0
    unknown_pid_writes: int = 0
    candidate_process_context: tuple[dict, ...] = ()
    # No code in this experimental bridge is allowed to verify a writer or
    # to turn a match into a process-control authorization.
    verified_writer_pid: None = None
    containment_authorized: bool = False


class RecentEtwEvidence:
    """A bounded, in-memory set of named Write events under a monitored root.

    ``add`` is called by the receiver on valid, already-parsed ETW writes.
    ``correlate`` is called after the watchdog notification is available.
    Both may be called on one thread; add external synchronization if used on
    multiple threads. Do not send ETW records directly to RiskEngine.ingest.
    """

    def __init__(self, root: str, *, max_events: int = 4096,
                 retention_seconds: float = 10.0,
                 match_window_seconds: float = 2.0):
        if not isinstance(root, str) or not ntpath.isabs(root):
            raise ValueError("Root must be an absolute Windows path")
        if type(max_events) is not int or not 1 <= max_events <= 100_000:
            raise ValueError("max_events must be between 1 and 100000")
        for value, name, minimum, maximum in (
            (retention_seconds, "retention_seconds", 1.0, 120.0),
            (match_window_seconds, "match_window_seconds", 0.01, 10.0),
        ):
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not minimum <= value <= maximum:
                raise ValueError(f"{name} out of range")
        self.root = ntpath.normcase(ntpath.normpath(root))
        self.max_events = max_events
        self.retention_seconds = float(retention_seconds)
        self.match_window_seconds = float(match_window_seconds)
        self._recent: deque[tuple[float, str, EtwWriteEvidence, int]] = deque()
        self._associations: dict[int, int] = {}
        self._next_local_ref = 0
        self.evicted = 0            # all removals (age expiry + capacity)
        self.capacity_evicted = 0   # removals forced by max_events only
        self.out_of_scope = 0

    @property
    def stored_records(self) -> int:
        return len(self._recent)

    def _drop_oldest(self) -> None:
        _, _, _, ref = self._recent.popleft()
        self._associations.pop(ref, None)
        self.evicted += 1

    def _prune(self, received_at: float) -> None:
        cutoff = received_at - self.retention_seconds
        while self._recent and self._recent[0][0] < cutoff:
            self._drop_oldest()

    def _ref_for(self, event: EtwWriteEvidence) -> int:
        if event.seq is not None:
            return event.seq
        self._next_local_ref += 1
        return self._next_local_ref

    def add(self, event: EtwWriteEvidence, *, received_at: float | None = None) -> bool:
        """Retain an in-scope named Write; never try to infer missing filenames."""
        if not isinstance(event, EtwWriteEvidence):
            raise TypeError("Expected parsed EtwWriteEvidence")
        now = time.monotonic() if received_at is None else float(received_at)
        if not math.isfinite(now):
            raise ValueError("received_at must be finite")
        self._prune(now)
        if not is_within_root(event.filename, self.root):
            self.out_of_scope += 1
            return False
        path = ntpath.normcase(ntpath.normpath(event.filename))
        while len(self._recent) >= self.max_events:
            self._drop_oldest()
            self.capacity_evicted += 1
        self._recent.append((now, path, event, self._ref_for(event)))
        return True

    def correlate(self, folder_event: FileEvent, *, received_at: float | None = None,
                  process_context: Callable[[int, datetime], dict] | None = None) -> FolderWriteCorrelation:
        """Return candidate evidence, never verified writer identity.

        The watcher timestamp is notification time, not necessarily exact write
        time; the fixed window is a *candidate* filter, not an attribution proof.
        A deleted/moved notification is not matched to a Write operation.
        ``process_context`` (optional) describes each unverified candidate PID
        from an existing bounded snapshot; it must not query arbitrary processes.
        """
        if not isinstance(folder_event, FileEvent) or folder_event.source != "folder":
            raise ValueError("Expected a genuine folder-source FileEvent")
        if isinstance(folder_event.timestamp, bool) or not isinstance(folder_event.timestamp, (int, float)) or not math.isfinite(folder_event.timestamp):
            raise ValueError("Folder timestamp must be finite")
        now = time.monotonic() if received_at is None else float(received_at)
        if not math.isfinite(now):
            raise ValueError("received_at must be finite")
        self._prune(now)
        result = dict(path=folder_event.path, operation=folder_event.operation,
                      matched_write_count=0, unverified_event_pids=(),
                      system_pid4_writes=0, reader_prior_key_candidates=0,
                      status="no_write_evidence")
        if (folder_event.operation not in {"created", "modified"}
                or not is_within_root(folder_event.path, self.root)):
            return FolderWriteCorrelation(**result)
        normalized = ntpath.normcase(ntpath.normpath(folder_event.path))
        matches = [(ref, etw) for _, path, etw, ref in self._recent
                   if path == normalized and
                   abs(etw.event_time_utc.timestamp() - folder_event.timestamp)
                   <= self.match_window_seconds]
        if not matches:
            return FolderWriteCorrelation(**result)
        events = [etw for _, etw in matches]
        refs = [ref for ref, _ in matches]
        shared = sum(1 for ref in refs if self._associations.get(ref, 0) > 0)
        for ref in refs:
            self._associations[ref] = self._associations.get(ref, 0) + 1
        pids = tuple(sorted({e.reported_pid for e in events if e.reported_pid > 4}))
        contexts: tuple[dict, ...] = ()
        if process_context is not None:
            first_seen = {}
            for e in events:
                if e.reported_pid > 4 and (e.reported_pid not in first_seen
                                           or e.event_time_utc < first_seen[e.reported_pid]):
                    first_seen[e.reported_pid] = e.event_time_utc
            contexts = tuple(process_context(pid, first_seen[pid]) for pid in pids)
        result.update(
            matched_write_count=len(events),
            unverified_event_pids=pids,
            system_pid4_writes=sum(e.reported_pid == 4 for e in events),
            reader_prior_key_candidates=sum(e.reader_prior_key_candidate for e in events),
            status=("multiple_unverified_pids" if len(pids) > 1
                    else "single_unverified_pid" if pids else "no_usable_pid"),
            etw_refs=tuple(refs[:MAX_REFS_REPORTED]),
            etw_refs_truncated=len(refs) > MAX_REFS_REPORTED,
            shared_write_count=shared,
            # PIDs -1..3 (idle/unknown); PID 4 (System) is counted separately above.
            unknown_pid_writes=sum(e.reported_pid < 4 for e in events),
            candidate_process_context=contexts,
        )
        return FolderWriteCorrelation(**result)
