"""Read-only live ETW + watchdog candidate-correlation probe.

Usage (Windows, from project root, with the C# streamer on stdin):
    dotnet <LiveEtwStreamer.dll> --root <approved-root> | python -u -m ciphersentry.etw_watchdog_probe --root <approved-root>

This is an *observability experiment*, NOT trusted process attribution,
not an input to RiskEngine, and never a process-control authorization.
The ETW event-header PID and lexical path/time matches remain unverified.

Target modes (M5):
* ``scope`` (default): every created/modified notification and every named
  ETW write for a file inside the single approved monitoring root.
* ``two_writer_fixture``: the original Stage 5.5F filter, limited to
  ``writer-run-*\\etw-writer-test.txt``, kept for the Two-Writer experiment.
Paths outside the approved root are never retained or reported (counted only).
"""
from __future__ import annotations

import argparse
import ntpath
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, TextIO

from .engine import FileEvent
from .etw_correlation import FolderWriteCorrelation, RecentEtwEvidence
from .etw_evidence import EtwWriteEvidence, is_within_root
from .etw_process_context import CandidateProcessContextCache
from .etw_stream import EtwStreamSession, SessionEnd, SessionStart, iter_bounded_lines

TARGET_MODES = frozenset({"scope", "two_writer_fixture"})
MAX_PID_DIAGNOSTICS = 256
MAX_DELAY_SAMPLES = 2048


@dataclass(frozen=True)
class CandidateMatch:
    """One folder notification with its ETW candidate evidence; NEVER PID verification.

    ``monitor_session`` binds the evidence to the Controller monitoring session
    that produced the folder notification; the Controller rejects any other.
    """

    path: str
    operation: str
    evidence: FolderWriteCorrelation
    monitor_session: int | None = None
    etw_session_id: str | None = None
    provenance: str = "unspecified"
    folder_ref: int | None = None
    folder_timestamp: float | None = None
    stream_state: str | None = None
    known_gaps: tuple[str, ...] = ()
    kernel_loss_status: str = "unknown"


@dataclass
class _Pending:
    queued_at: float
    event: FileEvent
    ref: int
    capacity_evicted_at_queue: int


class EtwWatchdogProbe:
    """Join notification and ETW observations in either arrival order.

    Supports callbacks from the FolderMonitor worker and stdin on another
    thread. Pending folder events are retained briefly to allow ETW buffering.
    All retained state is bounded; evictions are counted, never silent.
    """

    def __init__(self, root: str, *, on_match: Callable[[CandidateMatch], None] | None = None,
                 max_pending: int = 1024, pending_seconds: float = 3.5,
                 target: str = "scope", monitor_session: int | None = None,
                 stream: EtwStreamSession | None = None,
                 context_cache: CandidateProcessContextCache | None = None,
                 report_unmatched: bool = False, max_events: int = 4096):
        if not isinstance(root, str) or not ntpath.isabs(root):
            raise ValueError("root must be an absolute Windows path")
        if type(max_pending) is not int or not 1 <= max_pending <= 100_000:
            raise ValueError("invalid max_pending")
        if isinstance(pending_seconds, bool) or not isinstance(pending_seconds, (int, float)) or not 1 <= pending_seconds <= 10:
            raise ValueError("invalid pending_seconds")
        if target not in TARGET_MODES:
            raise ValueError("invalid target mode")
        if monitor_session is not None and (type(monitor_session) is not int or monitor_session < 1):
            raise ValueError("monitor_session must be a positive integer")
        self.root = ntpath.normcase(ntpath.normpath(root))
        self.target = target
        self.monitor_session = monitor_session
        self.stream = stream
        self.context_cache = context_cache
        self.report_unmatched = bool(report_unmatched)
        # Matching and retention windows are unchanged from Stage 5.5F.
        self._recent = RecentEtwEvidence(root, max_events=max_events, retention_seconds=10.0,
                                         match_window_seconds=2.0)
        self._pending: deque[_Pending] = deque()
        self._lock = threading.RLock()
        self._on_match = on_match or (lambda match: None)
        self.max_pending = max_pending
        self.pending_seconds = float(pending_seconds)
        self._folder_ref = 0
        self.folder_events = 0
        self.etw_events = 0
        self.matched = 0
        self.not_matched = 0
        self.pending_evicted = 0
        self.system_pid_writes = 0
        self.unknown_pid_writes = 0
        self.unsupported_operation_events = 0
        self.out_of_scope_folder_events = 0
        self.out_of_scope_etw_events = 0
        self.shared_write_associations = 0
        self._pid_counts: dict[int, int] = {}
        self.pid_diagnostics_overflow = 0
        self._delays: deque[float] = deque(maxlen=MAX_DELAY_SAMPLES)
        self.arrival_delay_count = 0
        self.arrival_delay_min_ms: float | None = None
        self.arrival_delay_max_ms: float | None = None

    # -- bounded diagnostics (compatible read-only views) ---------------------
    @property
    def unique_reported_pids(self) -> frozenset[int]:
        """Distinct non-system event PIDs seen (bounded; overflow counted)."""
        return frozenset(self._pid_counts)

    @property
    def arrival_delay_ms(self) -> list[float]:
        """The most recent ETW event-to-Python arrival delays (bounded sample)."""
        return list(self._delays)

    @property
    def arrival_delay_samples_dropped(self) -> int:
        return max(0, self.arrival_delay_count - len(self._delays))

    @property
    def pending_count(self) -> int:
        with self._lock:
            return len(self._pending)

    @property
    def capacity_evicted(self) -> int:
        return self._recent.capacity_evicted

    def diagnostics(self) -> dict:
        with self._lock:
            delays = sorted(self._delays)
            return {
                "target": self.target,
                "folder_events": self.folder_events, "etw_events": self.etw_events,
                "matched": self.matched, "not_matched": self.not_matched,
                "pending": len(self._pending), "pending_evicted": self.pending_evicted,
                "etw_records_retained": self._recent.stored_records,
                "etw_capacity_evicted": self._recent.capacity_evicted,
                "system_pid_writes": self.system_pid_writes,
                "unknown_pid_writes": self.unknown_pid_writes,
                "unsupported_operation_events": self.unsupported_operation_events,
                "out_of_scope_folder_events": self.out_of_scope_folder_events,
                "out_of_scope_etw_events": self.out_of_scope_etw_events,
                "shared_write_associations": self.shared_write_associations,
                "distinct_candidate_pids": len(self._pid_counts),
                "pid_diagnostics_overflow": self.pid_diagnostics_overflow,
                "arrival_delay_count": self.arrival_delay_count,
                "arrival_delay_samples_dropped": self.arrival_delay_samples_dropped,
                "arrival_delay_p50_ms": delays[(len(delays) - 1) // 2] if delays else None,
                "arrival_delay_min_ms": self.arrival_delay_min_ms,
                "arrival_delay_max_ms": self.arrival_delay_max_ms,
            }

    # -- intake ---------------------------------------------------------------
    def _is_target(self, path: str | None) -> bool:
        if not is_within_root(path, self.root):
            return False
        assert path is not None
        if ntpath.normcase(ntpath.normpath(path)) == self.root:
            return False
        if self.target == "scope":
            return True
        if ntpath.normcase(ntpath.basename(path)) != "etw-writer-test.txt":
            return False
        return ntpath.normcase(ntpath.basename(ntpath.dirname(path))).startswith("writer-run-")

    def on_folder(self, event: FileEvent, *, received_at: float | None = None) -> None:
        if not isinstance(event, FileEvent) or event.source != "folder":
            return
        if not self._is_target(event.path):
            with self._lock:
                self.out_of_scope_folder_events += 1
            return
        if event.operation not in {"created", "modified"}:
            # The collector streams Write events only: no rename/delete attribution.
            with self._lock:
                self.unsupported_operation_events += 1
            return
        now = time.monotonic() if received_at is None else float(received_at)
        with self._lock:
            self.folder_events += 1
            self._folder_ref += 1
            if len(self._pending) >= self.max_pending:
                self._pending.popleft()
                self.pending_evicted += 1
            self._pending.append(_Pending(now, event, self._folder_ref, self._recent.capacity_evicted))
            self._resolve(now, final=False)

    def on_etw(self, event: EtwWriteEvidence, *, received_at: float | None = None,
               wall_time: datetime | None = None) -> None:
        if not isinstance(event, EtwWriteEvidence):
            raise TypeError("event must be parsed ETW write evidence")
        now = time.monotonic() if received_at is None else float(received_at)
        if not self._is_target(event.filename):
            with self._lock:
                self.out_of_scope_etw_events += 1
            return
        # Snapshot candidate process metadata on this (reader) thread, close to
        # event time and never on the GUI thread. Bounded; never authoritative.
        if self.context_cache is not None and event.reported_pid > 4:
            self.context_cache.prefetch(event.reported_pid, event.event_time_utc)
        with self._lock:
            if self._recent.add(event, received_at=now):
                self.etw_events += 1
                if event.reported_pid == 4:
                    self.system_pid_writes += 1
                elif event.reported_pid < 4:
                    self.unknown_pid_writes += 1
                elif event.reported_pid in self._pid_counts:
                    self._pid_counts[event.reported_pid] += 1
                elif len(self._pid_counts) < MAX_PID_DIAGNOSTICS:
                    self._pid_counts[event.reported_pid] = 1
                else:
                    self.pid_diagnostics_overflow += 1
                if wall_time is None:
                    wall_time = datetime.now(timezone.utc)
                delay = (wall_time - event.event_time_utc).total_seconds() * 1000
                self._delays.append(delay)
                self.arrival_delay_count += 1
                self.arrival_delay_min_ms = delay if self.arrival_delay_min_ms is None else min(self.arrival_delay_min_ms, delay)
                self.arrival_delay_max_ms = delay if self.arrival_delay_max_ms is None else max(self.arrival_delay_max_ms, delay)
                self._resolve(now, final=False)

    # -- resolution -------------------------------------------------------------
    def _context(self, pid: int, event_time: datetime) -> dict:
        assert self.context_cache is not None
        return self.context_cache.describe(pid, event_time)

    def _resolve(self, now: float, *, final: bool) -> None:
        """Finalize only mature notifications, allowing delayed ETW candidates.

        An early ETW match is NOT complete evidence: later records for the same
        file can report different PIDs. `pending_seconds` is a bounded *test*
        window, not proof that all relevant kernel events were delivered.
        Must be called with the lock held.
        """
        notifications: list[CandidateMatch] = []
        stream = self.stream
        # Notifications are queued in arrival order on a monotonic clock, so the
        # first immature one ends the scan (O(matured) per call, not O(pending)).
        while self._pending:
            item = self._pending[0]
            if not final and now - item.queued_at < self.pending_seconds:
                break
            self._pending.popleft()
            result = self._recent.correlate(
                item.event, received_at=now,
                process_context=self._context if self.context_cache is not None else None)
            gaps = list(stream.known_gaps) if stream is not None else ["stream_integrity_unknown"]
            if self._recent.capacity_evicted != item.capacity_evicted_at_queue:
                gaps.append("etw_capacity_eviction")
            if self.pending_evicted:
                gaps.append("pending_notifications_evicted")
            if result.matched_write_count:
                self.matched += 1
                self.shared_write_associations += result.shared_write_count
            else:
                self.not_matched += 1
                if not self.report_unmatched:
                    continue
            notifications.append(CandidateMatch(
                item.event.path, item.event.operation, result,
                monitor_session=self.monitor_session,
                etw_session_id=stream.session_id if stream is not None else None,
                provenance=stream.provenance if stream is not None else "unspecified",
                folder_ref=item.ref, folder_timestamp=item.event.timestamp,
                stream_state=stream.state if stream is not None else None,
                known_gaps=tuple(dict.fromkeys(gaps)),
                kernel_loss_status=stream.kernel_loss_status if stream is not None else "unknown",
            ))
        for notification in notifications:
            self._on_match(notification)

    def tick(self, *, received_at: float | None = None) -> None:
        """Expire matured notifications even when no new ETW events arrive."""
        now = time.monotonic() if received_at is None else float(received_at)
        with self._lock:
            self._resolve(now, final=False)

    def finish(self, *, received_at: float | None = None) -> None:
        """Finalize every pending notification (end of stream or monitor stop)."""
        now = time.monotonic() if received_at is None else float(received_at)
        with self._lock:
            self._resolve(now, final=True)

    def discard(self) -> int:
        """Drop pending notifications without reporting them (session replaced)."""
        with self._lock:
            count = len(self._pending)
            self._pending.clear()
            self.pending_evicted += count
            return count


def consume_and_join(source: TextIO, probe: EtwWatchdogProbe,
                     stream: EtwStreamSession | None = None) -> int:
    """Validated, bounded JSONL intake; each Write record is observed exactly once.

    With ``stream`` the schema-2 lifecycle and integrity are tracked (schema 1
    is still accepted and labelled legacy). Raises ValueError on any invalid
    record; the stream state then records the rejection.
    """
    if stream is None:
        stream = EtwStreamSession(probe.root, "live_pipe")
    count = 0
    number = 0
    lines = iter_bounded_lines(source)
    while True:
        number += 1
        try:
            line = next(lines, None)
        except ValueError as exc:
            stream.mark_rejected(str(exc))
            raise ValueError(f"Invalid JSONL line {number}: {exc}") from exc
        if line is None:
            break
        try:
            record = stream.feed(line)
        except ValueError as exc:
            raise ValueError(f"Invalid JSONL line {number}: {exc}") from exc
        if isinstance(record, (SessionStart, SessionEnd)):
            continue
        probe.on_etw(record)
        count += 1
    stream.finish_eof()
    return count


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only ETW + watchdog live correlation experiment")
    parser.add_argument("--root", required=True, help="Existing approved directory (Windows absolute path)")
    parser.add_argument("--target", choices=("scope", "two-writer-fixture"), default="scope",
                        help="scope: any file in the root; two-writer-fixture: the original Stage 5.5F files only")
    parser.add_argument("--show-first", type=int, default=12)
    args = parser.parse_args()
    if not 0 <= args.show_first <= 50:
        parser.error("--show-first must be 0..50")
    root_path = Path(args.root)
    if not root_path.is_dir() or root_path.is_symlink():
        print("Experiment root must be an existing, real directory.", file=sys.stderr)
        return 2

    # Import only in live CLI mode; pure join logic is unit-testable without Qt.
    try:
        from .monitor import FolderMonitor
    except ImportError as exc:
        print(f"Watchdog monitor unavailable: {exc}", file=sys.stderr)
        return 2

    shown = 0
    def report_match(match: CandidateMatch) -> None:
        nonlocal shown
        if shown >= args.show_first:
            return
        shown += 1
        evidence = match.evidence
        print(f"[CANDIDATE {shown}] {ntpath.basename(match.path)!r} "
              f"folder={match.operation} nearby_ETW={evidence.matched_write_count} "
              f"unverified_pids={evidence.unverified_event_pids} "
              f"pid4_writes={evidence.system_pid4_writes} "
              f"shared_writes={evidence.shared_write_count} "
              f"status={evidence.status}; gaps={list(match.known_gaps)}; verified_writer_pid=None", flush=True)

    stream = EtwStreamSession(str(root_path.resolve()), "live_pipe")
    probe = EtwWatchdogProbe(str(root_path.resolve()), on_match=report_match,
                             target="scope" if args.target == "scope" else "two_writer_fixture",
                             stream=stream)
    monitor = FolderMonitor(root_path, probe.on_folder,
                            lambda msg: print(f"[Watchdog warning] {msg}", file=sys.stderr, flush=True))
    print("=== Live ETW + watchdog correlation (READ ONLY) ===", flush=True)
    print("No risk scoring. No process containment. PID claims remain UNVERIFIED.", flush=True)
    try:
        monitor.start()  # Start filesystem observer BEFORE reading ETW stdin.
    except Exception as exc:
        print(f"Could not start folder monitor: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print("Watchdog ready. Once C# reports 'Listening for events', run the harmless writer.", flush=True)
    # The ETW reader may block awaiting a record. A small clock thread ensures
    # candidate windows still close when there is no subsequent I/O activity.
    ticker_stop = threading.Event()
    def close_mature_windows() -> None:
        while not ticker_stop.wait(0.10):
            probe.tick()
    ticker = threading.Thread(target=close_mature_windows, name="etw-join-expiry", daemon=True)
    ticker.start()
    exit_code = 0
    consumed = 0
    try:
        consumed = consume_and_join(sys.stdin, probe, stream)
    except (UnicodeError, ValueError, OSError) as exc:
        if not isinstance(exc, ValueError):
            stream.reader_failed(f"{type(exc).__name__}")
        print(f"ETW input rejected: {exc}", file=sys.stderr)
        exit_code = 2
    finally:
        ticker_stop.set()
        ticker.join(timeout=1)
        monitor.stop()
        probe.finish()
    diag = probe.diagnostics()
    status = stream.status()
    print("\n=== Live Correlation Summary ===")
    print(f"ETW stream state: {status['state']} (provenance {status['provenance']}); "
          f"queue dropped {status['queue_dropped']}; sequence gaps {status['sequence_gaps']}; "
          f"kernel loss {status['kernel_loss_status']}")
    print(f"ETW Write records received: {consumed}")
    print(f"In-scope ETW writes retained: {diag['etw_events']}")
    print(f"In-scope watchdog notifications (created/modified): {diag['folder_events']}")
    print(f"Folder notifications with nearby ETW evidence: {diag['matched']}")
    print(f"Folder notifications without nearby ETW evidence: {diag['not_matched']}")
    print(f"Writes associated with more than one notification: {diag['shared_write_associations']}")
    print(f"Pending notifications evicted: {diag['pending_evicted']}")
    print(f"Distinct non-system event PIDs (UNVERIFIED): {diag['distinct_candidate_pids']}")
    print(f"System PID 4 writes: {diag['system_pid_writes']}")
    if diag["arrival_delay_p50_ms"] is not None:
        print(f"Approximate ETW event-to-Python arrival P50: {diag['arrival_delay_p50_ms']:.2f} ms "
              f"(bounded sample of {diag['arrival_delay_count'] - diag['arrival_delay_samples_dropped']})")
    print("Correlation is candidate evidence only. No risk scoring or containment.")
    if exit_code == 0 and status["state"] not in {"completed", "legacy_schema1_ended_unverified"}:
        exit_code = 3
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
