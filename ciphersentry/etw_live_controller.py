"""Live ETW -> existing CipherSentry Controller audit harness (lab-only, headless).

This is a *headless integration harness*, not a GUI feature or production service.
The actual FolderMonitor feeds the Controller's existing risk engine once per
folder notification, while the same FileEvent also reaches the separate ETW
candidate correlator. ETW records never enter RiskEngine, and candidate PIDs
never authorize process control. Use a fresh dedicated audit data directory.

M5: one correlator per monitoring session, bound to the Controller's session
token; the collector stream is integrity-checked (schema 2) and its lifecycle
is written to the audit trail. Historical schema-1 streams are still accepted
and labelled as legacy with unknown completeness.

Windows invocation (an explicitly authorized Administrator cmd.exe; never automatic):
    dotnet LiveEtwStreamer.dll --root C:\\...\\approved-root --duration 45 | python -u -m ciphersentry.etw_live_controller \
         --root C:\\...\\approved-root --data-dir C:\\...\\.ciphersentry\\etw-live-unique
"""
from __future__ import annotations

import argparse
import sys
import threading
import time
from pathlib import Path
from typing import TextIO

from .controller import Controller
from .etw_process_context import CandidateProcessContextCache
from .etw_stream import COMPLETED, LEGACY_ENDED, EtwStreamSession, SessionEnd, SessionStart, iter_bounded_lines
from .etw_watchdog_probe import CandidateMatch, EtwWatchdogProbe
from .monitor import FolderMonitor

ACCEPTABLE_END_STATES = frozenset({COMPLETED, LEGACY_ENDED})


class LiveControllerHarness:
    """Use a single real folder watcher for scoring AND candidate correlation."""

    def __init__(self, root: Path, data_dir: Path, *, show_first: int = 12,
                 target: str = "scope", source_kind: str = "live_pipe",
                 collect_process_context: bool = True):
        if type(show_first) is not int or not 0 <= show_first <= 50:
            raise ValueError("show_first must be 0..50")
        if target not in {"scope", "two_writer_fixture"}:
            raise ValueError("target must be 'scope' or 'two_writer_fixture'")
        self.root = Path(root).resolve(strict=True)
        self.data_dir = Path(data_dir).resolve(strict=False)
        if not self.root.is_dir() or self.root.is_symlink():
            raise ValueError("Monitored root must be an existing nonsymlink directory")
        if self.data_dir.exists():
            raise ValueError("A fresh audit data directory is required")
        if self.root == self.data_dir or self.root in self.data_dir.parents or self.data_dir in self.root.parents:
            raise ValueError("Audit data directory must not overlap the monitored root")
        self.show_first = show_first
        self.target = target
        self.collect_process_context = bool(collect_process_context)
        self.errors: list[str] = []
        self.stream_error: str | None = None
        self.stream_count = 0
        self._stream_finished = threading.Event()
        self.stream = EtwStreamSession(str(self.root), source_kind)
        self._published_state: str | None = None
        self._probe_lock = threading.Lock()
        self.probe: EtwWatchdogProbe | None = None
        self.probes_replaced = 0
        self.controller = Controller(self.data_dir, monitor_factory=self._make_monitor)
        # Fresh directory guarantees alert_only; never auto-control real processes.
        if self.controller.settings["response_mode"] != "alert_only":
            self.controller.close()
            raise RuntimeError("Refusing non-alert-only mode")
        self.controller.etw_candidate_recorded.connect(self._recorded)
        self.controller.error.connect(self.errors.append)
        self.controller.choose_folder(self.root)

    def _make_monitor(self, path, callback, on_error):
        # Called by Controller.start_monitor after it issued the new session token.
        probe = EtwWatchdogProbe(
            str(self.root), on_match=self._send_candidate, target=self.target,
            monitor_session=self.controller.monitor_session, stream=self.stream,
            context_cache=CandidateProcessContextCache() if self.collect_process_context else None,
            report_unmatched=True,
        )
        with self._probe_lock:
            previous, self.probe = self.probe, probe
        if previous is not None:
            previous.discard()  # A restarted session never inherits pending evidence.
            self.probes_replaced += 1

        def forward(event):
            callback(event)  # existing Qt controller scoring path; exactly once
            probe.on_folder(event)  # independent evidence, no score increment
        return FolderMonitor(path, forward, on_error)

    def _send_candidate(self, candidate: CandidateMatch) -> None:
        self.controller.submit_etw_candidate(candidate)

    def _publish_status(self, *, force: bool = False) -> None:
        state = self.stream.state
        if not force and state == self._published_state:
            return
        self._published_state = state
        probe = self.probe
        session = probe.monitor_session if probe is not None else self.controller.monitor_session
        self.controller.submit_etw_session_status(session, self.stream.status())

    def _recorded(self, payload: dict) -> None:
        n = self.controller.etw_candidate_count
        if n <= self.show_first:
            print(f"[CONTROLLER ETW AUDIT {n}] "
                  f"file={Path(payload['path']).name!r} "
                  f"status={payload['status']} "
                  f"pids={payload['unverified_event_pids']} "
                  f"pid4={payload['system_pid4_writes']} "
                  f"shared={payload.get('shared_write_count', 0)} "
                  f"gaps={payload.get('known_gaps', [])} "
                  "containment_authorized=False", flush=True)

    def await_ready(self, app, *, timeout: float = 15.0) -> None:
        self.controller.start_monitor()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            app.processEvents()
            if self.controller.monitoring:
                print("Controller watchdog READY; run only harmless project-owned writers after C# prints Listening for events ...",
                      flush=True)
                return
            if not self.controller.monitor_starting:
                break
            time.sleep(0.015)
        raise RuntimeError("Controller watchdog did not start: " + "; ".join(self.errors[-3:]))

    def _receive(self, source: TextIO) -> None:
        """Reader thread: bounded, validated, integrity-tracked intake."""
        try:
            lines = iter_bounded_lines(source)
            number = 0
            while True:
                number += 1
                try:
                    line = next(lines, None)
                except ValueError as exc:
                    self.stream.mark_rejected(str(exc))
                    raise ValueError(f"Invalid ETW JSONL line {number}: {exc}") from exc
                if line is None:
                    break
                try:
                    record = self.stream.feed(line)
                except ValueError as exc:
                    raise ValueError(f"Invalid ETW JSONL line {number}: {exc}") from exc
                if isinstance(record, (SessionStart, SessionEnd)):
                    self._publish_status(force=True)
                    continue
                probe = self.probe
                if probe is not None:
                    probe.on_etw(record)
                self.stream_count += 1
                self._publish_status()
            self.stream.finish_eof()
        except (UnicodeError, OSError) as exc:
            self.stream.reader_failed(type(exc).__name__)
            self.stream_error = f"{type(exc).__name__}: {exc}"
        except ValueError as exc:
            self.stream_error = f"ValueError: {exc}"
        finally:
            self._publish_status()
            self._stream_finished.set()

    def tick(self) -> None:
        probe = self.probe
        if probe is not None:
            probe.tick()

    def finish_probe(self) -> None:
        probe = self.probe
        if probe is not None:
            probe.finish()

    def summary_lines(self) -> list[str]:
        controller = self.controller
        probe = self.probe
        diag = probe.diagnostics() if probe is not None else {}
        status = self.stream.status()
        return [
            f"ETW stream state: {status['state']} (provenance {status['provenance']}, schema {status['schema']})",
            f"Queue dropped: {status['queue_dropped']}; sequence gaps: {status['sequence_gaps']}; "
            f"kernel loss: {status['kernel_loss_status']} (events_lost={status['events_lost']})",
            f"ETW Write records received: {self.stream_count}",
            f"In-scope ETW writes retained: {diag.get('etw_events', 0)}",
            f"In-scope watchdog notifications: {diag.get('folder_events', 0)}",
            f"Candidate matches: {diag.get('matched', 0)}; no write evidence: {diag.get('not_matched', 0)}; "
            f"shared write associations: {diag.get('shared_write_associations', 0)}",
            f"Controller audit records: {controller.etw_candidate_count}; stale ignored: "
            f"{controller.etw_stale_ignored}; invalid ignored: {controller.etw_invalid_ignored}",
            f"Watchdog risk-engine events: {controller.session_events}",
            f"Evidence database: {controller.store.path}",
            "ETW PIDs UNVERIFIED. ETW risk-scoring: OFF. Process containment: NOT AUTHORIZED.",
        ]

    def outcome(self) -> tuple[int, str | None]:
        """Exit code and failure message; integrity is reported, never assumed."""
        if self.stream_error:
            return 2, f"ETW input FAILED: {self.stream_error}"
        if self.stream.state not in ACCEPTABLE_END_STATES:
            return 3, f"ETW capture not complete: {self.stream.state} ({self.stream.reason or 'see audit'})"
        if not self.stream_count or not self.controller.etw_candidate_count:
            return 3, "No ETW-to-controller audit observations; experiment incomplete."
        return 0, None

    def run(self, app, source: TextIO) -> int:
        self.await_ready(app)
        print("Live controller audit enabled (read-only ETW; alert-only mode).", flush=True)
        reader = threading.Thread(target=self._receive, args=(source,), daemon=True,
                                  name="etw-controller-jsonl-reader")
        reader.start()
        try:
            while not self._stream_finished.is_set():
                app.processEvents()
                self.tick()
                time.sleep(0.015)
            reader.join(timeout=2)
            # Let any last watchdog callbacks reach the probe, then finalize
            # pending candidates WHILE controller.monitoring is still True.
            for _ in range(15):
                app.processEvents()
                self.tick()
                time.sleep(0.01)
            self.finish_probe()
            # Qt must persist queued candidates before monitor shutdown; the
            # controller's audit hook intentionally rejects stopped monitors.
            for _ in range(30):
                app.processEvents()
                time.sleep(0.005)
            self.controller.stop_monitor()
            print("\n=== CipherSentry LIVE Controller Evidence Summary ===", flush=True)
            for line in self.summary_lines():
                print(line, flush=True)
            code, message = self.outcome()
            if message:
                print(message, file=sys.stderr, flush=True)
            return code
        finally:
            self.controller.close()
            app.processEvents()


def main() -> int:
    parser = argparse.ArgumentParser(description="ETW -> real CipherSentry Controller audit harness (headless, lab-only)")
    parser.add_argument("--root", required=True)
    parser.add_argument("--data-dir", required=True, help="Fresh dedicated audit directory outside watched root")
    parser.add_argument("--show-first", type=int, default=12)
    parser.add_argument("--target", choices=("scope", "two-writer-fixture"), default="scope")
    parser.add_argument("--input-kind", choices=("live-pipe", "replay-file"), default="live-pipe",
                        help="replay-file labels a saved capture as a historical replay")
    args = parser.parse_args()
    try:
        from PySide6.QtCore import QCoreApplication
        app = QCoreApplication.instance() or QCoreApplication([])
        harness = LiveControllerHarness(
            Path(args.root), Path(args.data_dir), show_first=args.show_first,
            target="scope" if args.target == "scope" else "two_writer_fixture",
            source_kind="live_pipe" if args.input_kind == "live-pipe" else "replay_file")
    except (OSError, ImportError, RuntimeError, ValueError) as exc:
        print(f"Live controller preflight FAILED: {exc}", file=sys.stderr, flush=True)
        return 2
    try:
        return harness.run(app, sys.stdin)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Live controller FAILED: {exc}", file=sys.stderr, flush=True)
        return 2
    finally:
        harness.controller.close()


if __name__ == "__main__":
    raise SystemExit(main())
