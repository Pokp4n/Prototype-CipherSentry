"""M3B Step 2: operation-correlation evidence is bounded, explicit about what is observed, and never scored.

Notification sequences are fed to the monitor's consumer directly with explicit
notification times, so each case is deterministic. One live-watchdog test is
observational only, because Windows does not guarantee notification order or
coalescing.
"""
from __future__ import annotations

import csv
import glob
import json
import os
import threading
import time
import tracemalloc
from dataclasses import asdict, replace
from pathlib import Path, PurePath
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

from ciphersentry import operation_correlation as oc
from ciphersentry.controller import _worker_event_fields
from ciphersentry.engine import FileEvent, RiskConfig, RiskEngine, RULES_EXPERIMENTAL
from ciphersentry.monitor import FolderMonitor
from ciphersentry.operation_correlation import (
    CachedSample, CorrelationTracker, DestinationState, OperationCorrelation, PathHistory,
)
from ciphersentry.response import evaluate_response
from ciphersentry.storage import EventStore
from scripts import ablation
from scripts.eval_workloads import evaluation_policy, policy_sha256

REPO = Path(__file__).resolve().parent.parent
PILOT = REPO / "docs" / "validation" / "evaluation-pilot-windows-20261118"
M3_POLICY_SHA256 = "dce51df451e15491ee075618bfe0c09c9268f8f8343686ce9102477f85d6bc97"
LEGACY_EVENT_KEYS = ["timestamp", "path", "operation", "pid", "process_name", "entropy_before", "entropy_after",
                     "source", "process_context", "attribution", "observed_at"]


def _run(monitor: FolderMonitor, items: list[tuple], expected: int) -> list[FileEvent]:
    """Run the monitor's consumer on notifications with explicit times: (operation, path, observed_at[, dest])."""
    events = []
    monitor.callback = events.append
    monitor._stop.clear()
    for operation, path, at, *rest in items:
        monitor._pending.put_nowait((operation, str(path), str(rest[0]) if rest else "", at))
    consumer = threading.Thread(target=monitor._consume)
    consumer.start()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and (len(events) < expected or monitor._pending.qsize()):
        time.sleep(0.01)
    time.sleep(0.05)
    monitor._stop.set()
    consumer.join(timeout=2)
    return events


def _one(monitor, operation, path, at, destination=None) -> FileEvent:
    item = (operation, path, at, destination) if destination is not None else (operation, path, at)
    events = _run(monitor, [item], 1)
    assert len(events) == 1
    return events[0]


def _monitor(root: Path, cls=FolderMonitor) -> FolderMonitor:
    monitor = cls(root, lambda event: None)
    monitor._build_baseline()
    return monitor


def _text(seed: int, size: int = 3000) -> bytes:
    words = [b"alpha ", b"report ", b"ledger ", b"quarter ", b"summary ", b"draft "]
    return b"".join(words[(seed + i * 7) % len(words)] for i in range(size // 6 + 1))[:size]


def _mentions(evidence: OperationCorrelation, path: Path) -> bool:
    """Whether the serialized evidence names ``path`` anywhere (JSON escapes backslashes)."""
    return json.dumps(str(path))[1:-1] in json.dumps(evidence.to_dict())


def _noise(size: int, seed: int) -> bytes:
    import random
    return random.Random(seed).randbytes(size)


# --- functional evidence (scenarios 1-14) --------------------------------------

def test_same_path_observations_are_associated(tmp_path):                                  # 1
    root = tmp_path.resolve()
    path = root / "a.txt"
    path.write_bytes(_text(1))
    monitor = _monitor(root)
    t = time.time() - 1
    path.write_bytes(_noise(3000, 2))
    first = _one(monitor, "modified", path, t)
    path.write_bytes(_noise(4000, 3))
    second = _one(monitor, "modified", path, t + 0.3)
    one, two = first.operation_correlation, second.operation_correlation
    # The baseline is not an observation of this session: no history yet.
    assert (one.history, one.history_missing, one.relationship) == (None, oc.NOT_OBSERVED, oc.NO_RECENT)
    assert two.history == PathHistory("modified", "modified", 1, 0.3, 0.3)
    assert two.relationship == oc.REPEAT and two.move_source is None and two.destination is None
    assert second.entropy_before == first.entropy_after  # existing before/after semantics unchanged


def test_explicit_move_keeps_destination_path_and_records_its_source(tmp_path):          # 2
    root = tmp_path.resolve()
    source, destination = root / "a.txt", root / "b.txt"
    source.write_bytes(_text(4))
    monitor = _monitor(root)
    cached = monitor._baseline[str(source)]
    source.rename(destination)
    event = _one(monitor, "moved", source, time.time() - 1, destination)
    evidence = event.operation_correlation
    assert event.path == str(destination) and event.operation == "moved"
    assert evidence.move_source == str(source)
    assert event.entropy_before == cached.entropy  # before is still the source's stored sample
    assert evidence.destination == DestinationState(None, None, oc.NOT_OBSERVED)
    assert evidence.relationship == oc.MOVE_WITHOUT_STATE
    assert str(source) not in monitor._baseline and str(destination) in monitor._baseline  # unchanged handling


def test_create_modify_move_history_and_cached_destination_are_separate(tmp_path):       # 3 and 5
    root = tmp_path.resolve()
    report, temporary = root / "report.docx", root / "~tmp1.docx"
    report.write_bytes(_text(5, 5000))
    monitor = _monitor(root)
    original = monitor._baseline[str(report)]
    t = time.time() - 1
    temporary.write_bytes(_noise(4000, 6))
    _one(monitor, "created", temporary, t)
    temporary.write_bytes(_noise(4500, 7))
    modified = _one(monitor, "modified", temporary, t + 0.2)
    os.replace(temporary, report)
    moved = _one(monitor, "moved", temporary, t + 0.4, report)
    evidence = moved.operation_correlation
    assert evidence.move_source == str(temporary)
    assert evidence.history == PathHistory("created", "modified", 2, 0.4, 0.2)
    # The destination's earlier state is reported beside, never instead of, the event's before side.
    assert evidence.destination.cached_sample == CachedSample(original.entropy, original.size)
    assert moved.entropy_before == modified.entropy_after != original.entropy
    assert evidence.relationship == oc.MOVE_ONTO_OBSERVED
    report.write_bytes(_noise(5000, 8))
    later = _one(monitor, "modified", report, t + 0.6).operation_correlation
    assert later.history == PathHistory("moved", "moved", 1, 0.2, 0.2, str(temporary))
    assert later.relationship == oc.REPEAT


def test_ordinary_temporary_file_save_and_replacement(tmp_path):                         # 4
    """Write a temporary file, delete the original, move the temporary file over it (Windows safe-save)."""
    root = tmp_path.resolve()
    report, temporary = root / "report.docx", root / "~WRL0001.tmp"
    report.write_bytes(_text(9, 6000))
    monitor = _monitor(root)
    t = time.time() - 1.5
    events = []
    temporary.write_bytes(_text(10, 6100))
    events.append(_one(monitor, "created", temporary, t))
    temporary.write_bytes(_text(11, 6200))
    events.append(_one(monitor, "modified", temporary, t + 0.1))
    report.unlink()
    events.append(_one(monitor, "deleted", report, t + 0.2))
    temporary.rename(report)
    events.append(_one(monitor, "moved", temporary, t + 0.3, report))
    deleted, moved = events[2].operation_correlation, events[3].operation_correlation
    assert deleted.relationship == oc.NO_RECENT and deleted.move_source is None
    # The delete removed the cached sample; the destination is known only from this session's history.
    assert moved.destination == DestinationState(None, PathHistory("deleted", "deleted", 1, 0.1, 0.1))
    assert moved.history == PathHistory("created", "modified", 2, 0.3, 0.2)
    assert moved.relationship == oc.MOVE_ONTO_OBSERVED
    # Evidence only: the same events without it produce identical assessments and responses.
    plain, enriched = RiskEngine(), RiskEngine()
    for event in events:
        a, b = plain.ingest(replace(event, operation_correlation=None)), enriched.ingest(event)
        assert a.to_dict() == b.to_dict()
        for mode in ("alert_only", "simulation"):
            assert evaluate_response(a, mode=mode).to_dict() == evaluate_response(b, mode=mode).to_dict()


def test_move_onto_a_path_created_earlier_in_the_session(tmp_path):                      # 5
    root = tmp_path.resolve()
    source, destination = root / "new.txt", root / "target.txt"
    monitor = _monitor(root)
    t = time.time() - 1
    destination.write_bytes(_text(12))
    created = _one(monitor, "created", destination, t)
    source.write_bytes(_noise(2000, 13))
    _one(monitor, "created", source, t + 0.1)
    os.replace(source, destination)
    evidence = _one(monitor, "moved", source, t + 0.5, destination).operation_correlation
    sample = evidence.destination.cached_sample
    assert sample is not None and sample.entropy == created.entropy_after
    assert evidence.destination.history == PathHistory("created", "created", 1, 0.5, 0.5)
    assert evidence.relationship == oc.MOVE_ONTO_OBSERVED


def test_unrelated_operations_close_together_are_not_associated(tmp_path):              # 6
    root = tmp_path.resolve()
    original, unrelated = root / "y.docx", root / "x.tmp"
    original.write_bytes(_text(14))
    monitor = _monitor(root)
    t = time.time() - 1
    unrelated.write_bytes(_noise(3000, 15))
    created = _one(monitor, "created", unrelated, t)
    original.unlink()
    deleted = _one(monitor, "deleted", original, t + 0.01)
    for event, other in ((created, original), (deleted, unrelated)):
        evidence = event.operation_correlation
        assert evidence.relationship == oc.NO_RECENT and evidence.move_source is None and evidence.destination is None
        assert not _mentions(evidence, other) and _mentions(evidence, Path(event.path)) is False


def test_missing_source_and_destination_history_stay_unknown(tmp_path):                 # 7
    root = tmp_path.resolve()
    monitor = _monitor(root)
    source, destination = root / "late.txt", root / "moved.txt"
    source.write_bytes(_text(16))      # written after the baseline, never notified
    source.rename(destination)
    event = _one(monitor, "moved", source, time.time() - 1, destination)
    evidence = event.operation_correlation
    assert event.entropy_before is None
    assert (evidence.history, evidence.history_missing) == (None, oc.NOT_OBSERVED)
    assert evidence.destination == DestinationState(None, None, oc.NOT_OBSERVED)
    assert evidence.relationship == oc.MOVE_WITHOUT_STATE


def test_ambiguous_and_incomplete_sequences_are_described_not_resolved(tmp_path):       # 8
    root = tmp_path.resolve()
    monitor = _monitor(root)
    t = time.time() - 2
    a, b, c, d = (root / name for name in ("a.txt", "b.txt", "c.txt", "d.txt"))
    # A modification whose creation was never notified: no history, not "new file".
    a.write_bytes(_text(17))
    assert _one(monitor, "modified", a, t).operation_correlation.history_missing == oc.NOT_OBSERVED
    # Delete then create at the same path: a same-path association only, not file identity.
    a.unlink()
    _one(monitor, "deleted", a, t + 0.1)
    a.write_bytes(_noise(2000, 18))
    again = _one(monitor, "created", a, t + 0.2).operation_correlation
    assert again.history == PathHistory("modified", "deleted", 2, 0.2, 0.1) and again.relationship == oc.REPEAT
    # A chain of moves is followed one step only.
    b.write_bytes(_text(19))
    _one(monitor, "created", b, t + 0.3)
    b.rename(c)
    _one(monitor, "moved", b, t + 0.4, c)
    c.rename(d)
    chained = _one(monitor, "moved", c, t + 0.5, d).operation_correlation
    assert chained.history == PathHistory("moved", "moved", 1, 0.1, 0.1, str(b))
    assert chained.move_source == str(c) and _mentions(chained, b) and _mentions(chained, c)
    assert chained.destination.history_missing == oc.NOT_OBSERVED


def test_duplicate_suppression_and_emitted_events_are_unchanged(tmp_path):              # 9
    def run(root: Path, collect: bool):
        root.mkdir()
        root = root.resolve()
        (root / "a.txt").write_bytes(_text(20))

        class Monitor(FolderMonitor):
            COLLECT_OPERATION_CORRELATION = collect
        monitor = _monitor(root, Monitor)
        t = time.time() - 1
        out = []
        (root / "a.txt").write_bytes(_noise(3000, 21))
        out += _run(monitor, [("modified", root / "a.txt", t)], 1)
        out += _run(monitor, [("modified", root / "a.txt", t + 0.1)], 0)          # same state: suppressed
        (root / "b.txt").write_bytes(_text(22))
        out += _run(monitor, [("created", root / "b.txt", t + 0.2), ("created", root / "b.txt", t + 0.25)], 1)
        (root / "b.txt").rename(root / "c.txt")
        out += _run(monitor, [("moved", root / "b.txt", t + 0.3, root / "c.txt")], 1)
        rows = []
        for event in out:
            data = event.to_dict()
            data["path"] = Path(data["path"]).name
            data.pop("timestamp"), data.pop("observed_at")
            rows.append(data)
        return rows, out, monitor
    on_rows, on_events, on_monitor = run(tmp_path / "on", True)
    off_rows, _, _ = run(tmp_path / "off", False)
    assert len(on_rows) == len(off_rows) == 3
    assert [{k: v for k, v in r.items() if k != "operation_correlation"} for r in on_rows] == off_rows
    assert all("operation_correlation" not in row for row in off_rows)
    # The suppressed notification is not counted as an observation.
    first = on_events[0].operation_correlation
    assert first.history is None and on_monitor._correlation._records[str((tmp_path / "on").resolve() / "a.txt")].observations == 1
    assert on_events[2].operation_correlation.history.first_operation == "created"
    assert on_events[2].operation_correlation.history.observations == 1


def test_expired_history_is_named_and_restarted(tmp_path):                              # 10
    root = tmp_path.resolve()
    path, target = root / "a.txt", root / "t.txt"
    path.write_bytes(_text(23))
    target.write_bytes(_text(24))
    monitor = _monitor(root)
    t = time.time() - 30
    path.write_bytes(_noise(3000, 25))
    _one(monitor, "modified", path, t)
    target.write_bytes(_noise(3000, 26))
    _one(monitor, "modified", target, t)
    path.write_bytes(_noise(3100, 27))
    expired = _one(monitor, "modified", path, t + 15).operation_correlation
    assert (expired.history, expired.history_missing, expired.relationship) == (None, oc.EXPIRED, oc.NO_RECENT)
    path.write_bytes(_noise(3200, 28))
    restarted = _one(monitor, "modified", path, t + 15.5).operation_correlation
    assert restarted.history == PathHistory("modified", "modified", 1, 0.5, 0.5)
    path.rename(root / "moved.txt")
    os.replace(root / "moved.txt", target)
    moved = _one(monitor, "moved", path, t + 16, target).operation_correlation
    assert moved.destination.history_missing == oc.EXPIRED and moved.destination.cached_sample is not None
    assert moved.relationship == oc.MOVE_ONTO_OBSERVED  # the cached sample, not the expired history
    # The horizon is the configured window.
    tracker = CorrelationTracker(5.0, 10)
    tracker.observe("modified", "p", 100.0)
    assert tracker.observe("modified", "p", 105.0).history is not None
    assert tracker.observe("modified", "p", 110.5).history_missing == oc.EXPIRED


def test_start_resets_correlation_state_and_controller_passes_its_window(tmp_path):     # 11
    root = tmp_path / "watched"
    root.mkdir()
    root = root.resolve()
    (root / "a.txt").write_bytes(_text(29))
    monitor = _monitor(root)
    (root / "a.txt").write_bytes(_noise(2000, 30))
    _one(monitor, "modified", root / "a.txt", time.time() - 1)
    monitor._correlation.evicted = 3
    assert monitor.correlation_tracked_paths == 1
    monitor.start()
    try:
        assert monitor.correlation_tracked_paths == 0 and monitor.correlation_evicted_count == 0
    finally:
        monitor.stop()
    (root / "a.txt").write_bytes(_noise(2100, 31))
    restarted = _one(monitor, "modified", root / "a.txt", time.time() - 0.5).operation_correlation
    assert restarted.history_missing == oc.NOT_OBSERVED  # nothing carried over from the earlier session

    from PySide6.QtWidgets import QApplication
    from ciphersentry.controller import Controller
    QApplication.instance() or QApplication([])
    data = tmp_path / "data"
    data.mkdir()
    (data / "settings.json").write_text(json.dumps({"schema_version": 2, "response_mode": "alert_only",
                                                    "risk_config": {**RiskConfig().to_dict(), "window_seconds": 5.0}}),
                                        encoding="utf-8")
    made = []

    class Idle(FolderMonitor):
        def start(self):
            made.append(self.correlation_window_seconds)

    controller = Controller(data, monitor_factory=lambda *args: Idle(*args))
    try:
        controller.choose_folder(root)
        controller.start_monitor()
        deadline = time.monotonic() + 5
        while not made and time.monotonic() < deadline:
            time.sleep(0.01)
        assert made == [5.0] and controller.engine.window_seconds == 5.0
        assert controller.monitor_health["correlation_evicted"] == 0
    finally:
        controller.close()


def test_out_of_scope_paths_create_no_events_or_history(tmp_path):                      # 12
    root = tmp_path / "watched"
    outside = tmp_path / "watched2"     # shares the name prefix
    root.mkdir()
    outside.mkdir()
    root, outside = root.resolve(), outside.resolve()
    (root / "in.txt").write_bytes(_text(32))
    (outside / "out.txt").write_bytes(_text(33))
    monitor = _monitor(root)
    t = time.time() - 1
    events = _run(monitor, [("moved", root / "in.txt", t, outside / "gone.txt"),
                            ("moved", outside / "out.txt", t + 0.1, root / "arrived.txt"),
                            ("modified", outside / "out.txt", t + 0.2),
                            ("created", root / ".." / "watched2" / "out.txt", t + 0.3)], 0)
    assert events == [] and monitor.correlation_tracked_paths == 0


def test_late_and_out_of_order_observations(tmp_path):                                   # 13
    tracker = CorrelationTracker(10.0, 10)
    tracker.observe("modified", "p", 100.0)
    older = tracker.observe("modified", "p", 99.0)
    assert (older.history, older.history_missing) == (None, oc.OUT_OF_ORDER)
    # The newer record was not rewritten by the older observation.
    assert tracker.observe("modified", "p", 100.5).history == PathHistory("modified", "modified", 1, 0.5, 0.5)
    # A backlogged notification is related by notification times, not by processing time.
    root = tmp_path.resolve()
    monitor = _monitor(root)
    path = root / "slow.txt"
    path.write_bytes(_text(34))
    t = time.time() - 5.0   # older than the 2 s block-deferral criterion
    _one(monitor, "created", path, t)
    path.write_bytes(_noise(2500, 35))
    late = _one(monitor, "modified", path, t + 0.3)
    assert late.operation_correlation.history == PathHistory("created", "created", 1, 0.3, 0.3)
    assert late.block_entropy.after_missing == "deferred_under_load"  # unchanged deferral behaviour


def test_late_observation_is_stored_unscored_with_its_correlation_evidence(tmp_path):
    from PySide6.QtWidgets import QApplication
    from ciphersentry.controller import Controller
    QApplication.instance() or QApplication([])
    controller = Controller(tmp_path / "data")
    try:
        now = time.time()
        controller._ingest(FileEvent(now, str(tmp_path / "current.txt"), "modified"))
        evidence = OperationCorrelation(10.0, None, None, oc.NOT_OBSERVED)
        controller._ingest(FileEvent(now - 60, str(tmp_path / "late.txt"), "modified", operation_correlation=evidence))
        stored = next(row for row in controller.store.recent_events() if row["path"].endswith("late.txt"))
        assert stored["level"] == "Unscored" and stored["operation_correlation"] == evidence.to_dict()
        assert controller.late_observations == 1 and controller.store.recent_alerts() == []
    finally:
        controller.close()


def test_state_is_bounded_under_a_burst_of_distinct_paths(tmp_path):                    # 14
    root = tmp_path.resolve()

    class Small(FolderMonitor):
        MAX_CORRELATION_PATHS = 50
    monitor = _monitor(root, Small)
    paths = []
    for index in range(300):
        path = root / f"f{index:03d}.txt"
        path.write_bytes(_text(index, 200))
        paths.append(path)
    t = time.time() - 1.5
    events = _run(monitor, [("created", path, t + index * 0.001) for index, path in enumerate(paths)], 300)
    assert len(events) == 300
    assert monitor.correlation_tracked_paths == 50 and monitor.correlation_evicted_count == 250
    paths[0].write_bytes(_noise(300, 36))
    # An evicted path reports no history (incomplete, counted), never an invented one.
    assert _one(monitor, "modified", paths[0], t + 0.5).operation_correlation.history_missing == oc.NOT_OBSERVED
    paths[-1].write_bytes(_noise(300, 37))
    assert _one(monitor, "modified", paths[-1], t + 0.6).operation_correlation.history is not None


def test_default_capacity_bounds_memory_and_expired_removals_are_not_evictions():
    tracker = CorrelationTracker(10.0, FolderMonitor.MAX_CORRELATION_PATHS)
    prefix = "C:\\Users\\someone\\Documents\\Project folder\\subfolder\\"
    tracemalloc.start()
    try:
        for index in range(20_000):
            tracker.observe("created", f"{prefix}file-{index:06d}.docx", 1_000.0 + index * 0.0001)
        current, _ = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(tracker) == 4096 and tracker.evicted == 20_000 - 4096
    assert current < 4 * 1024 * 1024  # paths plus records at the default capacity
    small = CorrelationTracker(10.0, 2)
    small.observe("created", "a", 0.0)
    small.observe("created", "b", 0.1)
    small.observe("created", "c", 20.0)   # "a" is removed, but it had expired
    assert len(small) == 2 and small.evicted == 0


# --- no extra file I/O -----------------------------------------------------------

def _instrumented(run, root):
    """Record every open, read, fstat, lstat and stat call made while ``run`` executes.

    Path arguments are labelled lexically (no filesystem query): a path at or under ``root`` becomes
    ``<root>/<relative path>``, so the two arms' separate roots compare equal; any other path keeps
    its basename. POSIX ``realpath`` lstats every path component, including the root directory itself,
    while Windows resolves with one handle query, so the root's own name must not enter the trace.
    """
    calls = []
    real = {name: getattr(os, name) for name in ("open", "read", "fstat", "lstat", "stat")}
    root = PurePath(root)

    def label(value):
        path = PurePath(os.fspath(value))
        try:
            relative = path.relative_to(root)
        except ValueError:
            return path.name
        return "<root>" if not relative.parts else "<root>/" + relative.as_posix()

    def wrap(name):
        def call(*args, **kwargs):
            # A direct os.open is "os.open"; the logical sampling open is recorded below as "open".
            calls.append(("os.open" if name == "open" else name, label(args[0]))
                         if name in {"open", "stat", "lstat"} and not isinstance(args[0], int) else (name,))
            return real[name](*args, **kwargs)
        return call

    import ciphersentry.monitor as monitor_module
    opener = monitor_module._open_sample_descriptor

    def logical_open(path):
        # The monitor's sampling opener (os.open on POSIX, CreateFileW on Windows): one logical open.
        calls.append(("open", label(path)))
        return opener(path)
    patches = {"_open_sample_descriptor": logical_open}
    if hasattr(monitor_module, "_final_path_of_descriptor"):   # Windows handle-based path check (metadata)
        final_path = monitor_module._final_path_of_descriptor
        patches["_final_path_of_descriptor"] = lambda descriptor: calls.append(("final_path",)) or final_path(descriptor)
    with mock.patch.multiple("ciphersentry.monitor.os", **{name: wrap(name) for name in real}), \
            mock.patch.multiple(monitor_module, **patches):
        run()
    return calls


def test_correlation_adds_no_file_opens_reads_or_metadata_queries(tmp_path):
    traces = {}
    for name, collect in (("off", False), ("on", True)):
        root = tmp_path / name
        root.mkdir()
        root = root.resolve()
        for index in range(4):
            (root / f"d{index}.docx").write_bytes(_text(40 + index))

        class Monitor(FolderMonitor):
            COLLECT_OPERATION_CORRELATION = collect
        monitor = _monitor(root, Monitor)
        t = time.time() - 1
        (root / "~t.tmp").write_bytes(_noise(2000, 44))
        os.replace(root / "~t.tmp", root / "d0.docx")
        (root / "d1.docx").rename(root / "r1.docx")
        (root / "d2.docx").unlink()
        items = [("moved", root / "~t.tmp", t, root / "d0.docx"), ("moved", root / "d1.docx", t + 0.1, root / "r1.docx"),
                 ("deleted", root / "d2.docx", t + 0.2)]
        out = []
        traces[name] = _instrumented(lambda: out.extend(_run(monitor, items, 3)), root)
        assert len(out) == 3 and all((e.operation_correlation is not None) == collect for e in out)
    assert traces["on"] == traces["off"]


# --- schema, serialization and validation ---------------------------------------

HISTORY = PathHistory("created", "modified", 3, 1.25, 0.05)
CATALOGUE = [
    OperationCorrelation(10.0, None, None, oc.NOT_OBSERVED),
    OperationCorrelation(10.0, None, None, oc.EXPIRED),
    OperationCorrelation(10.0, None, None, oc.OUT_OF_ORDER),
    OperationCorrelation(10.0, None, HISTORY),
    OperationCorrelation(5.0, None, PathHistory("moved", "modified", 2, 4.0, 1.0, "C:\\w\\old.txt")),
]
MOVES = [
    OperationCorrelation(10.0, "C:\\w\\~tmp.docx", HISTORY, None,
                         DestinationState(CachedSample(4.5, 18_342), None, oc.NOT_OBSERVED)),
    OperationCorrelation(10.0, "C:\\w\\a.txt", None, oc.NOT_OBSERVED, DestinationState(None, None, oc.EXPIRED)),
    OperationCorrelation(10.0, "C:\\w\\~tmp.docx", HISTORY, None,
                         DestinationState(None, PathHistory("deleted", "deleted", 1, 0.1, 0.1))),
]


def test_catalogue_covers_every_relationship_and_reason():
    every = CATALOGUE + MOVES
    assert {e.relationship for e in every} == oc.RELATIONSHIPS
    reasons = {e.history_missing for e in every} | {e.destination.history_missing for e in MOVES}
    assert reasons - {None} == oc.HISTORY_MISSING


@pytest.mark.parametrize("evidence", CATALOGUE + MOVES)
def test_round_trip_through_json_file_event_and_storage_format(evidence):
    data = json.loads(json.dumps(evidence.to_dict(), allow_nan=False))
    assert OperationCorrelation.from_dict(data) == evidence
    operation = "moved" if evidence.move_source else "modified"
    event = FileEvent(1.0, "C:\\w\\report.docx", operation, operation_correlation=data)
    assert event.operation_correlation == evidence
    assert list(event.to_dict()) == LEGACY_EVENT_KEYS + ["operation_correlation"]
    assert FileEvent(**json.loads(json.dumps(event.to_dict()))) == event


def test_field_order_with_all_supplementary_evidence():
    from ciphersentry.block_entropy import block_evidence, measure_sample
    from ciphersentry.file_header import HeaderEvidence, HeaderSide
    _, blocks = measure_sample(_text(1, 5000), 5000)
    header = HeaderEvidence(HeaderSide("none-recognised", 1024, 5000), HeaderSide("none-recognised", 1024, 5000))
    event = FileEvent(1.0, "a.txt", "modified", block_entropy=block_evidence(blocks, blocks, "modified"),
                      file_header=header, operation_correlation=CATALOGUE[3])
    assert list(event.to_dict()) == LEGACY_EVENT_KEYS + ["block_entropy", "file_header", "operation_correlation"]
    assert FileEvent(**json.loads(json.dumps(event.to_dict()))) == event
    assert list(FileEvent(1.0, "a.txt", "modified").to_dict()) == LEGACY_EVENT_KEYS


def _mutations():
    base = MOVES[0].to_dict()
    history = base["history"]
    yield "extra key", {**base, "note": "x"}
    yield "missing key", {k: v for k, v in base.items() if k != "relationship"}
    yield "format", {**base, "format": "operation-correlation-v2"}
    yield "collector", {**base, "collector": "lab-worker"}
    yield "relationship supplied", {**base, "relationship": oc.MOVE_WITHOUT_STATE}
    yield "window zero", {**base, "window_seconds": 0}
    yield "window bool", {**base, "window_seconds": True}
    yield "window huge", {**base, "window_seconds": 1e6}
    yield "window nan", {**base, "window_seconds": float("nan")}
    yield "empty source", {**base, "move_source": ""}
    yield "NUL source", {**base, "move_source": "C:\\w\\a\x00b"}
    yield "source without destination", {**base, "destination": None}
    yield "history and reason", {**base, "history_missing": oc.EXPIRED}
    yield "neither history nor reason", {**base, "history": None}
    yield "unknown reason", {**base, "history": None, "history_missing": "evicted"}
    yield "unknown operation", {**base, "history": {**history, "last_operation": "renamed"}}
    yield "observations zero", {**base, "history": {**history, "observations": 0}}
    yield "observations bool", {**base, "history": {**history, "observations": True}}
    yield "negative age", {**base, "history": {**history, "last_age_seconds": -0.1}}
    yield "last older than first", {**base, "history": {**history, "last_age_seconds": 2.0}}
    yield "older than window", {**base, "history": {**history, "first_age_seconds": 30.0, "last_age_seconds": 11.0}}
    yield "one observation two ops", {**base, "history": {**history, "observations": 1}}
    yield "arrival without move", {**base, "history": {**history, "arrived_by_move_from": "C:\\w\\x"}}
    yield "history extra key", {**base, "history": {**history, "pid": 4}}
    yield "entropy above 8", {**base, "destination": {**base["destination"], "cached_sample": {"entropy": 9, "file_size": 1}}}
    yield "negative size", {**base, "destination": {**base["destination"],
                                                    "cached_sample": {"entropy": 4.0, "file_size": -1}}}
    yield "size bool", {**base, "destination": {**base["destination"], "cached_sample": {"entropy": 4.0, "file_size": False}}}
    yield "destination extra key", {**base, "destination": {**base["destination"], "verified": True}}
    yield "not an object", ["operation-correlation-v1"]


@pytest.mark.parametrize("name,value", list(_mutations()), ids=[n for n, _ in _mutations()])
def test_malformed_evidence_is_refused(name, value):
    with pytest.raises((ValueError, TypeError)):
        OperationCorrelation.from_dict(value)
    with pytest.raises((ValueError, TypeError)):
        FileEvent(1.0, "C:\\w\\report.docx", "moved", operation_correlation=value)


def test_move_source_must_match_the_event_operation():
    with pytest.raises(ValueError, match="move source"):
        FileEvent(1.0, "a.txt", "modified", operation_correlation=MOVES[0])
    with pytest.raises(ValueError, match="move source"):
        FileEvent(1.0, "a.txt", "moved", operation_correlation=CATALOGUE[0])
    with pytest.raises(ValueError):
        FileEvent(1.0, "a.txt", "modified", operation_correlation="operation-correlation-v1")
    with pytest.raises(AttributeError):
        CATALOGUE[0].move_source = "x"   # immutable
    with pytest.raises(ValueError):
        CorrelationTracker(10.0, 5).observe("moved", "b", 1.0)   # a move needs its source


# --- persistence, exports, replay and trust boundaries ---------------------------

def test_sqlite_json_csv_exports_and_ablation_replay(tmp_path):
    moved = FileEvent(time.time(), "C:\\w\\report.docx", "moved", entropy_before=4.0, entropy_after=7.9,
                      operation_correlation=MOVES[0])
    plain = FileEvent(time.time(), "C:\\w\\a.txt", "modified", entropy_before=4.0, entropy_after=4.1)
    store = EventStore(tmp_path / "evidence.sqlite3")
    try:
        for event in (moved, plain):
            store.record_event(event, RiskEngine().ingest(event))
        store.export_json(tmp_path / "export.json")
        store.export_csv(tmp_path / "export.csv")
        recent = {row["path"]: row for row in store.recent_events()}
    finally:
        store.close()
    assert recent[moved.path]["operation_correlation"] == MOVES[0].to_dict()
    assert "operation_correlation" not in recent[plain.path]
    rows = json.loads((tmp_path / "export.json").read_text(encoding="utf-8"))["events"]
    by_path = {row["path"]: row for row in rows}
    assert by_path[moved.path]["operation_correlation"] == MOVES[0].to_dict()
    assert "operation_correlation" not in by_path[plain.path]
    with (tmp_path / "export.csv").open(newline="", encoding="utf-8") as handle:
        csv_rows = {row["path"]: json.loads(row["event_json"]) for row in csv.DictReader(handle)}
    assert csv_rows[moved.path]["operation_correlation"] == MOVES[0].to_dict()
    # Ablation replay validates the field strictly and scores identically with or without it.
    for index, row in enumerate(rows):
        event = ablation._event_from_row(row, index)
        original = moved if row["path"] == moved.path else plain
        assert event.operation_correlation == original.operation_correlation
        assert (RiskEngine().ingest(event).to_dict()
                == RiskEngine().ingest(replace(event, operation_correlation=None)).to_dict())
    tampered = {**by_path[moved.path], "operation_correlation": {**MOVES[0].to_dict(), "relationship": oc.REPEAT}}
    with pytest.raises(ValueError):
        ablation._event_from_row(tampered, 0)


def test_older_records_without_the_field_remain_valid():
    legacy = {"timestamp": 1.0, "path": "C:\\w\\a.txt", "operation": "moved", "pid": None,
              "process_name": "Unattributed folder activity", "entropy_before": 4.0, "entropy_after": 4.5,
              "source": "folder", "process_context": None, "attribution": "unavailable", "observed_at": 1.0}
    event = FileEvent(**legacy)
    assert event.operation_correlation is None and event.to_dict() == legacy
    assert ablation._event_from_row(dict(legacy), 0) == event


def test_lab_worker_cannot_supply_correlation_evidence():
    worker_message = asdict(FileEvent(1.0, "C:\\lab\\f.txt", "modified", pid=10, source="lab"))
    assert worker_message["operation_correlation"] is None
    assert _worker_event_fields(worker_message) is worker_message   # null: a normal worker message
    with pytest.raises(ValueError, match="operation-correlation"):
        _worker_event_fields({**worker_message, "operation_correlation": CATALOGUE[0].to_dict()})
    with pytest.raises(ValueError, match="operation-correlation"):
        _worker_event_fields({**worker_message, "operation_correlation": "anything"})


# --- frozen scoring, response and fingerprint equivalence ------------------------

@pytest.mark.parametrize("config", [RiskConfig(), RiskConfig(rules_version=RULES_EXPERIMENTAL)],
                         ids=["m3-v1", "m3b-v2-no-rules"])
def test_m3_pilot_replay_is_identical_with_and_without_correlation_evidence(config):
    records = [json.loads(Path(p).read_text(encoding="utf-8")) for p in sorted(glob.glob(str(PILOT / "runs" / "*.json")))]
    count = 0
    for record in records:
        plain_engine, enriched_engine = RiskEngine(config=config), RiskEngine(config=config)
        for index, observed in enumerate(record["observed_events"]):
            timestamp = 1_000_000.0 + observed["notification_wall_s"]
            event = FileEvent(timestamp=timestamp, path=observed["path"], operation=observed["operation"],
                              entropy_before=observed["entropy_before"], entropy_after=observed["entropy_after"],
                              source="folder", observed_at=timestamp)
            pool = MOVES if observed["operation"] == "moved" else CATALOGUE
            plain = plain_engine.ingest(event)
            enriched = enriched_engine.ingest(replace(event, operation_correlation=pool[count % len(pool)]))
            assert enriched.to_dict() == plain.to_dict()
            assert (plain.level, plain.score) == (observed["level"], observed["score"])
            for mode in ("alert_only", "simulation"):
                assert evaluate_response(enriched, mode=mode).to_dict() == evaluate_response(plain, mode=mode).to_dict()
            if index % 25 == 0:
                assert ([a.to_dict() for a in enriched_engine.latest(timestamp)]
                        == [a.to_dict() for a in plain_engine.latest(timestamp)])
            count += 1
        assert plain_engine.expired_observations == enriched_engine.expired_observations
    assert count == 1278


def test_policy_fingerprint_is_unchanged():
    assert policy_sha256(evaluation_policy("m3-v1")["policy"]) == M3_POLICY_SHA256
    assert policy_sha256(RiskConfig().to_dict()) == M3_POLICY_SHA256
    assert "correlation" not in json.dumps(RiskConfig().to_dict())


def test_correlation_evidence_alone_never_raises_alerts_or_responses(tmp_path):
    from PySide6.QtWidgets import QApplication
    from ciphersentry.controller import Controller
    QApplication.instance() or QApplication([])
    controller = Controller(tmp_path / "data")
    try:
        now = time.time()
        reference = RiskEngine(config=controller.engine.config)
        expected = []
        for index, evidence in enumerate(MOVES):
            event = FileEvent(now + index * 0.1, f"C:\\w\\r{index}.docx", "moved", operation_correlation=evidence)
            expected.append(reference.ingest(replace(event, operation_correlation=None)).to_dict())
            controller._ingest(event)
        rows = list(reversed(controller.store.recent_events()))
        assert [(row["score"], row["level"]) for row in rows] == [(e["score"], e["level"]) for e in expected]
        assert controller.settings["response_mode"] == "alert_only"
        assert all(row["response"]["action"] != "suspend_lab" for row in rows)
        assert not [a for a in controller.store.recent_actions() if a["action"].startswith(("worker_", "lab_"))]
    finally:
        controller.close()


# --- live watchdog (observational only) -------------------------------------------

def test_live_watchdog_moves_carry_their_source(tmp_path):
    root = (tmp_path / "live")
    root.mkdir()
    root = root.resolve()
    (root / "doc.txt").write_bytes(_text(50))
    events, lock = [], threading.Lock()

    def collect(event):
        with lock:
            events.append(event)
    monitor = FolderMonitor(root, collect)
    monitor.start()
    try:
        time.sleep(0.3)
        (root / "~tmp.txt").write_bytes(_noise(3000, 51))
        time.sleep(0.3)
        os.replace(root / "~tmp.txt", root / "doc.txt")
        (root / "doc.txt").rename(root / "renamed.txt")
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            with lock:
                if any(e.operation == "moved" for e in events):
                    break
            time.sleep(0.05)
        time.sleep(0.3)
    finally:
        monitor.stop()
    with lock:
        observed = list(events)
    assert observed, "no notifications were delivered"
    for event in observed:
        evidence = event.operation_correlation
        assert evidence is not None and OperationCorrelation.from_dict(evidence.to_dict()) == evidence
        if event.operation == "moved":
            assert Path(evidence.move_source).parent == root and evidence.move_source != event.path
        else:
            assert evidence.move_source is None
