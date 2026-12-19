"""M5: ETW evidence is bound to one monitoring session and one collector session.

No ETW session is started and no process is controlled. Controller tests use a
real Qt controller and FolderMonitor on a temporary folder; the harness tests
feed synthetic schema-2 JSONL (labelled synthetic/test input, not live capture).
"""
from __future__ import annotations

import io
import json
import os
import sqlite3
import time
from datetime import datetime, timedelta, timezone

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import QEventLoop
from PySide6.QtWidgets import QApplication

from ciphersentry.controller import Controller
from ciphersentry.engine import FileEvent
from ciphersentry.etw_correlation import FolderWriteCorrelation
from ciphersentry.etw_stream import EtwStreamSession
from ciphersentry.etw_watchdog_probe import CandidateMatch

SID = "0123456789abcdef0123456789abcdef"


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


def pump_until(app, predicate, seconds=5):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 30)
        if predicate():
            return
        time.sleep(0.01)
    app.processEvents()
    assert predicate(), "Qt delivery did not complete"


def start(c, app):
    c.start_monitor()
    pump_until(app, lambda: c.monitoring)


@pytest.fixture
def controller(tmp_path, app):
    instance = Controller(tmp_path / "app-data")
    root = tmp_path / "monitored"
    root.mkdir()
    instance.choose_folder(root)
    start(instance, app)
    yield instance, root
    instance.close()
    app.processEvents()


def stream_status(root, *, sid=SID, end=False):
    stream = EtwStreamSession(str(root), "test_fixture")
    stream.feed(json.dumps({
        "schema": 2, "kind": "session_start", "session_id": sid, "collector": "LiveEtwStreamer",
        "collector_version": "m5.1", "mode": "live", "root": str(root), "duration_seconds": 30,
        "operations": ["Write"], "started_utc": datetime.now(timezone.utc).isoformat()}))
    if end:
        stream.feed(json.dumps({
            "schema": 2, "kind": "session_end", "session_id": sid, "status": "completed",
            "last_write_seq": 0, "writes_emitted": 0, "queue_dropped": 0, "total_write_callbacks": 0,
            "unnamed_write_callbacks": 0, "out_of_scope_write_callbacks": 0, "events_lost": 0,
            "events_lost_source": "TraceEventSession.EventsLost", "name_cache_resets": 0,
            "failure": None, "ended_utc": datetime.now(timezone.utc).isoformat()}))
    return stream.status()


def candidate(path, *, session, sid=None, pids=(22208,), status=None, contexts=(), timestamp=None,
              operation="modified"):
    evidence = FolderWriteCorrelation(
        path=str(path), operation=operation, matched_write_count=2, unverified_event_pids=tuple(pids),
        system_pid4_writes=0, reader_prior_key_candidates=0,
        status=status or ("multiple_unverified_pids" if len(pids) > 1 else "single_unverified_pid"),
        etw_refs=(1, 2), candidate_process_context=tuple(contexts))
    return CandidateMatch(str(path), operation, evidence, monitor_session=session, etw_session_id=sid,
                          provenance="test_fixture", folder_ref=1, folder_timestamp=timestamp,
                          stream_state="active" if sid else None, known_gaps=(),
                          kernel_loss_status="unknown_until_session_end")


def actions(c, kind):
    return [json.loads(a["detail"]) for a in c.store.recent_actions(500) if a["action"] == kind]


# --- monitoring-session binding ----------------------------------------------------

def test_evidence_from_a_stopped_session_is_refused_after_restart(controller, app):
    c, root = controller
    old = c.monitor_session
    c.stop_monitor()
    start(c, app)
    assert c.monitor_session != old
    c.submit_etw_candidate(candidate(root / "a.txt", session=old))
    c.submit_etw_session_status(old, stream_status(root))
    pump_until(app, lambda: c.etw_stale_ignored == 2)
    assert c.etw_candidate_count == 0 and c.etw_session is None
    assert c.store.counts()["events"] == 0


def test_candidates_without_a_session_token_are_refused(controller, app):
    c, root = controller
    c.submit_etw_candidate(candidate(root / "a.txt", session=None))
    c.submit_etw_candidate(candidate(root / "a.txt", session=str(c.monitor_session)))
    pump_until(app, lambda: c.etw_stale_ignored == 2)
    assert c.etw_candidate_count == 0


def test_evidence_after_stop_and_after_close_is_ignored_safely(controller, app):
    c, root = controller
    session = c.monitor_session
    c.stop_monitor()
    c.submit_etw_candidate(candidate(root / "a.txt", session=session))
    pump_until(app, lambda: c.etw_stale_ignored == 1)
    c.close()
    c.submit_etw_candidate(candidate(root / "a.txt", session=session))
    c.submit_etw_session_status(session, stream_status(root))
    app.processEvents()
    assert c.etw_candidate_count == 0


# --- collector-session binding and lifecycle audit ---------------------------------------

def test_session_status_is_audited_and_binds_the_collector_session(controller, app):
    c, root = controller
    c.submit_etw_session_status(c.monitor_session, stream_status(root))
    pump_until(app, lambda: c.etw_session is not None)
    assert c.etw_session["state"] == "active" and c.etw_session["session_id"] == SID
    audited = actions(c, "etw_session_status")
    assert audited[0]["event"] == "state_changed" and audited[0]["state"] == "active"
    # A candidate from another collector session, or with no session id, is refused.
    c.submit_etw_candidate(candidate(root / "a.txt", session=c.monitor_session, sid="f" * 32))
    c.submit_etw_candidate(candidate(root / "a.txt", session=c.monitor_session, sid=None))
    pump_until(app, lambda: c.etw_stale_ignored == 2)
    c.submit_etw_candidate(candidate(root / "a.txt", session=c.monitor_session, sid=SID))
    pump_until(app, lambda: c.etw_candidate_count == 1)
    # A second collector session in the same monitoring session is refused.
    c.submit_etw_session_status(c.monitor_session, stream_status(root, sid="e" * 32))
    pump_until(app, lambda: c.etw_stale_ignored == 3)
    assert c.etw_session["session_id"] == SID
    assert c.etw_status["session"]["session_id"] == SID


def test_candidate_before_the_trailer_never_claims_completeness(controller, app):
    c, root = controller
    c.submit_etw_session_status(c.monitor_session, stream_status(root))
    pump_until(app, lambda: c.etw_session is not None)
    c.submit_etw_candidate(candidate(root / "a.txt", session=c.monitor_session, sid=SID))
    pump_until(app, lambda: c.etw_candidate_count == 1)
    early = c.etw_latest_candidate
    assert early["stream_state"] == "active" and early["known_gaps"] == []
    assert early["evidence_completeness"] == "unknown_until_stream_end"
    assert early["kernel_loss_status"] == "unknown_until_session_end"
    # Loss reported afterwards stays visible in the session's integrity audit.
    lossy = {**stream_status(root), "state": "completed_with_loss", "queue_dropped": 2,
             "known_gaps": ["queue_loss"], "collector_status": "completed"}
    c.submit_etw_session_status(c.monitor_session, lossy)
    pump_until(app, lambda: c.etw_session["state"] == "completed_with_loss")
    states = [a["state"] for a in reversed(actions(c, "etw_session_status"))]
    assert states == ["active", "completed_with_loss"]
    assert c.store.recent_etw_candidates()[0]["evidence_completeness"] == "unknown_until_stream_end"


def test_invalid_session_status_is_refused(controller, app):
    c, root = controller
    good = stream_status(root)
    for bad in ({**good, "state": "verified"}, {**good, "provenance": "verified_live"},
                {**good, "kernel_loss_status": "none"}, {**good, "writer_pid": 1}, "active"):
        c.submit_etw_session_status(c.monitor_session, bad)
    c._etw_session_status.emit("not-a-pair")
    pump_until(app, lambda: c.etw_invalid_ignored == 6)
    assert c.etw_session is None


def test_stopping_before_the_stream_ends_records_a_detached_session(controller, app):
    c, root = controller
    c.submit_etw_session_status(c.monitor_session, stream_status(root))
    pump_until(app, lambda: c.etw_session is not None)
    c.stop_monitor()
    events = [a["event"] for a in actions(c, "etw_session_status")]
    assert "detached_by_monitor_stop" in events


def test_a_completed_stream_is_not_reported_as_detached(controller, app):
    c, root = controller
    c.submit_etw_session_status(c.monitor_session, stream_status(root, end=True))
    pump_until(app, lambda: c.etw_session is not None and c.etw_session["state"] == "completed")
    c.stop_monitor()
    assert "detached_by_monitor_stop" not in [a["event"] for a in actions(c, "etw_session_status")]


# --- exactly-once scoring and linkage --------------------------------------------------

def test_candidate_links_to_the_single_scored_folder_event(controller, app):
    c, root = controller
    target = root / "report.docx"
    event = FileEvent(time.time(), str(target), "modified", source="folder", attribution="unavailable")
    c.monitor.callback(event)
    pump_until(app, lambda: c.session_events == 1)
    response_before = dict(c.current_response)
    c.submit_etw_candidate(candidate(target, session=c.monitor_session, timestamp=event.timestamp))
    pump_until(app, lambda: c.etw_candidate_count == 1)
    payload = c.etw_latest_candidate
    with sqlite3.connect(c.store.path) as db:
        ids = [row[0] for row in db.execute("SELECT id FROM events")]
    assert payload["folder_event_id"] == ids[0] and len(ids) == 1
    assert payload["risk_scored"] is False and payload["containment_authorized"] is False
    assert payload["verified_writer_pid"] is None
    assert c.session_events == 1 and c.current_response == response_before
    # A candidate for an observation that was never stored has no link.
    c.submit_etw_candidate(candidate(target, session=c.monitor_session, timestamp=event.timestamp + 99))
    pump_until(app, lambda: c.etw_candidate_count == 2)
    assert c.etw_latest_candidate["folder_event_id"] is None


def test_inconsistent_status_and_identity_claims_are_refused(controller, app):
    c, root = controller
    path = root / "a.txt"
    claim = {"pid": 22208, "name": "x.exe", "executable": None, "parent_pid": None, "create_time": None,
             "status": "available", "metadata_identity_stable": True, "pid_relation_to_event": "unknown",
             "snapshot_delay_ms": None, "event_time_identity": "established", "missing": []}
    bad = [
        # Each status case is caught by its own consistency rule (see the M5 mutation check).
        candidate(path, session=c.monitor_session, pids=(), status="single_unverified_pid"),
        candidate(path, session=c.monitor_session, pids=(22208, 31337), status="single_unverified_pid"),
        candidate(path, session=c.monitor_session, pids=(22208,), status="multiple_unverified_pids"),
        candidate(path, session=c.monitor_session, pids=(22208,), status="no_write_evidence"),
        candidate(path, session=c.monitor_session, pids=(4,)),
        candidate(path, session=c.monitor_session, contexts=(claim,)),
        candidate(path, session=c.monitor_session, operation="deleted"),
        candidate(root.parent / "outside.txt", session=c.monitor_session),
    ]
    for item in bad:
        c.submit_etw_candidate(item)
    pump_until(app, lambda: c.etw_invalid_ignored == len(bad))
    assert c.etw_candidate_count == 0


# --- harness end to end (synthetic schema-2 input, real controller and SQLite) ----------

windows_only = pytest.mark.skipif(os.name != "nt", reason="Windows ETW filesystem harness")


def _jsonl(root, target, *, started=None, end=True, root_claim=None, pid=None):
    now = datetime.now(timezone.utc)
    started = started or now
    lines = [{"schema": 2, "kind": "session_start", "session_id": SID, "collector": "LiveEtwStreamer",
              "collector_version": "m5.1", "mode": "live", "root": root_claim or str(root),
              "duration_seconds": 30, "operations": ["Write"], "started_utc": started.isoformat()}]
    for seq in (1, 2):
        lines.append({"schema": 2, "kind": "Write", "session_id": SID, "seq": seq,
                      "event_time_utc": now.isoformat(), "callback_time_utc": now.isoformat(),
                      "reported_pid": pid or os.getpid(), "file_key": "0x0000000000000001",
                      "file_object": "0x0000000000000002", "io_size": 9, "filename": str(target),
                      "details": "no-reader-prior-key-candidate"})
    if end:
        lines.append({"schema": 2, "kind": "session_end", "session_id": SID, "status": "completed",
                      "last_write_seq": 2, "writes_emitted": 2, "queue_dropped": 0,
                      "total_write_callbacks": 5, "unnamed_write_callbacks": 1,
                      "out_of_scope_write_callbacks": 2, "events_lost": 0,
                      "events_lost_source": "TraceEventSession.EventsLost", "name_cache_resets": 0,
                      "failure": None, "ended_utc": now.isoformat()})
    return io.StringIO("".join(json.dumps(line) + "\n" for line in lines)), now


def _harness(tmp_path, app):
    from ciphersentry.etw_live_controller import LiveControllerHarness
    root = tmp_path / "approved-root"
    (root / "projects").mkdir(parents=True)
    target = root / "projects" / "quarterly notes.txt"
    target.write_bytes(b"test only")
    harness = LiveControllerHarness(root, tmp_path / "audit", show_first=0)
    harness.await_ready(app)
    return harness, root, target


@windows_only
def test_harness_end_to_end_scope_mode_with_process_context(tmp_path, app):
    harness, root, target = _harness(tmp_path, app)
    c = harness.controller
    try:
        source, now = _jsonl(root, target)
        c.monitor.callback(FileEvent(now.timestamp(), str(target), "modified", source="folder",
                                     attribution="unavailable"))
        pump_until(app, lambda: c.session_events == 1)
        harness._receive(source)
        harness.finish_probe()
        pump_until(app, lambda: c.etw_candidate_count == 1)
        payload = c.etw_latest_candidate
        assert payload["status"] == "single_unverified_pid"
        assert payload["unverified_event_pids"] == [os.getpid()]
        assert payload["etw_session_id"] == SID and payload["monitor_session"] == c.monitor_session
        assert payload["provenance"] == "collector_reported_live"  # collector claim only
        assert payload["stream_state"] == "completed" and payload["known_gaps"] == []
        assert payload["evidence_completeness"] == "no_known_gaps"
        assert payload["folder_event_id"] is not None
        [context] = payload["candidate_process_context"]
        assert context["pid"] == os.getpid() and context["event_time_identity"] == "not_established"
        assert "command" not in json.dumps(context).lower()
        assert payload["verified_writer_pid"] is None and payload["containment_authorized"] is False
        # Exactly one scored observation; ETW created no FileEvent.
        assert c.session_events == 1 and c.store.counts()["events"] == 1
        states = [a["state"] for a in actions(c, "etw_session_status")]
        assert "completed" in states
        assert harness.outcome() == (0, None)
    finally:
        c.close()
        app.processEvents()


@windows_only
def test_harness_truncated_stream_is_incomplete(tmp_path, app):
    harness, root, target = _harness(tmp_path, app)
    try:
        source, _ = _jsonl(root, target, end=False)
        harness._receive(source)
        pump_until(app, lambda: harness.controller.etw_session is not None
                   and harness.controller.etw_session["state"] == "incomplete")
        code, message = harness.outcome()
        assert code == 3 and "incomplete" in message
    finally:
        harness.controller.close()
        app.processEvents()


@windows_only
@pytest.mark.parametrize("kwargs, text", [
    ({"started": datetime.now(timezone.utc) - timedelta(days=2)}, "not current"),
    ({"root_claim": r"C:\Some\Other\Root"}, "does not match"),
])
def test_harness_rejects_stale_live_streams_and_root_mismatch(tmp_path, app, kwargs, text):
    harness, root, target = _harness(tmp_path, app)
    try:
        source, _ = _jsonl(root, target, **kwargs)
        harness._receive(source)
        code, message = harness.outcome()
        assert code == 2 and text in message
        assert harness.stream.state == "rejected"
        assert harness.stream_count == 0
    finally:
        harness.controller.close()
        app.processEvents()


@windows_only
def test_harness_restart_discards_pending_evidence(tmp_path, app):
    harness, root, target = _harness(tmp_path, app)
    c = harness.controller
    try:
        first = harness.probe
        c.monitor.callback(FileEvent(time.time(), str(target), "modified", source="folder",
                                     attribution="unavailable"))
        pump_until(app, lambda: first.folder_events == 1)
        c.stop_monitor()
        c.start_monitor()
        pump_until(app, lambda: c.monitoring)
        assert harness.probe is not first and harness.probes_replaced == 1
        assert first.pending_count == 0 and first.pending_evicted == 1
        assert harness.probe.monitor_session == c.monitor_session
    finally:
        c.close()
        app.processEvents()


# --- GUI wording: integrity is reported separately and never as coverage --------------

def test_gui_stream_text_reports_integrity_without_coverage_claims(tmp_path, app):
    from ciphersentry.ui.window import MainWindow
    base = {"state": "active", "queue_dropped": None, "kernel_loss_status": "unknown_until_session_end",
            "events_lost": None}
    active = MainWindow.etw_session_text(base, stale=2)
    assert "completeness not yet known" in active and "unknown until the stream ends" in active
    assert "stale evidence ignored 2" in active
    lossy = MainWindow.etw_session_text({**base, "state": "completed_with_loss", "queue_dropped": 3,
                                         "kernel_loss_status": "reported_nonzero", "events_lost": 7})
    assert "reported loss" in lossy and "queue drops 3" in lossy and "7 events reported lost" in lossy
    unavailable = MainWindow.etw_session_text({**base, "state": "completed", "queue_dropped": 0,
                                               "kernel_loss_status": "unavailable"})
    assert "kernel event loss unavailable" in unavailable  # never shown as zero
    for state in MainWindow._ETW_STREAM_PHRASES:
        text = MainWindow.etw_session_text({**base, "state": state}).lower()
        assert not any(word in text for word in ("protected", "secure", "verified", "running"))


def test_gui_candidate_table_shows_process_name_shared_and_degraded_notes(tmp_path, app):
    from ciphersentry.ui.window import MainWindow
    c = Controller(tmp_path / "gui-data")
    window = MainWindow(c)
    try:
        payload = {"schema": 2, "kind": "etw_watchdog_candidate", "path": r"C:\lab\root\notes.txt",
                   "operation": "modified", "matched_write_count": 3, "unverified_event_pids": [22208],
                   "system_pid4_writes": 0, "reader_prior_key_candidates": 0, "shared_write_count": 2,
                   "status": "single_unverified_pid", "known_gaps": ["sequence_gap"],
                   "candidate_process_context": [{"pid": 22208, "name": "writer.exe"}],
                   "verified_writer_pid": None, "containment_authorized": False, "risk_scored": False}
        c.store.record_action("etw_candidate_observation", json.dumps(payload))
        window.navigate(1)
        assert window.etw_candidate_table.item(0, 3).text() == "22208 writer.exe (unverified)"
        detail = window.etw_candidate_table.item(0, 4).text()
        assert "2 shared with another event" in detail and "evidence degraded" in detail
        assert c.session_events == 0
    finally:
        window.close()
        app.processEvents()
