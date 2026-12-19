"""Real Qt integration: lab child control, audit persistence, and folder callbacks.

These tests pump a real Qt event loop and launch the actual worker through
QProcess. They do not replace the process or filesystem monitor with mocks.
"""

from __future__ import annotations

import json
from dataclasses import asdict
import os
import time
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import psutil
import pytest
from PySide6.QtCore import QEventLoop, QProcess
from PySide6.QtWidgets import QApplication

from ciphersentry.controller import Controller
from ciphersentry.engine import FileEvent


@pytest.fixture(scope="module")
def qt_application():
    application = QApplication.instance() or QApplication([])
    yield application


def pump_until(application, predicate, timeout=10.0, description="expected state"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        application.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 50)
        if predicate():
            return
        time.sleep(0.01)
    application.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 50)
    assert predicate(), f"Timed out waiting for {description}"


# Completion-only hang guard for the owned lab workload. Derived from the
# worker's actual launch arguments: the deliberate pauses (--files x --delay,
# 60 x 0.10 = 6.0 s) plus a fixed allowance for start-up, per-file I/O and event
# processing. Observed full runs took 7.2-15.7 s on the development host
# (M4 Step 4A/4B evidence). Bounded: a worker that never completes still fails.
LAB_COMPLETION_ALLOWANCE_SECONDS = 24.0


def lab_completion_deadline(controller) -> float:
    arguments = controller.process.arguments()
    files = int(arguments[arguments.index("--files") + 1])
    delay = float(arguments[arguments.index("--delay") + 1])
    assert 1 <= files <= 1000 and 0.01 <= delay <= 5.0, arguments
    assert files * delay <= 60.0, "Lab test workloads must stay short; review this deadline"
    return files * delay + LAB_COMPLETION_ALLOWANCE_SECONDS


def pump_for(application, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        application.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 50)
        time.sleep(0.01)


@pytest.fixture
def live_controller(tmp_path, qt_application):
    controller = Controller(tmp_path / "app-data")
    errors = []
    controller.error.connect(errors.append)
    yield controller, errors
    controller.close()
    qt_application.processEvents()
    assert not controller.lab_active
    assert not controller.monitoring


def test_suspicious_lab_is_contained_then_resumes_to_completion(live_controller, qt_application):
    controller, errors = live_controller
    controller.save_settings(75, True)
    controller.start_lab("suspicious")
    completion_deadline = lab_completion_deadline(controller)
    pump_until(qt_application, lambda: controller.lab["status"] in {"Contained", "Failed"}, 6, "automatic containment")
    assert controller.lab["status"] == "Contained", errors
    paused_count = controller.lab["completed"]
    assert 0 < paused_count < 60
    assert controller.lab["files_at_containment"] == paused_count
    assert controller.lab["peak_score"] >= controller.settings["threshold"]
    assert controller.containment.is_suspended(controller.lab["pid"])
    # M6: the triggering decision records permission and the actual OS outcome separately.
    suspended_rows = [row for row in controller.store.recent_events(200)
                      if (row["response"] or {}).get("outcome") == "suspended"]
    assert len(suspended_rows) == 1
    assert {key: suspended_rows[0]["response"]["containment"][key]
            for key in ("requested", "permitted", "attempted", "succeeded", "failed")} == {
        "requested": True, "permitted": True, "attempted": True, "succeeded": True, "failed": False}
    assert controller.lab["suspension_attempts"] == 1 and controller.lab["suspension_failures"] == 0
    root = Path(controller.lab["root"])
    before = {str(path): path.stat().st_mtime_ns for path in root.rglob("sample-*")}
    pump_for(qt_application, 0.25)
    after = {str(path): path.stat().st_mtime_ns for path in root.rglob("sample-*")}
    assert before == after
    assert controller.lab["completed"] == paused_count

    controller.resume_lab()
    pump_until(qt_application, lambda: not controller.lab_active, completion_deadline, "resumed worker to finish")
    assert controller.lab["status"] == "Completed", errors
    assert controller.lab["completed"] == 60
    assert controller.lab["released"] is True
    assert controller.lab["files_at_containment"] == paused_count
    assert controller.store.counts()["events"] == 60
    action_names = [row["action"] for row in controller.store.recent_actions()]
    assert "worker_suspended" in action_names
    assert "worker_resumed" in action_names
    results = [json.loads(line) for line in (controller.data_dir / "lab-results.jsonl").read_text(encoding="utf-8").splitlines()]
    assert results[-1]["status"] == "Completed"
    assert results[-1]["files_at_containment"] == paused_count
    assert errors == []


def test_new_run_does_not_inherit_the_previous_workers_release(live_controller, qt_application):
    """M6: a release applies to one worker instance only; a new verified run starts unreleased."""
    controller, errors = live_controller
    controller.save_settings(75, True)
    controller.start_lab("suspicious")
    completion_deadline = lab_completion_deadline(controller)
    pump_until(qt_application, lambda: controller.lab["status"] in {"Contained", "Failed"}, 6, "first containment")
    assert controller.lab["status"] == "Contained", errors
    first = (controller.lab["pid"], controller.lab["process_context"]["create_time"])
    controller.resume_lab()
    assert controller.lab["released"] is True
    pump_until(qt_application, lambda: not controller.lab_active, completion_deadline, "released worker to finish")
    assert controller.lab["status"] == "Completed" and controller.lab["suspension_attempts"] == 1

    controller.start_lab("suspicious")
    assert controller.lab["released"] is False and controller.lab["released_at"] is None
    assert controller.lab["suspension_attempts"] == 0
    completion_deadline = lab_completion_deadline(controller)
    pump_until(qt_application, lambda: controller.lab["status"] in {"Contained", "Failed"}, 6, "second containment")
    assert controller.lab["status"] == "Contained", errors
    second = (controller.lab["pid"], controller.lab["process_context"]["create_time"])
    assert second != first                                       # a different process instance
    assert controller.lab["released"] is False and controller.lab["suspension_attempts"] == 1
    controller.resume_lab()
    pump_until(qt_application, lambda: not controller.lab_active, completion_deadline, "second worker to finish")
    assert controller.lab["status"] == "Completed", errors
    assert errors == []


def test_benign_lab_completes_without_automatic_intervention(live_controller, qt_application):
    controller, errors = live_controller
    controller.start_lab("benign")
    pump_until(qt_application, lambda: controller.lab["status"] in {"Completed", "Failed", "Contained"} and not controller.lab_active, 10, "benign workload completion")
    assert controller.lab["status"] == "Completed", errors
    assert controller.lab["completed"] == 60
    assert controller.lab["peak_score"] < controller.settings["threshold"]
    assert controller.lab["contained_at"] is None
    assert controller.lab["first_high_at"] is None
    assert controller.store.counts()["events"] == 60
    assert "worker_suspended" not in [row["action"] for row in controller.store.recent_actions()]
    assert errors == []


def test_folder_events_reach_ui_thread_and_persist_without_attribution(live_controller, qt_application, tmp_path):
    controller, errors = live_controller
    folder = tmp_path / "watched-documents"
    folder.mkdir()
    document = folder / "document.txt"
    document.write_bytes(b"A" * 8192)
    controller.choose_folder(folder)
    controller.start_monitor()
    pump_until(qt_application, lambda: controller.monitoring, 5, "folder monitor readiness")
    assert controller.monitor.baseline_count == 1
    document.write_bytes(bytes(range(256)) * 32)
    pump_until(qt_application, lambda: controller.session_events > 0, 5, "persisted folder event")
    rows = controller.store.recent_events()
    changed = next(row for row in rows if row["path"] == str(document))
    assert changed["pid"] is None
    assert changed["source"] == "folder"
    assert changed["entropy_before"] == 0.0
    assert changed["entropy_after"] == 8.0
    assert changed["assessment"]["eligible_for_containment"] is False
    controller.stop_monitor()
    assert not controller.monitoring
    pump_for(qt_application, 0.1)
    stopped_count = controller.session_events
    document.write_text("Changed after stopping monitor", encoding="utf-8")
    pump_for(qt_application, 0.15)
    assert controller.session_events == stopped_count
    assert errors == []


def test_close_stops_suspended_child_and_closes_audit_store(live_controller, qt_application):
    controller, errors = live_controller
    controller.save_settings(75, True)
    controller.start_lab("suspicious")
    pump_until(qt_application, lambda: controller.lab["status"] in {"Contained", "Failed"}, 6, "suspended worker before close")
    assert controller.lab["status"] == "Contained", errors
    pid = controller.lab["pid"]
    controller.close()
    qt_application.processEvents()
    assert controller.process.state() == QProcess.ProcessState.NotRunning
    assert not psutil.pid_exists(pid)
    assert controller.lab["status"] == "Stopped"
    assert controller._closed is True
    controller.close()  # Idempotent close must not touch the closed SQLite handle.
    assert errors == []


def test_default_alert_only_reports_high_risk_without_containment(live_controller, qt_application):
    controller, errors = live_controller
    assert controller.settings["response_mode"] == "alert_only"
    controller.start_lab("suspicious")
    completion_deadline = lab_completion_deadline(controller)
    pump_until(qt_application, lambda: controller.lab["status"] in {"Completed", "Failed"} and not controller.lab_active,
               completion_deadline)
    assert controller.lab["status"] == "Completed", errors
    assert controller.lab["completed"] == 60
    assert controller.lab["peak_score"] >= 75
    assert controller.lab["first_high_at"] is not None
    assert controller.lab["first_event_at"] is not None
    assert controller.lab["contained_at"] is None
    assert "worker_suspended" not in [row["action"] for row in controller.store.recent_actions()]
    alerts = controller.store.recent_alerts()
    assert any(row["level"] == "High" and row["response_action"] == "alert_only" for row in alerts)
    assert len(alerts) == 2, "One Uncertain and one High alert, not an alert per file"
    row = controller.store.recent_events(1)[0]
    assert row["process_context"]["create_time"] > 0
    assert row["pid"] == controller.lab["pid"] == row["process_context"]["pid"]
    assert controller.lab["launch_pid"] is not None
    assert row["attribution"] == "cooperative_lab"
    assert row["response"]["allowed"] is False
    controller.acknowledge_alert(alerts[0]["id"])
    assert controller.store.counts()["open_alerts"] == 1
    assert len([r for r in controller.store.recent_actions() if r["action"] == "alert_acknowledged"]) == 1
    assert errors == []


@pytest.mark.parametrize("fault", ["event_pid", "creation_time", "duplicate_ready", "premature_complete",
                                   "file_header", "operation_correlation", "block_entropy", "chi_square",
                                   "event_not_object"])
def test_invalid_worker_protocol_fails_closed_and_preserves_evidence(
        live_controller, qt_application, monkeypatch, fault):
    controller, errors = live_controller
    controller.start_lab("benign")
    pump_until(qt_application, lambda: controller.lab["completed"] >= 1)
    assert controller.pause_lab()
    accepted = controller.store.counts()["events"]
    pid = controller.lab["pid"]
    message = {
        "type": "event", "pid": pid,
        "create_time": controller.lab["process_context"]["create_time"],
        "total": 60, "completed": controller.lab["completed"] + 1,
        "event": asdict(controller.recent[0][0]),
    }
    if fault == "event_pid":
        message["event"]["pid"] = os.getpid()
    elif fault == "creation_time":
        message["create_time"] -= 1
    elif fault == "duplicate_ready":
        message["type"] = "ready"
    elif fault == "file_header":
        # Folder-monitor header evidence cannot come from the worker, even when valid.
        assert message["event"]["file_header"] is None
        message["event"]["file_header"] = {
            "format": "file-header-v1", "collector": "folder-monitor",
            "before": None, "before_missing": "not_in_baseline",
            "after": {"signature": "none-recognised", "bytes_examined": 8, "file_size": 8,
                      "coverage": "size-matched-short-sample"},
            "after_missing": None, "comparison": "not-comparable-missing"}
    elif fault == "operation_correlation":
        # Folder-monitor correlation evidence cannot come from the worker, even when valid.
        assert message["event"]["operation_correlation"] is None
        message["event"]["operation_correlation"] = {
            "format": "operation-correlation-v1", "collector": "folder-monitor", "window_seconds": 10.0,
            "move_source": None, "history": None, "history_missing": "not-observed", "destination": None,
            "relationship": "no-recent-observation-of-path"}
    elif fault == "block_entropy":
        # Folder-monitor block evidence cannot come from the worker, even when valid (M3B Step 3A).
        assert message["event"]["block_entropy"] is None
        message["event"]["block_entropy"] = {
            "format": "block-entropy-v1", "block_size": 4096,
            "before": None, "before_missing": "not_in_baseline",
            "after": {"file_size": 8, "sample_bytes": 8, "short_read": False, "entropy": [3.0]},
            "after_missing": None, "blocks": None, "summary": None}
        FileEvent(**message["event"])  # well formed: refused for its provenance, not its format
    elif fault == "chi_square":
        # Folder-monitor chi-square evidence cannot come from the worker, even when valid.
        assert message["event"]["chi_square"] is None
        message["event"]["chi_square"] = {
            "format": "chi-square-v1", "collector": "folder-monitor", "degrees_of_freedom": 255,
            "minimum_sample_bytes": 1280, "p_threshold": 0.01,
            "before": None, "before_missing": "not_in_baseline",
            "after": {"status": "below-minimum-sample", "sample_bytes": 8, "file_size": 8, "short_read": False,
                      "statistic": None, "p_value": None, "log10_p_value": None, "uniformity": None},
            "after_missing": None, "comparison": "not-comparable-missing", "sample_lengths_equal": None}
        FileEvent(**message["event"])  # well formed: refused for its provenance, not its format
    elif fault == "event_not_object":
        message["event"] = ["not", "an", "object"]
    else:
        message.update(type="complete", completed=60, root=controller.lab["root"],
                       scenario="benign", elapsed=1)
    # Feed a rejected message and a trailing success claim through the real
    # controller parser. Neither may create trusted evidence or hide the failure.
    wire = (json.dumps(message) + '\n' + json.dumps({"type": "complete", "completed": 60}) + '\n').encode()
    with monkeypatch.context() as patcher:
        patcher.setattr(controller.process, "readAllStandardOutput", lambda: wire)
        controller._read_lab()
    pump_until(qt_application, lambda: not controller.lab_active)
    assert controller.lab["status"] == "Failed"
    assert controller.store.counts()["events"] == accepted
    assert any("Invalid worker response" in error for error in errors)
    assert not psutil.pid_exists(pid)
    result = json.loads((controller.data_dir / "lab-results.jsonl").read_text().splitlines()[-1])
    assert result["status"] == "Failed"
    assert "Invalid worker response" in result["error"]


def test_worker_exit_without_handshake_or_evidence_is_not_completed(live_controller):
    controller, errors = live_controller
    controller.lab["status"] = "Starting"
    controller._lab_finished(0, QProcess.ExitStatus.NormalExit)
    assert controller.lab["status"] == "Failed"
    assert controller.store.counts()["events"] == 0
    assert errors


@pytest.mark.parametrize("failure", ["ancestry", "metadata"])
def test_failed_worker_registration_never_authorizes_fixture_modifications(
        live_controller, qt_application, monkeypatch, failure):
    from ciphersentry import controller as controller_module
    from ciphersentry.process_identity import OwnedProcessLaunch, ProcessIdentityError

    controller, errors = live_controller
    if failure == "ancestry":
        def reject(*args):
            raise ProcessIdentityError("Test: worker ancestry changed")
        monkeypatch.setattr(OwnedProcessLaunch, "verify_worker", reject)
    else:
        collect = controller_module.collect_process_context

        def missing(*args, **kwargs):
            context = collect(*args, **kwargs)
            context["executable"] = None
            return context
        monkeypatch.setattr(controller_module, "collect_process_context", missing)
    controller.start_lab("suspicious")
    pump_until(qt_application, lambda: not controller.lab_active)
    assert controller.lab["status"] == "Failed"
    assert controller.lab["completed"] == 0
    assert controller.store.counts()["events"] == 0
    assert len(list((controller.data_dir / "lab").rglob("sample-*.txt"))) == 60
    assert list((controller.data_dir / "lab").rglob("*.locked-demo")) == []
    assert "Invalid worker response" in controller.lab["error"]
    assert errors


def test_legacy_automatic_policy_is_migrated_to_alert_only(tmp_path, qt_application):
    root = tmp_path / "legacy"
    root.mkdir()
    (root / "settings.json").write_text(json.dumps({"threshold": 75, "auto_contain": True}))
    controller = Controller(root)
    try:
        assert controller.settings["response_mode"] == "alert_only"
        assert controller.settings["auto_contain"] is False
        assert controller.store.recent_actions()[0]["action"] == "settings_migration"
        controller.save_settings(80, True)
    finally:
        controller.close()
    reopened = Controller(root)
    try:
        assert reopened.settings["response_mode"] == "simulation"
        assert reopened.engine.config.high_threshold == 80
    finally:
        reopened.close()


def test_monitor_failures_are_persisted_and_invalid_policy_does_not_replace_settings(live_controller):
    controller, errors = live_controller
    controller._on_monitor_warning("Coverage incomplete: test backlog overflow")
    assert "Coverage incomplete" in controller.store.recent_actions()[0]["detail"]
    before = controller.settings.copy()
    with pytest.raises(ValueError):
        controller.save_settings(20, True)  # Below the uncertainty threshold.
    assert controller.settings == before
