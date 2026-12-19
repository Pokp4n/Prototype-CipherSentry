"""M7-C.3 Simulation Lab: presentation of the existing controlled lab.

Test names carry the acceptance-criterion IDs from the M7-C.3 preparation package (SL-A functional
fidelity, SL-B truthful presentation, SL-C usability, SL-D preservation). Synthetic ``LabView`` and
lab-dict fixtures drive the presentation; one existing harmless workload (ZIP creation, alert-only,
temporary data folder) confirms the live binding, as in ``test_ui.py``."""
from __future__ import annotations

import ast
import os
from pathlib import Path
import re
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import QEventLoop, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLabel, QPushButton, QScrollArea, QWidget

from ciphersentry import lab_worker
from ciphersentry.controller import Controller
from ciphersentry.ui import simulation as sim
from ciphersentry.ui.explanations import forbidden_terms_in
from ciphersentry.ui.simulation_page import LabGauge, SimulationLabPage
from ciphersentry.ui.theme import STYLESHEET
from ciphersentry.ui.window import MainWindow

REPO = Path(__file__).resolve().parents[1]
LAB_ACTIONS = ["start_lab", "pause_lab", "resume_lab", "stop_lab"]
OTHER_ACTIONS = ["start_monitor", "stop_monitor", "choose_folder", "save_settings", "select_detection_policy",
                 "acknowledge_alert", "export"]
ALIASES = ("suspicious_button", "benign_button", "compression_button", "pause_button", "resume_button",
           "stop_button", "lab_status", "lab_gauge", "lab_description", "lab_progress", "lab_progress_label",
           "lab_path_label", "lab_mode_label", "release_note", "latency_card", "impact_card", "peak_card")
STATUSES = ["Idle", "Starting", "Running", "Contained", "Completed", "Stopped", "Failed", "Unexpected"]
POLICY_A = {"name": "A", "fingerprint": "dce51df451e15491ee075618bfe0c09c9268f8f8343686ce9102477f85d6bc97",
            "experimental": False, "process_action_possible": False}
POLICY_D = {"name": "D", "fingerprint": "77cb2e13bbc8c45924dfe04e321bb39bd79c30d71e97ce384aab9cac141e48a9",
            "experimental": True, "process_action_possible": False}
EXTRA_FORBIDDEN = ("accuracy is", "detection rate", "prevented", "ransomware stopped", "infection",
                   "automatic suspension succeeded", "design reference", "layout-only", "%")


def view(**values) -> sim.LabView:
    return sim.LabView(**values)


def legacy_rules(status: str, active: bool) -> tuple[bool, bool, bool, bool]:
    """MainWindow.refresh_lab enable rules at 9f053cf (run, pause, release, stop)."""
    return (not active, active and status == "Running", active and status == "Contained", active)


def sample_views() -> list[sim.LabView]:
    """A matrix of recorded states for the vocabulary and layout checks."""
    views = []
    for status in STATUSES:
        for released in (False, True):
            for high in (None, 12.5):
                views.append(view(status=status, scenario="suspicious", released=released, active=status != "Idle",
                                  first_event_at=12.0 if status != "Idle" else None, first_high_at=high,
                                  suspension_attempts=1 if released else 0,
                                  suspension_failures=1 if status == "Running" and not released else 0,
                                  last_containment_error="identity revalidation failed: C:\\Users\\Analyst\\x.txt",
                                  error="Worker failed at C:\\Users\\Analyst\\lab\\run-1" if status == "Failed" else "",
                                  policy_name="D" if high else None, process_action_possible=bool(released)))
    return views


# --- pure model (Qt-free) -------------------------------------------------------------------------


def test_sl_a1_scenarios_are_exactly_the_existing_workloads():
    assert [s.key for s in sim.SCENARIOS] == ["suspicious", "benign", "compression"]
    source = (REPO / "ciphersentry" / "lab_worker.py").read_text(encoding="utf-8")
    assert '{"suspicious", "benign", "compression"}' in source
    assert lab_worker.main is not None
    controller_source = (REPO / "ciphersentry" / "controller.py").read_text(encoding="utf-8")
    assert 'if scenario not in {"suspicious", "benign", "compression"}' in controller_source
    assert sim.SCENARIO_BY_KEY["compression"].progress_unit == "ZIP archives created"
    assert sim.SCENARIO_BY_KEY["compression"].name == "Legitimate ZIP creation"


@pytest.mark.parametrize("status", STATUSES)
@pytest.mark.parametrize("active", [False, True])
@pytest.mark.parametrize("released", [False, True])
def test_sl_a2_enable_rules_equal_pre_c3_rules(status, active, released):
    state = sim.controls(view(status=status, active=active, released=released))
    assert (state.run, state.pause, state.release, state.stop) == legacy_rules(status, active)


def test_sl_b1_status_chip_mapping():
    expected = {"Idle": ("Ready", "neutral"), "Starting": ("Starting", "info"), "Running": ("Running", "info"),
                "Contained": ("Temporarily paused", "warning"), "Completed": ("Completed", "success"),
                "Stopped": ("Stopped", "neutral"), "Failed": ("Failed", "danger")}
    for status, chip in expected.items():
        assert sim.chip(view(status=status)) == chip
    assert sim.chip(view(status="Running", released=True)) == ("Released · running", "info")
    # "Ready" is only the idle label; it never replaces an active, failed or terminal state (OD-C3-3).
    for status in expected:
        if status != "Idle":
            assert sim.chip(view(status=status, released=True))[0] != "Ready"
    assert sim.chip(view(status="Mystery")) == ("Mystery", "neutral")
    assert len(sim.chip(view(status="X" * 200))[0]) <= sim.STATUS_LIMIT
    assert sim.status_message(view(status="Mystery")) == ""


def test_sl_b2_missing_assessment_is_not_a_zero_score():
    idle = sim.peak_metric(view())
    assert (idle.value, idle.caption) == ("—", sim.NO_RUN_YET)
    waiting = sim.peak_metric(view(status="Running", active=True, scenario="benign"))
    assert (waiting.value, waiting.suffix, waiting.caption) == ("—", "", sim.NO_ASSESSMENT)
    failed = sim.peak_metric(view(status="Failed", scenario="benign"))
    assert (failed.value, failed.caption) == ("—", sim.NO_ASSESSMENT_RECORDED)
    genuine = sim.peak_metric(view(status="Completed", scenario="compression", first_event_at=1.0, peak_score=0))
    assert (genuine.value, genuine.suffix, genuine.caption) == ("0", "/ 100", sim.PEAK_DEFINITION)
    assert "not a probability" in sim.PEAK_DEFINITION and "infection" not in sim.PEAK_DEFINITION
    assert sim.gauge_unavailable_text(view()) == sim.NO_RUN_YET
    for status in ("Starting", "Running", "Contained", "Mystery"):
        assert sim.gauge_unavailable_text(view(status=status)) == sim.NO_ASSESSMENT == "No assessment yet"
    for status in ("Completed", "Stopped", "Failed"):
        assert sim.gauge_unavailable_text(view(status=status)) == "No assessment recorded"


def test_sl_b3_latency_only_with_both_recorded_timestamps():
    both = sim.latency_metric(view(status="Running", first_event_at=100.0, first_high_at=100.614))
    assert (both.value, both.caption) == ("0.61 s", sim.LATENCY_DEFINITION)
    assert sim.latency_metric(view(status="Running", first_event_at=100.0, first_high_at=99.0)).value == "0.00 s"
    assert sim.latency_metric(view()).caption == sim.NO_RUN_YET
    assert sim.latency_metric(view(status="Running", first_event_at=1.0)).caption == sim.NO_HIGH_YET
    for status in ("Completed", "Stopped", "Failed"):
        metric = sim.latency_metric(view(status=status, first_event_at=1.0))
        assert (metric.value, metric.caption) == ("—", sim.NO_HIGH_RECORDED)
    assert sim.latency_metric(view(status="Running", first_high_at=5.0)).value == "—"


def test_sl_b4_progress_while_paused_is_labelled_as_last_recorded_not_a_snapshot():
    never = sim.paused_metric(view(status="Completed"))
    assert (never.value, never.caption) == ("—", sim.NOT_PAUSED)
    assert sim.paused_metric(view()).caption == sim.NO_RUN_YET
    paused = sim.paused_metric(view(status="Contained", files_at_containment=7, total=60))
    assert (paused.value, paused.suffix) == ("7", "/ 60")
    assert "last recorded while paused" in paused.caption and "not a fixed snapshot" in paused.caption
    for misleading in ("at the moment", "saved", "protected", "files prevented"):
        assert misleading not in (sim.PROGRESS_PAUSED_TITLE + paused.caption).lower()


def test_sl_b4_elapsed_only_while_the_run_is_active():
    for status in ("Starting", "Running", "Contained"):
        text = sim.elapsed_text(view(status=status, active=True, elapsed=12.4))
        assert text == "Time since launch: 12 s (this computer's clock)"
        assert sim.elapsed_text(view(status=status, active=False, elapsed=12.4)) == ""
    for status in ("Idle", "Completed", "Stopped", "Failed", "Mystery"):
        # Includes a finished run whose process is still exiting (active): never a final duration.
        assert sim.elapsed_text(view(status=status, active=True, elapsed=6.2)) == ""
    assert sim.elapsed_text(view(status="Running", active=True, elapsed=None)) == ""


def test_sl_b5_b6_configuration_rows():
    a = dict(sim.configuration_rows(sim.lab_view({}, False, POLICY_A, "alert_only")))
    assert a["Detection policy (current)"] == "A · fingerprint dce51df451e1…"
    assert a["Configured response"] == "Alert-only"
    assert a["Effective automatic response"].startswith("Alert-only: no automatic process action")
    assert "Policy D" not in a
    possible = dict(sim.configuration_rows(sim.lab_view({}, False, {**POLICY_A, "process_action_possible": True},
                                                        "simulation")))
    assert possible["Configured response"] == "Simulation (explicit opt-in in Settings)"
    assert possible["Effective automatic response"].startswith("Automatic pause possible for the verified lab worker")
    d = dict(sim.configuration_rows(sim.lab_view({}, False, POLICY_D, "simulation")))
    assert d["Detection policy (current)"] == "D · experimental · fingerprint 77cb2e13bbc8…"
    assert d["Configured response"].startswith("Simulation")
    assert d["Effective automatic response"].startswith("Alert-only")
    assert d["Policy D"] == sim.POLICY_D_NOTE and "chi-square" in d["Policy D"]
    custom = dict(sim.configuration_rows(sim.lab_view({}, False, {"name": None, "fingerprint": "abcdef0123456789",
                                                                  "experimental": False,
                                                                  "process_action_possible": False}, "simulation")))
    assert custom["Detection policy (current)"].startswith("Custom configuration (not a registered policy)")
    assert custom["Effective automatic response"].startswith("Alert-only")


def test_sl_b5_effective_response_is_the_backend_value_not_re_derived():
    # A simulation preference never implies an automatic pause: only the backend flag does (ESR-1 R-1).
    rows = dict(sim.configuration_rows(view(response_mode="simulation", policy_name="A",
                                            process_action_possible=False)))
    assert rows["Effective automatic response"].startswith("Alert-only")


def test_sl_b7_pause_outcome_rows_are_recorded_values_without_attribution():
    assert sim.outcome_rows(view(status="Running")) == []
    released_at = time.mktime((2026, 12, 17, 10, 5, 9, 0, 0, -1))
    rows = dict(sim.outcome_rows(view(status="Running", released=True, released_at=released_at,
                                      suspension_attempts=2, suspension_failures=1,
                                      last_containment_error="the suspend attempt failed: C:\\Users\\Analyst\\a.txt")))
    assert rows["Pause attempts (manual and automatic combined)"] == "2"
    assert rows["Pause requests that did not take effect"] == "1"
    assert "C:\\Users" not in rows["Last pause error"] and "a.txt" in rows["Last pause error"]
    assert rows["Released by you"] == "Yes · 10:05:09"
    text = " ".join(f"{k} {v}" for k, v in rows.items()).lower()
    assert "automatic pause succeeded" not in text and "automatically paused" not in text


def test_sl_b8_recorded_errors_are_shown_bounded_and_path_reduced():
    message = sim.status_message(view(status="Failed", error="Worker exited at C:\\Users\\Analyst\\lab\\run-9 " + "x" * 900))
    assert message.startswith("The run did not complete. Recorded error: ")
    assert "C:\\Users" not in message and "run-9" in message
    assert len(message) < 400
    assert sim.status_message(view(status="Failed")) == "The run did not complete. No error detail was recorded."
    assert sim.message_tone(view(status="Failed")) == "danger"
    # An attempted pause that failed (the controller counts the attempt and the failure).
    failure = sim.status_message(view(status="Running", first_event_at=1.0, suspension_attempts=1,
                                      suspension_failures=1,
                                      last_containment_error="the suspend attempt failed: denied"))
    assert failure.endswith("A pause request did not take effect. "
                            "Last recorded error: the suspend attempt failed: denied.")
    assert "success" not in failure.lower()
    # A request stopped before any attempt (identity revalidation failed): never described as an attempt.
    refused = sim.status_message(view(status="Running", first_event_at=1.0, suspension_failures=1,
                                      last_containment_error="identity revalidation failed before any attempt: x"))
    assert refused.endswith("A pause request did not take effect and no pause action was attempted. "
                            "Last recorded error: identity revalidation failed before any attempt: x.")
    assert "pause attempt did not" not in refused
    assert sim.status_message(view(status="Running", suspension_failures=1)).endswith(
        "A pause request did not take effect and no pause action was attempted.")
    assert sim.message_tone(view(status="Running", suspension_failures=1)) == "danger"


# CI-C3-1: CI run #40 (Ubuntu) showed a recorded error whose lab folder was a POSIX temporary directory followed by
# Windows-style separators; the shared drive-letter rule did not reduce it. Synthetic, harmless path strings only.
CI40_MIXED = "/tmp/pytest-of-runner/pytest-0/simulation0/data\\lab"
PATH_CASES = [
    ("C:\\Users\\Analyst\\AppData\\Local\\CipherSentry\\data\\lab", "\\"),      # Windows
    ("C:/Users/Analyst/AppData/Local/CipherSentry/data/lab", "/"),             # Windows, forward slashes
    ("C:\\\\Users\\\\Analyst\\\\data\\\\lab", "\\\\"),                          # Windows, escaped repr
    ("/tmp/pytest-of-runner/pytest-0/simulation0/data/lab", "/"),              # POSIX
    (CI40_MIXED, "\\"),                                                        # mixed, exactly as in CI #40
    ("/home/Analyst User/.local/share/CipherSentry/lab", "/"),                 # POSIX, space in a directory name
]


def shown_errors(error: str) -> list[str]:
    """Every place the model displays a recorded error: Failed message, pause message, outcome row."""
    pause = view(status="Running", suspension_failures=1, last_containment_error=error)
    return [sim.status_message(view(status="Failed", error=error)), sim.status_message(pause),
            dict(sim.outcome_rows(pause))["Last pause error"]]


@pytest.mark.parametrize("directory,separator", PATH_CASES)
def test_sl_b8_ci_c3_1_paths_reduced_for_windows_posix_and_mixed_separators(directory, separator):
    error = f"Worker exited without a validated completion in {directory}{separator}run-1"
    texts = shown_errors(error)
    for text in texts:
        assert directory not in text and directory.replace("\\\\", "\\") not in text, text
        assert "run-1" in text, text
    # The meaning is kept: the same sentence, with the folder reduced to the run identifier.
    assert texts[0] == ("The run did not complete. Recorded error: "
                        "Worker exited without a validated completion in …\\run-1.")
    assert texts[2] == "Worker exited without a validated completion in …\\run-1"


def test_sl_b8_ci_c3_1_quoted_long_and_non_path_text():
    quoted = shown_errors("Permission denied: '/tmp/pytest-of-runner/pytest-0/simulation0/data/lab/run-1'")
    assert all("/tmp/" not in text and "'…\\run-1'" in text for text in quoted)
    # The 300-character bound still applies after reduction, and the folder is never shown.
    long = sim.status_message(view(status="Failed", error="Worker exited after " + "x" * 400
                                   + f" in {CI40_MIXED}\\run-1 and " + "y" * 400))
    detail = long.removeprefix("The run did not complete. Recorded error: ")
    assert len(detail.rstrip(".")) <= sim.ERROR_LIMIT and "/tmp/" not in long and "pytest-of-runner" not in long
    # Slashes that do not start an absolute path are left alone.
    for plain in ("progress 3/60 files; retry and/or stop / restart", "taskkill /F was not used", "ratio 1/2"):
        assert sim.status_message(view(status="Failed", error=plain)) == (
            f"The run did not complete. Recorded error: {plain}.")
    for text in quoted + [long]:
        assert forbidden_terms_in(text) == [], text


def test_sl_b8_ci_c3_1_windows_error_presentation_unchanged():
    """For drive-letter paths and path-free text the display equals the accepted shared rule exactly."""
    from ciphersentry.ui.explanations import bounded, redact_error
    for error in ("Worker exited at C:\\Users\\Analyst\\lab\\run-9 " + "x" * 900,
                  "[WinError 5] Access is denied: 'C:\\Users\\Analyst\\lab\\run-2\\a.txt'",
                  "Worker exited in C:/Users/Analyst/lab/run-3", "the suspend attempt failed: denied",
                  "identity revalidation failed before any attempt: worker identity changed"):
        expected = bounded(redact_error(error), sim.ERROR_LIMIT).rstrip(".")
        assert sim.status_message(view(status="Failed", error=error)) == (
            f"The run did not complete. Recorded error: {expected}.")


def test_sl_b_status_message_rules():
    assert sim.status_message(view()).startswith("Choose one of the three controlled workloads.")
    assert "Nothing runs until you select Run scenario" in sim.status_message(view())
    assert sim.status_message(view(status="Starting")).startswith("Preparing generated fixtures")
    assert "temporarily paused" in sim.status_message(view(status="Contained"))
    assert sim.status_message(view(status="Running", released=True, first_high_at=3.0)).startswith("You released")
    alert_only = sim.status_message(view(status="Running", first_high_at=3.0))
    assert alert_only == ("A High assessment was recorded. The effective response is alert-only, so no automatic "
                          "pause is attempted.")
    possible = sim.status_message(view(status="Running", first_high_at=3.0, process_action_possible=True))
    assert "No pause has been attempted" in possible and "Security Alerts" in possible
    assert sim.status_message(view(status="Running")) == "Running. No High assessment has been recorded in this run yet."
    completed = sim.status_message(view(status="Completed", released=True))
    assert completed == ("Completed all 60 operations. Released during the run. Results describe this controlled "
                         "demonstration only.")
    assert sim.status_message(view(status="Stopped", pid=4321)).startswith("You stopped CipherSentry's own verified")
    assert sim.status_message(view(status="Stopped")).startswith("You stopped the run before the worker was verified")


def test_sl_b9_b10_vocabulary_and_no_mockup_values():
    texts = sim.all_templates()
    for item in sample_views():
        texts += [sim.status_message(item), sim.chip(item)[0], sim.title(item), *sim.progress(item)[:2],
                  sim.worker_detail(item), sim.run_folder(item), sim.elapsed_text(item)]
        texts += [value for row in (sim.configuration_rows(item) + sim.outcome_rows(item)) for value in row]
        texts += [part for metric in (sim.latency_metric(item), sim.paused_metric(item), sim.peak_metric(item))
                  for part in (metric.value, metric.suffix, metric.caption)]
    for text in texts:
        assert forbidden_terms_in(text) == [], text
        lowered = text.lower()
        for term in EXTRA_FORBIDDEN:
            assert term not in lowered, (term, text)
    assert "lab-results.jsonl" in sim.PROVENANCE and "settings at completion" in sim.PROVENANCE
    assert "does not measure detection accuracy" in sim.LIMITATION
    assert "EVALUATION_PLAN" not in " ".join(texts)
    for sample in ("0.60s", "90/100", "12/60", "15/100"):
        assert sample not in " ".join(texts)


def test_sl_b_worker_detail_and_title():
    assert sim.title(view()) == sim.NO_SCENARIO
    assert sim.title(view(scenario="compression")) == "Legitimate ZIP creation"
    assert sim.title(view(scenario="other")) == sim.UNKNOWN_SCENARIO
    assert sim.worker_detail(view()) == "A new disposable lab folder is created for every run."
    assert sim.run_folder(view()) == ""
    recorded = view(pid=4321, root="C:\\Users\\Analyst\\data\\lab\\ciphersentry-run-1")
    assert sim.worker_detail(recorded) == "Verified lab worker · PID 4321"
    assert sim.run_folder(recorded, home="C:\\Users\\Analyst") == "%USERPROFILE%\\data\\lab\\ciphersentry-run-1"
    assert sim.run_folder(recorded, home="C:\\Users\\Other") == recorded.root
    assert sim.progress(view(scenario="compression", completed=12)) == ("ZIP archives created", "12 / 60", 12, 60)
    assert sim.progress(view(scenario="benign", completed=99)) == ("Fixtures processed", "60 / 60", 60, 60)


def test_sl_b_lab_view_copies_recorded_values_and_fails_closed_on_bad_types():
    lab = Controller._empty_lab()
    lab.update(status="Running", scenario="benign", completed=5, pid=77, first_event_at=1.5, peak_score=40,
               files_at_containment=None, released=True)
    copied = sim.lab_view(lab, True, POLICY_A, "alert_only")
    assert (copied.status, copied.scenario, copied.completed, copied.pid, copied.peak_score, copied.released,
            copied.active, copied.policy_name) == ("Running", "benign", 5, 77, 40, True, True, "A")
    hostile = sim.lab_view({"status": None, "completed": "9", "pid": "12", "released": "yes", "total": -3,
                            "first_event_at": "now", "files_at_containment": 3.5}, "", None, "other")
    assert (hostile.status, hostile.completed, hostile.pid, hostile.released, hostile.total, hostile.first_event_at,
            hostile.files_at_containment, hostile.active, hostile.response_mode) == (
        "Idle", 0, None, False, 60, None, None, False, "alert_only")
    assert sim.lab_view(None, False, None, None) == sim.LabView()


@pytest.mark.parametrize("module", ["simulation.py", "simulation_page.py"])
def test_sl_c4_new_modules_contain_no_hard_coded_colours(module):
    source = (REPO / "ciphersentry" / "ui" / module).read_text(encoding="utf-8")
    assert not re.findall(r"#[0-9A-Fa-f]{6}\b", source)


def test_sl_d_model_is_qt_free_and_has_no_io_or_controller_imports():
    tree = ast.parse((REPO / "ciphersentry" / "ui" / "simulation.py").read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add(("." * node.level) + (node.module or ""))
    assert imported <= {"__future__", "dataclasses", "time", "types", ".explanations", ".history"}, imported
    page_source = (REPO / "ciphersentry" / "ui" / "simulation_page.py").read_text(encoding="utf-8")
    assert "controller" not in re.sub(r'""".*?"""', "", page_source, flags=re.S).lower()


# --- page and window (synthetic lab states; no worker) ------------------------------------------------


def pump(app, predicate=lambda: True, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 20)
        if predicate():
            return
        time.sleep(.01)
    assert predicate(), "The window did not reach the expected state"


@pytest.fixture(scope="module")
def _module_window(tmp_path_factory):
    app = QApplication.instance() or QApplication([])
    if app.styleSheet() != STYLESHEET:
        app.setStyleSheet(STYLESHEET)
    controller = Controller(tmp_path_factory.mktemp("simulation") / "data")
    controller.timer.stop()
    window = MainWindow(controller)
    window.refresh_timer.stop()
    window.show()
    pump(app)
    try:
        yield app, controller, window
    finally:
        window.close()
        if not controller._closed:
            controller.close()
        app.processEvents()


@pytest.fixture
def ui(_module_window):
    app, controller, window = _module_window
    window.resize(1440, 900)
    window.navigate("simulation")
    window.simulation_page.apply(sim.LabView(policy_name="A", policy_fingerprint=POLICY_A["fingerprint"]))
    pump(app)
    yield app, controller, window, window.simulation_page
    window.refresh_lab()


def spy(monkeypatch, controller, names=LAB_ACTIONS + OTHER_ACTIONS):
    calls = []
    for name in names:
        monkeypatch.setattr(controller, name, lambda *a, _n=name, **k: calls.append((_n, a, k)))
    return calls


def fake_lab(monkeypatch, controller, active: bool, **values):
    lab = Controller._empty_lab()
    lab.update(values)
    monkeypatch.setattr(controller, "lab", lab)
    monkeypatch.setattr(Controller, "lab_active", property(lambda self: active))


def test_sl_a4_page_alone_never_invokes_its_callables_when_built_applied_or_shown(ui):
    app = ui[0]
    calls = []
    page = SimulationLabPage(start=lambda key: calls.append(("start", key)), pause=lambda: calls.append("pause"),
                             release=lambda: calls.append("release"), stop=lambda: calls.append("stop"))
    page.resize(1100, 900)
    page.show()
    for state in sample_views():
        page.apply(state)
    pump(app)
    assert calls == []
    page.apply(sim.LabView())
    page.suspicious_button.click()
    assert calls == [("start", "suspicious")]
    page.close()
    page.deleteLater()


def test_sl_a1_window_keeps_all_seventeen_attribute_names(ui):
    _app, _controller, window, page = ui
    expected = {"suspicious_button": page.suspicious_button, "benign_button": page.benign_button,
                "compression_button": page.compression_button, "pause_button": page.pause_button,
                "resume_button": page.resume_button, "stop_button": page.stop_button, "lab_status": page.status_pill,
                "lab_gauge": page.gauge, "lab_description": page.title_label, "lab_progress": page.progress,
                "lab_progress_label": page.progress_label, "lab_path_label": page.worker_label,
                "lab_mode_label": page.mode_label, "release_note": page.release_note,
                "latency_card": page.latency_card, "impact_card": page.impact_card, "peak_card": page.peak_card}
    assert set(expected) == set(ALIASES)
    simulation_stack = window.stack.widget(2)
    for name, widget in expected.items():
        assert getattr(window, name) is widget, name
        assert simulation_stack.isAncestorOf(widget), name
    assert isinstance(window.lab_gauge, LabGauge)
    assert sorted(page.run_buttons) == ["benign", "compression", "suspicious"]


def test_sl_a1_a3_each_control_calls_exactly_its_existing_method(ui, monkeypatch):
    app, controller, window, page = ui
    calls = spy(monkeypatch, controller)
    page.apply(sim.LabView())
    for key in ("suspicious", "benign", "compression"):
        QTest.mouseClick(page.run_buttons[key], Qt.MouseButton.LeftButton)
    page.apply(sim.LabView(status="Running", active=True))
    QTest.mouseClick(page.pause_button, Qt.MouseButton.LeftButton)
    QTest.mouseClick(page.stop_button, Qt.MouseButton.LeftButton)
    page.apply(sim.LabView(status="Contained", active=True))
    QTest.mouseClick(page.resume_button, Qt.MouseButton.LeftButton)
    pump(app)
    assert calls == [("start_lab", ("suspicious",), {}), ("start_lab", ("benign",), {}),
                     ("start_lab", ("compression",), {}), ("pause_lab", (), {}), ("stop_lab", (), {}),
                     ("resume_lab", (), {})]


def test_sl_a1_disabled_controls_call_nothing(ui, monkeypatch):
    app, controller, _window, page = ui
    calls = spy(monkeypatch, controller)
    page.apply(sim.LabView(status="Completed"))
    for button in (page.pause_button, page.resume_button, page.stop_button):
        assert not button.isEnabled()
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
    page.apply(sim.LabView(status="Running", active=True))
    for button in page.run_buttons.values():
        assert not button.isEnabled()
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
    pump(app)
    assert calls == []


@pytest.mark.parametrize("status", STATUSES)
@pytest.mark.parametrize("active", [False, True])
def test_sl_a2_refresh_lab_applies_the_pre_c3_rules(ui, monkeypatch, status, active):
    _app, controller, window, _page = ui
    fake_lab(monkeypatch, controller, active, status=status, scenario="benign", pid=4321 if active else None)
    window.refresh_lab()
    run, pause, release, stop = legacy_rules(status, active)
    assert [window.suspicious_button.isEnabled(), window.benign_button.isEnabled(),
            window.compression_button.isEnabled()] == [run] * 3
    assert (window.pause_button.isEnabled(), window.resume_button.isEnabled(), window.stop_button.isEnabled()) == (
        pause, release, stop)
    assert window.lab_status.text_label.text() == sim.chip(sim.LabView(status=status))[0]


def test_sl_a4_navigation_never_starts_or_controls_the_lab(ui, monkeypatch):
    app, controller, window, page = ui
    calls = spy(monkeypatch, controller)
    window.navigate("overview")
    window.navigate("simulation")
    window.navigate("overview")
    QTest.mouseClick(window.nav_buttons[2], Qt.MouseButton.LeftButton)
    pump(app)
    operational = set(page.run_buttons.values()) | {page.pause_button, page.resume_button, page.stop_button}
    window.activateWindow()
    learning = window.learning_page
    for number in (3, 4, 6):                       # every Learning Centre module that links here
        window.navigate("learning")
        learning.open_module(number)
        link = next(b for b in learning.modules[number - 1].link_buttons if "Simulation" in b.text())
        link.setFocus(Qt.FocusReason.TabFocusReason)
        pump(app, link.hasFocus)
        QTest.keyClick(link, Qt.Key.Key_Space)
        pump(app)
        assert window.current_page_key == "simulation"
        focused = QApplication.focusWidget()
        assert focused not in operational and isinstance(focused, QScrollArea), type(focused)
        for key in (Qt.Key.Key_Space, Qt.Key.Key_Return, Qt.Key.Key_Enter):
            QTest.keyClick(focused, key)
        pump(app)
    page.apply(sim.LabView())
    window.refresh_lab()
    assert calls == [] and not controller.lab_active


def test_sl_c3_tab_order_and_accessible_names(ui):
    _app, _controller, _window, page = ui
    order = [page.suspicious_button, page.benign_button, page.compression_button, page.pause_button,
             page.resume_button, page.stop_button]
    stops, widget = [], page.nextInFocusChain()
    for _ in range(100000):                        # Tab stops inside the page, in focus-chain order
        if widget is page:
            break
        if page.isAncestorOf(widget) and widget.focusPolicy().value & Qt.FocusPolicy.TabFocus.value:
            stops.append(widget)
        widget = widget.nextInFocusChain()
    assert [w for w in stops if isinstance(w, QPushButton)] == order
    names = [button.accessibleName() for button in page.run_buttons.values()]
    assert names == ["Run scenario: Rapid modification burst", "Run scenario: Ordinary bulk text edits",
                     "Run scenario: Legitimate ZIP creation"]
    for button in order:
        assert button.focusPolicy() & Qt.FocusPolicy.TabFocus
        assert button.text() and button.toolTip()
    assert page.stop_button.property("variant") == "danger"


def test_sl_c2_disabled_controls_explain_why_and_status_uses_text_icon_colour(ui):
    _app, _controller, _window, page = ui
    page.apply(sim.LabView())
    assert page.pause_button.accessibleDescription() == sim.PAUSE_DISABLED
    assert page.resume_button.accessibleDescription() == sim.RELEASE_DISABLED
    assert page.stop_button.accessibleDescription() == sim.STOP_DISABLED
    assert page.suspicious_button.accessibleDescription() == sim.run_tooltip(sim.SCENARIOS[0])
    page.apply(sim.LabView(status="Running", active=True))
    assert page.suspicious_button.accessibleDescription() == sim.RUN_DISABLED
    assert page.pause_button.accessibleDescription() == sim.PAUSE_TIP
    assert page.stop_button.accessibleDescription() == sim.STOP_TIP
    page.apply(sim.LabView(status="Contained", active=True))
    pill = page.status_pill
    assert (pill.text_label.text(), pill.property("tone"), pill.accessibleName()) == (
        "Temporarily paused", "warning", "Temporarily paused")
    assert pill.icon.asset == "warning"
    assert page.message.property("tone") == "warning"


def test_sl_b2_gauge_shows_no_assessment_instead_of_zero(ui):
    _app, _controller, window, page = ui
    page.apply(sim.LabView())
    assert not window.lab_gauge.available and window.lab_gauge.level == sim.NO_RUN_YET
    assert page.peak_card.value_label.text() == "—"
    page.apply(sim.LabView(status="Running", active=True, scenario="benign"))
    assert not window.lab_gauge.available and window.lab_gauge.level == sim.NO_ASSESSMENT
    assert "No assessment yet" in window.lab_gauge.accessibleDescription()
    assert not window.lab_gauge.grab().isNull()
    page.apply(sim.LabView(status="Completed", scenario="compression", first_event_at=1.0, peak_score=0))
    assert window.lab_gauge.available and window.lab_gauge.score == 0
    assert (page.peak_card.value_label.text(), page.peak_card.suffix_label.text()) == ("0", "/ 100")
    assert not window.lab_gauge.grab().isNull()


def test_sl_b_page_renders_recorded_values(ui, monkeypatch):
    app, controller, window, page = ui
    fake_lab(monkeypatch, controller, True, status="Contained", scenario="suspicious", pid=4321, completed=7,
             root=str(controller.data_dir / "lab" / "ciphersentry-run-test"), first_event_at=100.0,
             first_high_at=100.42, contained_at=101.0, files_at_containment=7, peak_score=81, elapsed=3.4,
             suspension_attempts=1)
    window.refresh_lab()
    pump(app)
    assert window.lab_description.text() == "Rapid modification burst"
    assert page.progress_count.text() == "7 / 60" and window.lab_progress.value() == 7
    assert window.lab_progress_label.text() == "Fixtures processed"
    assert "Verified lab worker · PID 4321" in window.lab_path_label.text()
    assert window.latency_card.value_label.text() == "0.42 s"
    assert window.impact_card.value_label.text() == "7" and "not a fixed snapshot" in window.impact_card.caption_label.text()
    assert window.peak_card.value_label.text() == "81" and window.lab_gauge.score == 81
    assert page.elapsed_label.isVisibleTo(page) and page.elapsed_label.text().startswith("Time since launch: 3 s")
    assert page.outcome.isVisibleTo(page)
    assert page.outcome_rows.value("Pause attempts (manual and automatic combined)") == "1"
    assert page.message_label.toPlainText().startswith("CipherSentry's own verified lab worker is temporarily paused")
    fake_lab(monkeypatch, controller, True, status="Completed", scenario="suspicious", pid=4321, completed=60,
             first_event_at=100.0, elapsed=6.2)
    window.refresh_lab()
    assert not page.elapsed_label.isVisibleTo(page)       # never a post-run duration (OD-C3-6)
    assert window.latency_card.caption_label.text() == sim.NO_HIGH_RECORDED


def test_sl_b5_b6_configuration_follows_the_controller(ui, monkeypatch):
    app, controller, window, page = ui
    window.refresh()
    assert "Alert-only" in window.lab_mode_label.text()
    assert page.configuration_values["Detection policy (current)"].text().startswith(
        f"{controller.detection_policy['name']} · fingerprint {controller.detection_policy['fingerprint'][:12]}")
    assert not page.configuration_values["Policy D"].isVisibleTo(page)
    monkeypatch.setattr(Controller, "detection_policy", property(lambda self: dict(POLICY_D)))
    window.refresh()
    assert page.configuration_values["Policy D"].isVisibleTo(page)
    assert page.configuration_values["Policy D"].text() == sim.POLICY_D_NOTE
    assert page.configuration_values["Effective automatic response"].text().startswith("Alert-only")


def test_sl_b8_failed_state_shows_the_redacted_recorded_error(ui, monkeypatch):
    app, controller, window, page = ui
    fake_lab(monkeypatch, controller, False, status="Failed", scenario="benign",
             error=f"Worker exited without a validated completion in {controller.data_dir}\\lab\\run-1")
    window.refresh_lab()
    text = page.message_label.toPlainText()
    assert text.startswith("The run did not complete. Recorded error: ")
    assert str(controller.data_dir) not in text and "run-1" in text
    assert page.message.property("tone") == "danger" and page.status_pill.property("tone") == "danger"


def test_sl_b8_ci_c3_1_page_hides_a_posix_style_lab_folder_on_every_platform(ui, monkeypatch):
    """The CI #40 condition (a POSIX data folder with Windows separators), reproduced on any host."""
    app, controller, window, page = ui
    fake_lab(monkeypatch, controller, False, status="Failed", scenario="benign",
             error=f"Worker exited without a validated completion in {CI40_MIXED}\\run-1",
             suspension_failures=1, last_containment_error=f"resume failed: {CI40_MIXED}\\run-1\\worker.lock")
    window.refresh_lab()
    text = page.message_label.toPlainText()
    assert text.startswith("The run did not complete. Recorded error: "
                           "Worker exited without a validated completion in …\\run-1.")
    assert "Last recorded error: resume failed: …\\worker.lock." in text
    row = page.outcome_rows.value("Last pause error")
    for shown in (text, row):
        assert "/tmp/" not in shown and "pytest-of-runner" not in shown and "data\\lab" not in shown, shown
    assert page.message.property("tone") == "danger"


def test_sl_c1_layout_without_clipping_at_both_sizes(ui, monkeypatch):
    app, controller, window, page = ui
    states = [sim.LabView(policy_name="A"),
              sim.LabView(status="Contained", active=True, scenario="suspicious", pid=4321, completed=7,
                          root="C:\\Users\\Analyst\\AppData\\Local\\CipherSentry\\lab\\ciphersentry-run-" + "x" * 40,
                          first_event_at=1.0, first_high_at=1.6, files_at_containment=60, peak_score=100,
                          suspension_attempts=1, suspension_failures=1, elapsed=5.0,
                          last_containment_error="the suspend attempt failed: access denied",
                          policy_name="D", policy_experimental=True, policy_fingerprint=POLICY_D["fingerprint"]),
              sim.LabView(status="Failed", scenario="compression", error="E" * 280, policy_name=None)]
    area = window.stack.currentWidget()
    for size in ((1440, 900), (1140, 760)):
        window.resize(*size)
        for state in states:
            page.apply(state)
            pump(app)
            assert area.horizontalScrollBar().maximum() == 0, (size, state.status)
            for widget in page.findChildren(QWidget):
                if not widget.isVisibleTo(page) or widget.width() == 0:
                    continue
                if isinstance(widget, QPushButton):
                    assert widget.width() >= widget.minimumSizeHint().width() - 1, (size, widget.text())
                elif isinstance(widget, QLabel) and widget.text():
                    if widget.wordWrap():
                        assert widget.height() >= widget.heightForWidth(widget.width()) - 2, (size, widget.text())
                    else:
                        assert widget.width() >= widget.sizeHint().width() - 1, (size, widget.text())
            for button in (*page.run_buttons.values(), page.pause_button, page.resume_button, page.stop_button):
                area.ensureWidgetVisible(button)
                pump(app)
                top_left = button.mapTo(area.viewport(), button.rect().topLeft())
                assert area.viewport().rect().contains(top_left), (size, button.text())
            cards = [page.scenario_cards[key].geometry() for key in ("suspicious", "benign", "compression")]
            widths = [rect.width() for rect in cards]           # equal thirds, up to layout rounding
            assert len({rect.top() for rect in cards}) == 1 and max(widths) - min(widths) <= 1, widths
    window.resize(1440, 900)
    page.apply(sim.LabView(policy_name="A"))
    area.verticalScrollBar().setValue(0)
    # 1440 x 900 idle page needs no scrolling (bounded wait for the re-layout after the resize).
    pump(app, lambda: area.verticalScrollBar().maximum() == 0, timeout=3)


# --- one existing harmless workload through the page (alert-only, temporary data folder) -----------


def test_sl_live_zip_workload_through_the_page_reports_recorded_values(tmp_path):
    app = QApplication.instance() or QApplication([])
    app.setStyleSheet(STYLESHEET)
    controller = Controller(tmp_path / "data")
    window = MainWindow(controller)
    errors = []
    controller.error.connect(errors.append)
    window.show()
    try:
        assert controller.settings["response_mode"] == "alert_only"
        window.navigate("simulation")
        page = window.simulation_page
        assert page.status_pill.text_label.text() == "Ready" and not window.lab_gauge.available
        area = window.stack.currentWidget()
        area.ensureWidgetVisible(page.compression_button)
        QTest.mouseClick(page.compression_button, Qt.MouseButton.LeftButton)
        arguments = controller.process.arguments()
        files = int(arguments[arguments.index("--files") + 1])
        delay = float(arguments[arguments.index("--delay") + 1])
        assert files * delay <= 60.0
        deadline = time.monotonic() + files * delay + 24.0
        while controller.lab["status"] not in {"Completed", "Failed", "Stopped"} and time.monotonic() < deadline:
            app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 50)
            time.sleep(.01)
        while controller.lab_active and time.monotonic() < deadline + 5:
            app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 50)
            time.sleep(.01)
        app.processEvents()
        lab = controller.lab
        assert lab["status"] == "Completed", (lab["status"], lab["error"])
        assert page.status_pill.text_label.text() == "Completed"
        assert page.progress_count.text() == f"{lab['total']} / {lab['total']}"
        assert window.lab_progress_label.text() == "ZIP archives created"
        assert page.title_label.text() == "Legitimate ZIP creation"
        assert window.lab_gauge.available and window.lab_gauge.score == lab["peak_score"]
        assert page.peak_card.value_label.text() == str(lab["peak_score"])
        if lab["first_high_at"] is None:
            assert page.latency_card.caption_label.text() == sim.NO_HIGH_RECORDED
        assert page.impact_card.value_label.text() == "—" and lab["files_at_containment"] is None
        assert not page.elapsed_label.isVisibleTo(page)
        assert page.message_label.toPlainText().startswith(f"Completed all {lab['total']} operations.")
        assert all(button.isEnabled() for button in page.run_buttons.values())
        assert not any(b.isEnabled() for b in (page.pause_button, page.resume_button, page.stop_button))
        assert lab["suspension_attempts"] == 0 and not page.outcome.isVisibleTo(page)
        assert errors == []
    finally:
        window.close()
        app.processEvents()
    assert not controller.lab_active
