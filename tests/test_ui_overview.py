"""M7-B.2 Overview: state mapping, deterministic explanations, chart gaps and R-1 display.

Every assessment here is a SYNTHETIC fixture built from the engine's own
dataclasses; none is a runtime measurement. The window tests use a real
Controller on a temporary data folder with a fake (non-watching) monitor.
"""
from __future__ import annotations

from dataclasses import replace
import time

import pytest

pytest.importorskip("PySide6")

from PySide6.QtCore import QEventLoop, Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QApplication

from ciphersentry.controller import Controller
from ciphersentry.engine import (
    DETECTION_POLICIES, UNSCORED_LEVEL, Assessment, RiskConfig, Signal, action_eligible_policy_name,
    policy_fingerprint,
)
from ciphersentry.ui import explanations as ex
from ciphersentry.ui.explanations import OverviewState as S
from ciphersentry.ui.theme import MINT, STYLESHEET
from ciphersentry.ui.widgets import RiskChart, StatusPill
from ciphersentry.ui.window import MainWindow

POLICY_A = "dce51df451e15491ee075618bfe0c09c9268f8f8343686ce9102477f85d6bc97"
POLICY_D = "77cb2e13bbc8c45924dfe04e321bb39bd79c30d71e97ce384aab9cac141e48a9"
WEIGHTS = {"File modification frequency": 30, "Entropy change": 35, "Repeated operations": 25,
           "Directory spread": 10, "Process context": 0}


# --- synthetic fixtures -----------------------------------------------------------

def synthetic_assessment(score=63, level="Uncertain", points=None, config=None, missing=(),
                         attribution="unavailable", reason="SYNTHETIC recorded response reason.",
                         available=None) -> Assessment:
    points = points if points is not None else {"File modification frequency": 20, "Entropy change": 28,
                                                "Repeated operations": 15, "Directory spread": 0,
                                                "Process context": 0}
    available = available or {}
    signals = [Signal(name, "SYNTHETIC value", points.get(name, 0), "SYNTHETIC explanation", maximum,
                      available.get(name, True)) for name, maximum in WEIGHTS.items()]
    return Assessment("SYNTHETIC-key", score, level, signals, 12, 9, 2, "Unattributed activity", None,
                      100.0, 105.0, False, {}, list(missing), attribution, reason,
                      RiskConfig().to_dict() if config is None else config)


def snapshot(**changes) -> ex.OverviewSnapshot:
    base = ex.OverviewSnapshot(folder_selected=True, monitoring=True, monitor_starting=False, start_failure=None,
                               assessment=None, had_assessment=False, response_mode="alert_only",
                               process_action_possible=False, lab_status="Idle", policy_name="A",
                               policy_fingerprint=POLICY_A, policy_experimental=False,
                               coverage_incomplete=False, window_seconds=10.0)
    return replace(base, **changes)


def view_of(assessment) -> ex.AssessmentView:
    return ex.AssessmentView.from_assessment(assessment)


NINE_STATES = {
    S.IDLE: snapshot(folder_selected=False, monitoring=False),
    S.FOLDER_SELECTED: snapshot(monitoring=False),
    S.PREPARING: snapshot(monitoring=False, monitor_starting=True),
    S.ACTIVE_NO_ASSESSMENT: snapshot(),
    S.LOW: snapshot(assessment=view_of(synthetic_assessment(18, "Low")), had_assessment=True),
    S.UNCERTAIN: snapshot(assessment=view_of(synthetic_assessment(63, "Uncertain")), had_assessment=True),
    S.HIGH: snapshot(assessment=view_of(synthetic_assessment(88, "High")), had_assessment=True),
    S.START_FAILED: snapshot(monitoring=False, start_failure="Monitor could not start: SYNTHETIC failure"),
    S.EXPIRED: snapshot(had_assessment=True),
}


# --- pure explanation layer ----------------------------------------------------------

@pytest.mark.parametrize("state", list(NINE_STATES))
def test_each_supported_state_is_derived_from_its_snapshot(state):
    view = ex.build_view(NINE_STATES[state])
    assert view.state is state
    assert [s.key for s in view.sections] == ["observed", "assessment", "monitoring", "response", "missing"]
    assert all(s.text for s in view.sections)


def test_state_precedence_rules():
    failed = "Monitor could not start: SYNTHETIC"
    # A new attempt in progress supersedes a recorded failure.
    assert ex.derive_state(snapshot(monitor_starting=True, monitoring=False, start_failure=failed)) is S.PREPARING
    # Lab assessment while the folder monitor is idle is shown as an assessment, not as monitoring.
    lab = snapshot(monitoring=False, assessment=view_of(synthetic_assessment(80, "High", attribution="cooperative_lab")))
    view = ex.build_view(lab)
    assert view.state is S.HIGH and view.pill_label == "IDLE"
    assert "Folder monitoring is not running" in dict((s.key, s.text) for s in view.sections)["monitoring"]
    # Unscored (late) results are never an assessed state.
    late = snapshot(assessment=view_of(synthetic_assessment(0, UNSCORED_LEVEL)))
    assert ex.derive_state(late) is S.ACTIVE_NO_ASSESSMENT
    assert ex.derive_state(replace(late, had_assessment=True)) is S.EXPIRED


def test_current_lab_assessment_stays_visible_during_preparing_or_failed_start():
    # Found during runtime capture: a Simulation Lab assessment can still be current
    # while a folder-monitor start fails. The card must show it, not "no assessment".
    lab = view_of(synthetic_assessment(91, "High", attribution="cooperative_lab"))
    for changes, state in ((dict(start_failure="Monitor could not start: SYNTHETIC"), S.START_FAILED),
                           (dict(monitor_starting=True), S.PREPARING)):
        view = ex.build_view(snapshot(monitoring=False, assessment=lab, **changes))
        assert view.state is state
        assert (view.risk_value, view.risk_tone) == ("91", "high")
        sections = {s.key: s.text for s in view.sections}
        assert "Score 91 of 100: High." in sections["assessment"]
        assert "points" in sections["observed"]


def test_true_zero_is_distinct_from_no_assessment():
    zero = ex.build_view(snapshot(assessment=view_of(synthetic_assessment(0, "Low", points={}))))
    none = ex.build_view(snapshot())
    assert (zero.risk_value, zero.risk_caption, zero.risk_tone) == ("0", "Low · current evidence window", "low")
    assert (none.risk_value, none.risk_tone) == ("—", "none")
    assert none.risk_caption != zero.risk_caption
    texts = {s.key: s.text for s in none.sections}
    assert "not a zero score" in texts["assessment"]
    assert "points" not in texts["observed"] and "Score" not in texts["assessment"]


@pytest.mark.parametrize("state", [S.IDLE, S.FOLDER_SELECTED, S.PREPARING, S.START_FAILED,
                                   S.ACTIVE_NO_ASSESSMENT, S.EXPIRED])
def test_states_without_assessment_never_show_a_score(state):
    view = ex.build_view(NINE_STATES[state])
    assert view.risk_value == "—"
    assert not any(level in view.risk_caption for level in ("Low", "Uncertain", "High"))


def test_expired_state_keeps_history_semantics():
    view = ex.build_view(NINE_STATES[S.EXPIRED])
    assert view.subheadline == ("Previous evidence expired; no current assessment. "
                                "Absence of a current score is not proof of safety.")
    assert "the gap is not a zero score" in {s.key: s.text for s in view.sections}["assessment"]


def test_observed_points_equal_the_score_for_contributing_indicators():
    assessment = synthetic_assessment(63, "Uncertain")
    text = {s.key: s.text for s in ex.build_view(snapshot(assessment=view_of(assessment))).sections}["observed"]
    assert "File modification frequency (20 of 30 points)" in text
    assert "Entropy change (28 of 35 points)" in text
    assert "Repeated operations (15 of 25 points)" in text
    assert "Directory spread" not in text and "Process context" not in text
    assert 20 + 28 + 15 == assessment.score


def test_recorded_thresholds_are_used_and_absence_is_stated():
    recorded = synthetic_assessment(63, "Uncertain", config={"uncertain_threshold": 30, "high_threshold": 60})
    text = {s.key: s.text for s in ex.build_view(snapshot(assessment=view_of(recorded))).sections}["assessment"]
    assert "Uncertain from 30, High from 60" in text
    unrecorded = synthetic_assessment(63, "Uncertain", config={})
    text = {s.key: s.text for s in ex.build_view(snapshot(assessment=view_of(unrecorded))).sections}["assessment"]
    assert "were not recorded" in text and "from 40" not in text
    assert ex.recorded_threshold({"high_threshold": True}, "high_threshold") is None
    assert ex.recorded_threshold({"high_threshold": 101}, "high_threshold") is None
    assert ex.recorded_threshold({"high_threshold": float("nan")}, "high_threshold") is None


def test_missing_information_is_bounded_and_verbatim():
    missing = [f"SYNTHETIC gap {i} " + "x" * 300 for i in range(5)]
    a = synthetic_assessment(63, "Uncertain", missing=missing, available={"Entropy change": False})
    text = {s.key: s.text for s in ex.build_view(snapshot(assessment=view_of(a))).sections}["missing"]
    assert "Unavailable indicators: Entropy change." in text
    assert "SYNTHETIC gap 0" in text and "SYNTHETIC gap 3" not in text and "(+2 more in File Activity)" in text
    assert "writing process is unknown" in text
    lab = synthetic_assessment(63, "Uncertain", attribution="cooperative_lab")
    assert "writing process is unknown" not in {s.key: s.text for s in
                                                 ex.build_view(snapshot(assessment=view_of(lab))).sections}["missing"]


def test_recorded_response_reason_is_shown_verbatim_and_bounded():
    reason = "SYNTHETIC reason: alert only. " + "y" * 400
    a = synthetic_assessment(88, "High", reason=reason)
    text = {s.key: s.text for s in ex.build_view(snapshot(assessment=view_of(a))).sections}["response"]
    assert "Recorded response decision: SYNTHETIC reason: alert only." in text
    assert "y" * (ex.REASON_LIMIT + 10) not in text
    assert text.endswith("it does not take or authorise actions.")


@pytest.mark.parametrize("mode, possible, lab, value, caption_part", [
    ("simulation", True, "Idle", "Simulation", "verified lab worker"),
    ("simulation", False, "Idle", "Alert-only", "Simulation mode configured · no automatic process action"),
    ("alert_only", False, "Idle", "Alert-only", "No automatic process action"),
    ("alert_only", False, "Contained", "Lab worker paused", "Alert-only configured"),
])
def test_response_card_uses_backend_availability_not_configured_mode_alone(mode, possible, lab, value, caption_part):
    card_value, caption = ex.response_text(snapshot(response_mode=mode, process_action_possible=possible,
                                                    lab_status=lab))
    assert card_value == value and caption_part in caption


def test_policy_text_identifies_registered_custom_and_experimental_configurations():
    assert ex.policy_text(snapshot()) == f"Active detection policy: A · fingerprint {POLICY_A[:12]}…"
    assert "D · experimental" in ex.policy_text(snapshot(policy_name="D", policy_fingerprint=POLICY_D,
                                                         policy_experimental=True))
    assert "custom (not a registered policy)" in ex.policy_text(snapshot(policy_name=None, policy_fingerprint="ab" * 32))


def test_files_observed_label_matches_the_application_run_counter():
    assert ex.files_observed_text(0) == ("0", "Since application start")
    assert ex.files_observed_text(9_999) == ("9,999", "Since application start")
    assert ex.files_observed_text(10_000) == ("10,000+", "Since application start · display limit reached")


def test_start_failure_is_recognised_only_by_the_exact_controller_prefix():
    assert ex.is_start_failure("Monitor could not start: [WinError 3] missing")
    for text in ("Monitor backlog is full; 3 notifications dropped. Coverage is incomplete.",
                 "Event consumer failed: ValueError: x", "monitor could not start: lower", None, 5):
        assert not ex.is_start_failure(text)


def test_error_text_is_redacted_to_final_path_components_and_bounded():
    raw = ("Monitor could not start: [WinError 3] The system cannot find the path specified: "
           "'C:\\\\Users\\\\Analyst\\\\Documents\\\\watched'")
    text = ex.redact_error(raw)
    assert "Analyst" not in text and "Users" not in text and "watched" in text
    folder_text = ex.redact_error("failed for D:\\lab\\deep\\folder now", "D:\\lab\\deep\\folder")
    assert "lab\\deep" not in folder_text and "folder" in folder_text
    assert len(ex.redact_error("Monitor could not start: " + "z" * 1000)) <= ex.ERROR_LIMIT
    view = ex.build_view(snapshot(monitoring=False, start_failure=raw))
    monitoring = {s.key: s.text for s in view.sections}["monitoring"]
    assert "Analyst" not in monitoring
    assert "An interruption after a successful start is not detected" in monitoring


def test_templates_and_views_avoid_overclaiming_vocabulary():
    for text in ex.template_texts():
        assert ex.forbidden_terms_in(text) == [], text
    variants = [replace(s, coverage_incomplete=flag, response_mode=mode, process_action_possible=possible,
                        lab_status=lab)
                for s in NINE_STATES.values() for flag in (False, True)
                for mode, possible in (("alert_only", False), ("simulation", False), ("simulation", True))
                for lab in ("Idle", "Contained")]
    for item in variants:
        view = ex.build_view(item)
        for text in [view.headline, view.subheadline, view.risk_caption, view.pill_label,
                     *[s.text.replace("SYNTHETIC recorded response reason.", "") for s in view.sections]]:
            assert ex.forbidden_terms_in(text) == [], text
    assert ex.forbidden_terms_in("The folder is safe and protected") == ["protected", "safe"]
    assert ex.forbidden_terms_in("This is not a safety guarantee.") == []


def test_explanations_are_deterministic_for_equivalent_inputs():
    for item in NINE_STATES.values():
        assert ex.build_view(item) == ex.build_view(replace(item))


def test_explanation_module_is_qt_free_and_has_no_side_channels():
    text = open(ex.__file__, encoding="utf-8").read()
    imports = [line.strip() for line in text.splitlines() if line.startswith(("import ", "from "))]
    assert imports == ["from __future__ import annotations", "from dataclasses import dataclass",
                       "from enum import Enum", "from pathlib import PureWindowsPath", "import math", "import re"]
    for forbidden in ("PySide6", "time.", "random.", "socket", "urllib", "requests", "open(", "subprocess"):
        assert forbidden not in text, forbidden


# --- chart widget --------------------------------------------------------------------

@pytest.fixture(scope="module")
def app():
    application = QApplication.instance() or QApplication([])
    application.setStyleSheet(STYLESHEET)
    return application


def _mint_like(color: QColor) -> bool:
    mint = QColor(MINT)
    return (color.alpha() > 60 and abs(color.red() - mint.red()) < 60 and abs(color.green() - mint.green()) < 60
            and abs(color.blue() - mint.blue()) < 60)


def test_chart_draws_gaps_instead_of_zero_and_never_joins_across_them(app):
    chart = RiskChart()
    chart.resize(600, 240)
    chart.now_override = 1000.0
    for ts in range(945, 966):
        chart.add_point(80, float(ts))
    for ts in range(966, 986):
        chart.add_point(None, float(ts))
    for ts in range(986, 1001):
        chart.add_point(80, float(ts))
    runs = chart.visible_runs()
    assert [kind for kind, *_ in runs] == ["score", "gap", "score"]
    assert (runs[1][1], runs[1][2]) == (966.0, 986.0)     # the gap ends where scoring resumes
    assert all(score is None for _ts, score in runs[1][3])
    image = chart.grab().toImage()
    ratio = image.devicePixelRatio()

    def column(ts: float) -> list[QColor]:
        x = int((31 + (ts - 1000 + 60) / 60 * (600 - 48)) * ratio)
        return [image.pixelColor(x, y) for y in range(int(14 * ratio), int((240 - 29) * ratio))]

    assert any(_mint_like(c) for c in column(955))        # scored line/fill present
    assert not any(_mint_like(c) for c in column(976))    # nothing plotted inside the gap (not zero, no line)
    assert "seconds without an assessment, shown as a gap, not zero" in chart.accessibleDescription()


def test_chart_thresholds_only_from_supplied_recorded_values(app):
    chart = RiskChart()
    assert (chart.uncertain_threshold, chart.high_threshold) == (None, None)
    assert "Recorded thresholds unavailable" in chart.accessibleDescription()
    chart.set_thresholds(30, 60)
    assert "Recorded thresholds: Uncertain 30, High 60" in chart.accessibleDescription()
    chart.set_thresholds(None, 60)
    assert (chart.uncertain_threshold, chart.high_threshold) == (None, None)
    chart.set_thresholds(30, 60)
    chart.add_point(50)
    chart.clear()
    assert not chart.points and chart.high_threshold is None


def test_chart_remains_bounded_and_trims_to_sixty_seconds(app):
    chart = RiskChart()
    for index in range(3000):
        chart.add_point(None if index % 3 else 40, 10_000 + index * 0.01)
    assert len(chart.points) == 2400
    chart.add_point(40, 20_000)
    assert list(chart.points) == [(20_000, 40)]
    chart.add_point(250, 20_001)
    chart.add_point(-5, 20_002)
    assert [score for _ts, score in chart.points][-2:] == [100, 0]


def test_status_pill_changes_text_and_tone_together(app):
    pill = StatusPill("IDLE", "neutral")
    pill.set_status("START FAILED", "danger")
    assert (pill.text_label.text(), pill.property("tone"), pill.accessibleName()) == ("START FAILED", "danger", "START FAILED")
    with pytest.raises(ValueError):
        pill.set_status("X", "red")


# --- window integration (real Controller, fake monitor) --------------------------------

class FakeMonitor:
    fail_with: Exception | None = None

    def __init__(self, path, callback, on_error):
        self._running = False
        self.baseline_count = 0
        self.dropped_events = 0

    @property
    def running(self):
        return self._running

    def start(self):
        if FakeMonitor.fail_with is not None:
            raise FakeMonitor.fail_with
        self._running = True

    def stop(self):
        self._running = False


def pump_until(app, predicate, seconds=5):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 30)
        if predicate():
            return
        time.sleep(0.01)
    assert predicate(), "expected state was not reached"


@pytest.fixture
def overview(app, tmp_path):
    FakeMonitor.fail_with = None
    controller = Controller(tmp_path / "app-data", monitor_factory=FakeMonitor)
    controller.timer.stop()   # tests drive assessments explicitly
    window = MainWindow(controller)
    watched = tmp_path / "watched"
    watched.mkdir()
    try:
        yield app, controller, window, watched
    finally:
        FakeMonitor.fail_with = None
        window.close()


def start(app, controller, window, watched):
    controller.choose_folder(watched)
    controller.start_monitor()
    pump_until(app, lambda: controller.monitoring)
    window.refresh()


def texts(window) -> dict:
    return {key: label.text() for key, label in window.explanation_labels.items()}


def test_idle_folder_selected_and_active_states_in_the_window(overview):
    app, controller, window, watched = overview
    assert window.overview_view.state is S.IDLE
    assert window.hero_title.text() == "Choose a folder to begin"
    assert window.risk_card.value_label.text() == "—"
    assert window.status_badge.text() == "●  Folder monitor idle"          # B.1 header unchanged
    assert window.review_error_button.isHidden()
    controller.choose_folder(watched)
    assert window.overview_view.state is S.FOLDER_SELECTED and window.hero_title.text() == "Your folder is ready"
    controller.start_monitor()
    pump_until(app, lambda: controller.monitoring)
    window.refresh()
    window.on_assessment(None)
    assert window.overview_view.state is S.ACTIVE_NO_ASSESSMENT
    assert window.overview_pill.text_label.text() == "ACTIVE"
    assert window.status_badge.text() == "●  Folder monitor active"
    assert [score for _ts, score in window.chart.points] == [None]      # a gap sample, not zero


def test_preparing_state_disables_folder_and_monitor_controls(overview):
    app, controller, window, watched = overview
    controller.choose_folder(watched)
    controller.monitor_starting = True      # display check only; no monitor is started
    window.refresh()
    assert window.overview_view.state is S.PREPARING
    assert window.overview_pill.text_label.text() == "PREPARING"
    assert not window.choose_button.isEnabled() and not window.monitor_button.isEnabled()
    assert window.monitor_button.text() == "Preparing baseline…"
    controller.monitor_starting = False


def test_failed_start_is_shown_distinctly_and_review_only_navigates(overview, monkeypatch):
    app, controller, window, watched = overview
    FakeMonitor.fail_with = OSError("SYNTHETIC baseline failure")
    controller.choose_folder(watched)
    controller.start_monitor()
    pump_until(app, lambda: window.overview_view.state is S.START_FAILED)
    assert not controller.monitoring and not controller.monitor_starting
    assert window.overview_pill.text_label.text() == "START FAILED"
    assert window.hero_title.text() == "Monitoring could not start"
    assert "SYNTHETIC baseline failure" in texts(window)["monitoring"]
    assert not window.review_error_button.isHidden()
    calls = []
    monkeypatch.setattr(controller, "start_monitor", lambda: calls.append("start"))
    window.review_error_button.click()
    assert window.current_page_key == "file_activity" and calls == []
    # Non-start errors never create the failed-start state.
    monkeypatch.undo()
    FakeMonitor.fail_with = None
    window._start_failure = None
    controller.error.emit("Monitor backlog is full; 2 notifications dropped. Coverage is incomplete.")
    window.refresh()
    assert window.overview_view.state is S.FOLDER_SELECTED
    # A new attempt supersedes the recorded failure.
    controller.error.emit("Monitor could not start: SYNTHETIC")
    assert window.overview_view.state is S.START_FAILED
    controller.start_monitor()
    pump_until(app, lambda: controller.monitoring)
    window.refresh()
    assert window.overview_view.state is not S.START_FAILED


@pytest.mark.parametrize("score, level, tone", [(18, "Low", "low"), (63, "Uncertain", "uncertain"), (88, "High", "high")])
def test_assessed_states_show_the_real_score_level_and_tone(overview, score, level, tone):
    app, controller, window, watched = overview
    start(app, controller, window, watched)
    window.on_assessment(synthetic_assessment(score, level))
    assert window.overview_view.state.value == tone
    assert window.risk_card.value_label.text() == str(score)
    assert window.risk_card.caption_label.text() == f"{level} · current evidence window"
    assert window.risk_card.property("tone") == tone
    assert str(score) in window.risk_card.accessibleDescription()
    assert [s for _ts, s in window.chart.points] == [score]


def test_expired_evidence_is_a_gap_after_real_history(overview):
    app, controller, window, watched = overview
    start(app, controller, window, watched)
    window.on_assessment(synthetic_assessment(70, "Uncertain"))
    window._last_chart_sample = 0.0
    window.on_assessment(None)
    assert window.overview_view.state is S.EXPIRED
    assert window.risk_card.value_label.text() == "—"
    assert [s for _ts, s in window.chart.points] == [70, None]
    assert 0 not in [s for _ts, s in window.chart.points]
    assert "Historical decisions remain in File Activity" in window.trend_note.text()
    assert "Event explorer" not in window.trend_note.text() + window.process_context_label.text()


def test_unscored_late_result_is_never_displayed_as_an_assessment(overview):
    app, controller, window, watched = overview
    start(app, controller, window, watched)
    window.on_assessment(synthetic_assessment(0, UNSCORED_LEVEL))
    assert window.overview_view.state is S.ACTIVE_NO_ASSESSMENT
    assert window.risk_card.value_label.text() == "—"
    assert [s for _ts, s in window.chart.points] == [None]


def test_chart_uses_recorded_thresholds_not_current_settings(overview):
    app, controller, window, watched = overview
    start(app, controller, window, watched)
    assert controller.settings["risk_config"]["high_threshold"] == 75
    window.on_assessment(synthetic_assessment(50, "Uncertain", config={"uncertain_threshold": 30, "high_threshold": 60}))
    assert (window.chart.uncertain_threshold, window.chart.high_threshold) == (30, 60)
    window.on_assessment(synthetic_assessment(50, "Uncertain", config={}))
    assert window.chart.high_threshold is None
    assert "were not recorded" in window.trend_note.text()


def test_chart_resets_at_a_new_session_and_a_configuration_change(overview):
    app, controller, window, watched = overview
    start(app, controller, window, watched)
    window.on_assessment(synthetic_assessment(70, "Uncertain"))
    controller.stop_monitor()
    window.refresh()
    assert [s for _ts, s in window.chart.points] == [70]       # stopping keeps the finished segment
    window.on_assessment(None)                                  # not monitoring: nothing plotted
    assert [s for _ts, s in window.chart.points] == [70]
    start(app, controller, window, watched)
    assert list(window.chart.points) == [] and window.chart.high_threshold is None
    assert not window._segment_had_assessment
    window.on_assessment(synthetic_assessment(70, "Uncertain"))
    controller.stop_monitor()
    controller.select_detection_policy("D")
    window.refresh()
    assert list(window.chart.points) == []


def _set_policy(controller, name, simulation):
    config = DETECTION_POLICIES[name].config
    controller.save_settings(config.high_threshold, simulation, config.to_dict())


@pytest.mark.parametrize("policy, simulation, value", [
    ("A", True, "Simulation"), ("A", False, "Alert-only"), ("D", True, "Alert-only"), ("D", False, "Alert-only"),
])
def test_response_card_follows_backend_process_action_possible(overview, policy, simulation, value):
    app, controller, window, watched = overview
    _set_policy(controller, policy, simulation)
    window.refresh()
    assert controller.detection_policy["process_action_possible"] is (value == "Simulation")
    assert window.response_card.value_label.text() == value
    if simulation and value == "Alert-only":
        assert "Simulation mode configured" in window.response_card.caption_label.text()
    assert window.policy_label.text().startswith(f"Active detection policy: {policy}")


def test_custom_configuration_in_simulation_mode_is_alert_only(overview):
    app, controller, window, watched = overview
    custom = RiskConfig(high_threshold=70).to_dict()
    controller.save_settings(70, True, custom)
    window.refresh()
    assert controller.detection_policy["name"] is None
    assert window.response_card.value_label.text() == "Alert-only"
    assert "custom (not a registered policy)" in window.policy_label.text()


def test_overview_rendering_never_invokes_response_or_monitor_actions(overview, monkeypatch):
    app, controller, window, watched = overview
    start(app, controller, window, watched)
    calls = []
    for name in ("pause_lab", "resume_lab", "stop_lab", "start_lab", "start_monitor", "stop_monitor",
                 "save_settings", "select_detection_policy"):
        monkeypatch.setattr(controller, name, lambda *a, _n=name, **k: calls.append(_n))
    for assessment in (None, synthetic_assessment(88, "High"), synthetic_assessment(18, "Low"), None):
        window.on_assessment(assessment)
        window.refresh()
        window.refresh_tables()
    assert calls == []


def test_files_alerts_and_evidence_record_counts_use_existing_counters(overview):
    app, controller, window, watched = overview
    controller.observed_files.update({"a", "b", "c"})
    controller.total_events = 41
    window.refresh()
    window.navigate("overview")
    assert window.files_card.value_label.text() == "3"
    assert window.files_card.caption_label.text() == "Since application start"
    assert window.alerts_card.value_label.text() == str(controller.store.counts()["open_alerts"])
    assert "41 evidence records stored locally" in window.alert_summary.text()


def test_existing_overview_components_are_preserved(overview):
    app, controller, window, watched = overview
    assert len(window.signal_meters) == 5
    assert window.collector_health_label.text().startswith("Folder collector:")
    assert window.etw_readiness_label.text()
    assert window.overview_table is not None
    assert window.missing_evidence_label is window.explanation_labels["missing"]
    assert window.response_reason_label is window.explanation_labels["response"]
    assert window.monitor_button.text() == "Start monitoring"


def test_overview_accessibility_names(overview):
    app, controller, window, watched = overview
    assert window.overview_pill.accessibleName() == "IDLE"
    assert window.risk_card.accessibleName() == "Current Risk"
    assert window.chart.accessibleName() == "Behavioural risk trend"
    for key, label in window.explanation_labels.items():
        assert label.accessibleName() == window.explanation_titles[key].text()
    for control in (window.choose_button, window.monitor_button, window.review_error_button):
        assert control.focusPolicy() != Qt.FocusPolicy.NoFocus


def test_registered_policies_are_unchanged():
    assert policy_fingerprint(DETECTION_POLICIES["A"].config) == POLICY_A
    assert policy_fingerprint(DETECTION_POLICIES["D"].config) == POLICY_D
    assert action_eligible_policy_name(DETECTION_POLICIES["A"].config) == "A"
    assert action_eligible_policy_name(DETECTION_POLICIES["D"].config) is None


# --- B.2 final refinements (R1 source, R2 keyboard, R3 legend); additive tests --------------

def keyed(assessment: Assessment, key: str) -> Assessment:
    return replace(assessment, key=key)


@pytest.mark.parametrize("key, attribution, expected", [
    ("folder:unattributed", "unavailable", ex.SOURCE_FOLDER),
    ("lab:unattributed", "unavailable", ex.SOURCE_LAB),
    ("lab:4242:1765760000.000000", "cooperative_lab", ex.SOURCE_LAB_WORKER),
    ("SYNTHETIC-key", "unavailable", ex.SOURCE_UNAVAILABLE),
    ("", "cooperative_lab", ex.SOURCE_UNAVAILABLE),      # attribution alone never establishes a source
])
def test_assessment_source_is_read_from_the_engine_key_only(key, attribution, expected):
    a = view_of(keyed(synthetic_assessment(attribution=attribution), key))
    assert ex.assessment_source(a) == expected
    assert ex.assessment_source(None) == ""


def test_real_engine_keys_carry_the_recorded_source_prefix():
    from ciphersentry.engine import FileEvent, RiskEngine
    engine = RiskEngine()
    now = time.time()
    folder = engine.ingest(FileEvent(now, "C:\\SYNTHETIC\\a.txt", "modified"))
    lab = engine.ingest(FileEvent(now, "C:\\SYNTHETIC\\b.txt", "modified", source="lab"))
    assert ex.assessment_source(view_of(folder)) == ex.SOURCE_FOLDER
    assert ex.assessment_source(view_of(lab)) == ex.SOURCE_LAB


@pytest.mark.parametrize("changes", [
    {}, {"monitoring": False}, {"monitoring": False, "start_failure": "Monitor could not start: SYNTHETIC"},
    {"monitoring": False, "monitor_starting": True},
])
def test_source_never_follows_the_monitoring_state(changes):
    for key, expected in (("folder:unattributed", ex.SOURCE_FOLDER), ("lab:unattributed", ex.SOURCE_LAB)):
        view = ex.build_view(snapshot(assessment=view_of(keyed(synthetic_assessment(80, "High"), key)), **changes))
        assert view.risk_source == expected
        assert view.risk_value == "80" and view.risk_scale == ex.SCORE_SCALE


def test_score_scale_and_source_appear_only_with_an_assessed_score():
    for state, snap in NINE_STATES.items():
        view = ex.build_view(snap)
        assessed = state in {S.LOW, S.UNCERTAIN, S.HIGH}
        assert (view.risk_scale == ex.SCORE_SCALE) is assessed
        assert bool(view.risk_source) is assessed
    late = ex.build_view(snapshot(assessment=view_of(keyed(synthetic_assessment(0, UNSCORED_LEVEL), "folder:x"))))
    assert (late.risk_scale, late.risk_source) == ("", "")


def test_failed_start_with_a_current_lab_assessment_states_its_recorded_source():
    lab = view_of(keyed(synthetic_assessment(100, "High", attribution="cooperative_lab"), "lab:4242:1.000000"))
    view = ex.build_view(snapshot(monitoring=False, start_failure="Monitor could not start: SYNTHETIC", assessment=lab))
    monitoring = {s.key: s.text for s in view.sections}["monitoring"]
    assert view.state is S.START_FAILED and view.pill_label == "START FAILED"
    assert view.risk_source == ex.SOURCE_LAB_WORKER
    assert "recorded from the Simulation Lab" in monitoring
    assert "not evidence that folder monitoring is running" in monitoring
    assert "An interruption after a successful start is not detected" in monitoring
    unknown = ex.build_view(snapshot(monitoring=False, assessment=view_of(synthetic_assessment(70, "Uncertain"))))
    unknown_text = {s.key: s.text for s in unknown.sections}["monitoring"]
    assert unknown.risk_source == ex.SOURCE_UNAVAILABLE
    assert "was not recorded" in unknown_text and "Simulation Lab" not in unknown_text


def test_window_risk_card_separates_score_scale_source_and_monitoring(overview):
    app, controller, window, watched = overview
    FakeMonitor.fail_with = OSError("SYNTHETIC baseline failure")
    controller.choose_folder(watched)
    controller.start_monitor()
    pump_until(app, lambda: window.overview_view.state is S.START_FAILED)
    lab = keyed(synthetic_assessment(100, "High", attribution="cooperative_lab"), "lab:4242:1.000000")
    window.on_assessment(lab)
    card = window.risk_card
    assert window.overview_pill.text_label.text() == "START FAILED"
    assert card.value_label.text() == "100" and card.suffix_label.text() == ex.SCORE_SCALE
    assert card.detail_label.text() == ex.SOURCE_LAB_WORKER
    assert not card.suffix_label.isHidden() and not card.detail_label.isHidden()
    assert ex.SCORE_SCALE in card.accessibleDescription() and ex.SOURCE_LAB_WORKER in card.accessibleDescription()
    assert card.toolTip() == ex.SCORE_NOTE and "not a probability of infection" in card.toolTip()
    assert window.assessment_source.text().startswith(ex.SOURCE_LAB_WORKER)
    window.on_assessment(None)
    assert card.value_label.text() == "—"
    assert card.suffix_label.isHidden() and card.detail_label.isHidden()


def _focus(app, window, widget):
    window.show()
    window.activateWindow()
    widget.setFocus(Qt.FocusReason.TabFocusReason)
    pump_until(app, widget.hasFocus)


def test_indicator_meters_are_keyboard_focusable_and_show_the_hover_evidence(overview):
    app, controller, window, watched = overview
    start(app, controller, window, watched)
    window.navigate("overview")
    window.on_assessment(keyed(synthetic_assessment(63, "Uncertain"), "folder:unattributed"))
    meters = [meter for meter, _maximum in window.signal_meters.values()]
    assert all(m.focusPolicy() == Qt.FocusPolicy.StrongFocus for m in meters)
    assert window.meter_detail_label.text() == window.METER_DETAIL_HINT
    first, second = meters[0], meters[1]
    _focus(app, window, first)
    assert first.name in window.meter_detail_label.text()
    assert "SYNTHETIC explanation" in window.meter_detail_label.text()
    # Hover tooltip and accessible description are preserved and carry the same evidence.
    assert first.toolTip() == first.detail == first.accessibleDescription()
    assert first.detail in window.meter_detail_label.text()
    # Tab moves to the next indicator and its evidence replaces the previous one.
    from PySide6.QtTest import QTest
    QTest.keyClick(first, Qt.Key.Key_Tab)
    pump_until(app, second.hasFocus)
    assert second.name in window.meter_detail_label.text()
    # New evidence while focused refreshes the shown detail.
    window.on_assessment(keyed(synthetic_assessment(70, "Uncertain", reason="SYNTHETIC"), "folder:unattributed"))
    assert second.value_label.text() in window.meter_detail_label.text()
    # Leaving the meters restores the hint.
    window.monitor_button.setFocus(Qt.FocusReason.TabFocusReason)   # enabled while monitoring
    pump_until(app, window.monitor_button.hasFocus)
    assert window.meter_detail_label.text() == window.METER_DETAIL_HINT


def test_focused_meter_draws_the_shared_mint_focus_ring(overview):
    app, controller, window, watched = overview
    assert "QFrame#signalMeter:focus { border: 2px solid" in STYLESHEET
    window.navigate("overview")
    meter = next(iter(window.signal_meters.values()))[0]

    def edge_is_mint() -> bool:
        image = meter.grab().toImage()
        return _mint_like(image.pixelColor(int(1 * image.devicePixelRatio()), image.height() // 2))

    window.show()
    app.processEvents()
    assert not edge_is_mint()
    _focus(app, window, meter)
    assert edge_is_mint()


def test_chart_legend_is_persistent_and_names_the_gap_semantics(overview):
    app, controller, window, watched = overview
    legend = window.chart_legend
    assert [text for _kind, text in legend.ITEMS] == ["Observed score", "Recorded thresholds",
                                                       "No current assessment (gap, not zero)"]
    assert "gap, not a zero score" in legend.accessibleDescription()
    assert ex.forbidden_terms_in(legend.accessibleDescription()) == []
    window.show()
    for assessment in (None, keyed(synthetic_assessment(88, "High"), "folder:unattributed")):
        window.on_assessment(assessment)
        app.processEvents()
        assert legend.isVisible()
    # Wraps onto further rows instead of clipping at narrow widths.
    assert legend.heightForWidth(2000) == legend.ROW_HEIGHT
    assert legend.heightForWidth(160) > legend.ROW_HEIGHT
    assert all(x + width <= 160 or x == 0 for _k, _t, x, _y, width in legend.item_positions(160)[0])


def test_narrow_gap_band_is_still_marked_without_text(app):
    chart = RiskChart()
    chart.resize(600, 240)
    chart.now_override = 1000.0
    for ts in range(945, 970):
        chart.add_point(60, float(ts))
    chart.add_point(None, 970.0)            # a ~2 s gap: far too narrow for the gap text
    for ts in range(972, 1001):
        chart.add_point(60, float(ts))
    runs = chart.visible_runs()
    assert [kind for kind, *_ in runs] == ["score", "gap", "score"]
    image = chart.grab().toImage()
    ratio = image.devicePixelRatio()

    def column(ts: float) -> list[tuple[int, int, int]]:
        x = int((31 + (ts - 1000 + 60) / 60 * (600 - 48)) * ratio)
        return [image.pixelColor(x, y).getRgb()[:3] for y in range(int(20 * ratio), int(60 * ratio))]

    # Above the line (y 20-60 px, score 60 sits lower), the gap column is shaded/hatched, unlike open plot area.
    assert column(971.0) != column(942.0)
    assert len(chart.points) == 1 + 25 + 29     # legend/hatching never alters the samples


def test_refinements_fit_at_the_minimum_window_size(overview):
    app, controller, window, watched = overview
    FakeMonitor.fail_with = OSError("SYNTHETIC baseline failure")
    controller.choose_folder(watched)
    controller.start_monitor()
    pump_until(app, lambda: window.overview_view.state is S.START_FAILED)
    window.resize(1140, 760)
    window.show()
    window.navigate("overview")
    window.on_assessment(keyed(synthetic_assessment(100, "High", attribution="cooperative_lab"), "lab:4242:1.000000"))
    for _ in range(6):
        app.processEvents()
        time.sleep(0.01)
    card = window.risk_card
    for label in (card.value_label, card.suffix_label):
        geometry = label.geometry()
        assert geometry.right() <= card.contentsRect().right() and label.width() >= label.sizeHint().width()
    detail = card.detail_label
    assert detail.height() >= detail.heightForWidth(detail.width())
    legend = window.chart_legend
    assert legend.height() >= legend.heightForWidth(legend.width())
    hint = window.meter_detail_label
    assert hint.height() >= hint.heightForWidth(hint.width())


def test_keyboard_focus_scrolls_the_indicator_details_into_view(overview):
    app, controller, window, watched = overview
    window.resize(1140, 760)
    window.show()
    window.navigate("overview")
    area = window.stack.currentWidget()
    area.verticalScrollBar().setValue(0)
    for _ in range(4):
        app.processEvents()
    detail = window.meter_detail_label
    long_text = " ".join(["SYNTHETIC multi-line explanation."] * 12)
    signals = [replace(s, explanation=long_text) for s in synthetic_assessment(63, "Uncertain").signals]
    window.on_assessment(keyed(replace(synthetic_assessment(63, "Uncertain"), signals=signals), "folder:unattributed"))
    area.verticalScrollBar().setValue(0)
    for _ in range(4):
        app.processEvents()
    meter = window.signal_meters["Process context"][0]
    _focus(app, window, meter)
    for _ in range(4):
        app.processEvents()
    top_left = detail.mapTo(area.viewport(), detail.rect().topLeft())
    bottom = top_left.y() + detail.height()
    assert 0 <= top_left.y() and bottom <= area.viewport().height()
    assert meter.name in detail.text()
