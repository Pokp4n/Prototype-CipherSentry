"""M7-B.3: File Activity and Security Alerts present stored history without changing it.

Stored records are synthetic fixtures written through the existing EventStore API
into a temporary data directory; no workload runs. ``C:\\Users\\Analyst`` is a
synthetic profile, made the "current user" for display by patching
``history.profile_prefix`` only (stored values are never touched).
"""
from __future__ import annotations

import csv
from copy import deepcopy
from dataclasses import replace
import json
import os
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import QEvent, QEventLoop, QItemSelectionModel, Qt
from PySide6.QtGui import QAccessible, QColor, QFont, QFontMetrics
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QDialog, QFileDialog, QLabel, QPushButton, QScrollArea, QTextEdit

from ciphersentry.controller import Controller
from ciphersentry.engine import DETECTION_POLICIES, FileEvent, RiskEngine, Signal, policy_fingerprint
from ciphersentry.ui import history, theme
from ciphersentry.ui.navigation import PAGE_BY_KEY
from ciphersentry.ui.theme import STYLESHEET
from ciphersentry.ui.window import MainWindow

PROFILE = r"C:\Users\Analyst"
DOCS = PROFILE + r"\Documents\Coursework"
OTHER_USER = r"C:\Users\Analyst2\Documents\shared.txt"
NAMES = [("File modification frequency", 30), ("Entropy change", 35), ("Repeated operations", 25),
         ("Directory spread", 10)]
POINTS = {90: (30, 35, 25, 0), 50: (15, 0, 25, 10), 10: (10, 0, 0, 0), 0: (0, 0, 0, 0)}


def pump(app, predicate=lambda: True, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 20)
        if predicate():
            return
        time.sleep(.01)
    assert predicate(), "The window did not reach the expected state"


def _signals(score):
    result = [Signal(name, f"synthetic value {p}", p, f"Synthetic explanation for {name.lower()}.", maximum, True)
              for (name, maximum), p in zip(NAMES, POINTS[score])]
    result.append(Signal("Process context", "Writer unavailable", 0, "Descriptive only.", 0, True))
    return result


def _response():
    return {"action": "alert_only", "allowed": False, "outcome": "not_attempted",
            "reason": f"Alert only: folder monitoring never authorizes process action ({DOCS}).",
            "checks": {"registered_detection_policy": True},
            "policy": {"name": "A", "fingerprint": policy_fingerprint(DETECTION_POLICIES["A"].config),
                       "registered": True, "experimental": False, "action_eligible": True},
            "containment": {"requested": False, "permitted": False, "attempted": False, "succeeded": False,
                            "failed": False, "released": False, "detail": ""}}


def populate(controller, now):
    """Five synthetic folder records (one unscored), one other-user record and two open alerts."""
    store, engine = controller.store, RiskEngine()
    fixtures = [(60, OTHER_USER, "modified", "Low", 0, (1.0, 1.1)),
                (48, DOCS + r"\project.pdf", "modified", "Unscored", 0, (None, None)),
                (31, DOCS + r"\notes.txt", "modified", "Low", 0, (0.0, 0.0)),
                (18, DOCS + r"\backup.zip", "created", "Low", 10, (None, 7.99)),
                (4, DOCS + r"\presentation.pptx", "moved", "Uncertain", 50, (5.10, 5.12)),
                (0, DOCS + r"\assignment.docx", "modified", "High", 90, (5.42, 7.98))]
    for offset, path, operation, level, score, entropy in fixtures:
        event = FileEvent(timestamp=now - offset, path=path, operation=operation, entropy_before=entropy[0],
                          entropy_after=entropy[1], observed_at=now - offset + .05)
        assessment = engine.ingest(event)
        if level == "Unscored":
            assessment = engine._expired_assessment("folder:unattributed", event)
            response = {"action": "none", "allowed": False, "outcome": "not_attempted", "checks": {},
                        "reason": "Late observation: stored without a risk score or response decision."}
        else:
            assessment, response = replace(assessment, level=level, score=score, signals=_signals(score)), _response()
        store.record_event(event, assessment, response)
        if level in ("High", "Uncertain"):
            store.record_alert(assessment, response)


@pytest.fixture
def ui(tmp_path, monkeypatch):
    original = history.profile_prefix
    monkeypatch.setattr(history, "profile_prefix", lambda home=None: original(PROFILE if home is None else home))
    app = QApplication.instance() or QApplication([])
    if app.styleSheet() != STYLESHEET:      # re-applying re-polishes every existing widget
        app.setStyleSheet(STYLESHEET)
    windows = []

    def create(populated=True, size=(1440, 900), data="data"):
        controller = Controller(tmp_path / data)
        controller.timer.stop()
        if populated and not controller.store.recent_events(1):
            populate(controller, time.time())
        window = MainWindow(controller)
        window.refresh_timer.stop()
        window.resize(*size)
        window.show()
        windows.append((controller, window))
        pump(app)
        return controller, window

    yield app, create
    for controller, window in windows:
        window.close()
        window.deleteLater()
        if not controller._closed:
            controller.close()
    app.sendPostedEvents(None, QEvent.Type.DeferredDelete.value)   # actually delete, so no window lingers
    app.processEvents()


def open_activity(app, window):
    window.navigate("file_activity")
    window._events_dirty = True          # pick up records stored after the window was created
    window.mark_tables_dirty()
    window.refresh_tables()
    pump(app)
    return window.events_table


def row_of(table, name):
    for row in range(table.rowCount()):
        if table.item(row, 2).text() == name:
            return row
    raise AssertionError(name)


def select(app, table, row):
    table.setCurrentCell(row, 0)
    table.selectRow(row)
    pump(app)


class DetailRows:
    """Looks a stored row up in the File Activity summary list or the "Recorded details" list."""

    def __init__(self, window):
        self.lists = (window.event_detail_rows, window.event_detail_more)

    def value(self, name):
        found = [rows.value(name) for rows in self.lists if rows.value(name) is not None]
        assert len(found) <= 1, name                    # a row is shown once, never duplicated
        return found[0] if found else None


# --- File Activity ---------------------------------------------------------------------
def test_table_keeps_columns_and_original_records_with_display_only_tooltips(ui):
    app, create = ui
    controller, window = create()
    table = open_activity(app, window)
    headers = [table.horizontalHeaderItem(c).text() for c in range(table.columnCount())]
    assert headers == ["TIME", "PROCESS / SOURCE", "FILE", "OPERATION", "RISK"]           # B3-D1
    stored = {item["id"]: item for item in controller.store.recent_events(500)}
    for row in range(table.rowCount()):
        record = table.item(row, 0).data(Qt.ItemDataRole.UserRole)
        assert record == stored[record["id"]]                                            # original record
        tip = table.item(row, 2).toolTip()
        if record["path"].startswith(PROFILE + "\\"):
            assert tip == "%USERPROFILE%" + record["path"][len(PROFILE):]
        else:
            assert tip == record["path"] == OTHER_USER                                   # other user unchanged
    unscored = table.item(row_of(table, "project.pdf"), 4)
    assert unscored.text() == "—  Unscored" and "not scored" in unscored.toolTip()
    assert table.accessibleName() == "Activity records"
    assert window.overview_table.accessibleName() == "Recent activity records"


def test_selected_record_shows_stored_evidence_and_placeholder_otherwise(ui):
    app, create = ui
    controller, window = create()
    table = open_activity(app, window)
    assert window.event_detail_placeholder.isVisible() and not window.event_detail_scroll.isVisible()
    assert window.event_detail_placeholder.isVisible()
    select(app, table, row_of(table, "assignment.docx"))
    assert window.event_detail_scroll.isVisible() and not window.event_detail_placeholder.isVisible()
    assert window.event_detail_title.text() == "assignment.docx"
    # UX3 (changed expectation): the same stored rows are split into the summary list and the
    # "Recorded details" list; every value is still asserted, from whichever list shows it.
    rows = DetailRows(window)
    assert window.event_detail_rows.value("Full path") == r"%USERPROFILE%\Documents\Coursework\assignment.docx"
    assert window.event_detail_more.value("Sampled Shannon entropy") == "5.42 → 7.98 bits/byte"
    assert rows.value("Sampled Shannon entropy") == "5.42 → 7.98 bits/byte"
    assert window.event_detail_response.value("Release") == "Not applicable (no lab worker)"
    assert window.event_detail_response.value("Recorded reason").endswith(r"(%USERPROFILE%\Documents\Coursework).")
    shown = [w.toPlainText() for w in window.event_detail_rows.findChildren(QTextEdit)]
    assert r"%USERPROFILE%\Documents\Coursework\assignment.docx" in shown
    assert not any(PROFILE in text for text in shown)
    labels = [w.text() for w in window.findChildren(QLabel) if w.isVisible()]
    assert history.PRIVACY_NOTE in labels and history.INVESTIGATION_NOTE in labels and history.EXPORT_NOTE in labels

    select(app, table, row_of(table, "project.pdf"))
    assert window.event_detail_title.text() == "project.pdf"
    assert rows.value("Window assessment") == "Not scored"
    assert rows.value("Sampled Shannon entropy") == history.NOT_MEASURED
    assert window.event_detail_pill.text_label.text() == "UNSCORED"

    select(app, table, row_of(table, "notes.txt"))
    assert rows.value("Sampled Shannon entropy") == "0.00 → 0.00 bits/byte"           # measured zero

    select(app, table, row_of(table, "presentation.pptx"))
    assert rows.value("Move source") == history.NOT_RECORDED                         # not recorded, not guessed


def test_open_in_investigation_is_the_only_investigation_cross_link(ui):
    app, create = ui
    _controller, window = create()
    open_activity(app, window)
    # M7-C.1 (OD-7) supersedes B3-D3: each page now has exactly one "Open in Investigation" action
    # (navigation only, by record identity); no other record cross-link exists.
    for key in ("file_activity", "alerts"):
        page = window.stack.widget(PAGE_BY_KEY[key].stack_index)
        texts = [b.text() for b in page.findChildren(QPushButton)]
        assert [t for t in texts if "investigat" in t.lower()] == ["Open in Investigation"], (key, texts)


def test_search_matches_original_and_displayed_paths_and_filters_clear_selection(ui, monkeypatch):
    app, create = ui
    controller, window = create()
    table = open_activity(app, window)
    queries = []
    original = controller.store.recent_events
    monkeypatch.setattr(controller.store, "recent_events", lambda limit=200: queries.append(limit) or original(limit))
    select(app, table, row_of(table, "assignment.docx"))
    for query, expected in [(DOCS + r"\assignment", {"assignment.docx"}),
                            (r"%userprofile%\documents\coursework\assign", {"assignment.docx"}),
                            ("%USERPROFILE%", {"assignment.docx", "presentation.pptx", "backup.zip", "notes.txt",
                                               "project.pdf"}),
                            ("analyst2", {"shared.txt"}), ("created", {"backup.zip"})]:
        window.search.setText(query)
        window.refresh_tables()
        pump(app)
        assert {table.item(r, 2).text() for r in range(table.rowCount())} == expected, query
    assert window.event_detail_placeholder.isVisible()            # selection filtered out → placeholder only
    assert window.event_count_label.text() == "Activity records  ·  1 shown"

    window.search.setText("no record matches this")
    window.refresh_tables()
    pump(app)
    assert not table.isVisible() and window.events_empty.isVisible()
    assert window.events_empty.title_label.text() == history.NO_MATCH_TITLE
    assert window.clear_filters_button.isVisible()
    window.risk_filter.setCurrentText("High")
    QTest.mouseClick(window.clear_filters_button, Qt.MouseButton.LeftButton)
    pump(app)
    assert window.search.text() == "" and window.risk_filter.currentIndex() == 0
    assert table.isVisible() and table.rowCount() == 6
    window.risk_filter.setCurrentText("Unscored (late)")
    window.refresh_tables()
    pump(app)
    assert [table.item(r, 2).text() for r in range(table.rowCount())] == ["project.pdf"]
    assert queries == []                                        # filtering reuses the bounded cache


def test_selection_is_kept_by_record_id_when_new_evidence_arrives(ui):
    app, create = ui
    controller, window = create()
    table = open_activity(app, window)
    select(app, table, row_of(table, "notes.txt"))
    selected_id = table.item(table.currentRow(), 0).data(Qt.ItemDataRole.UserRole)["id"]
    engine = RiskEngine()
    event = FileEvent(time.time() + 5, DOCS + r"\newest.txt", "modified")
    controller.store.record_event(event, engine.ingest(event), None)
    window._events_dirty = True
    window.refresh_tables()
    pump(app)
    assert table.item(table.currentRow(), 0).data(Qt.ItemDataRole.UserRole)["id"] == selected_id
    assert window.event_detail_title.text() == "notes.txt"


def test_enter_opens_the_unchanged_technical_record_with_full_original_paths(ui, monkeypatch):
    app, create = ui
    _controller, window = create()
    table = open_activity(app, window)
    seen = []

    def inspect(dialog):
        seen.append((dialog.findChild(QTextEdit).toPlainText(), [l.text() for l in dialog.findChildren(QLabel)]))
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(QDialog, "exec", inspect)
    select(app, table, row_of(table, "assignment.docx"))
    table.setFocus()
    QTest.keyClick(table, Qt.Key.Key_Return)
    pump(app)
    assert len(seen) == 1
    text, labels = seen[0]
    assert f"File: {DOCS}\\assignment.docx" in text and "%USERPROFILE%" not in text
    assert "MISSING / UNCERTAIN EVIDENCE" in text and "EXPERIMENTAL CONFIGURATION" in text
    assert history.TECHNICAL_RECORD_NOTE in labels
    window.open_selected_technical_record()
    assert len(seen) == 2


def test_exports_keep_full_original_paths(ui, monkeypatch, tmp_path):
    app, create = ui
    controller, window = create()
    open_activity(app, window)
    raw_before = [tuple(row) for row in controller.store._connection.execute("SELECT * FROM events ORDER BY id")]
    targets = iter([str(tmp_path / "evidence.json"), str(tmp_path / "evidence.csv")])
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (next(targets), ""))
    window.search.setText("assignment")
    window.refresh_tables()
    window.export_evidence()
    window.export_evidence()
    exported = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert {event["path"] for event in exported["events"]} >= {DOCS + r"\assignment.docx", OTHER_USER}
    assert len(exported["events"]) == 6 and "%USERPROFILE%" not in (tmp_path / "evidence.json").read_text("utf-8")
    with (tmp_path / "evidence.csv").open(encoding="utf-8", newline="") as handle:
        assert {row["path"] for row in csv.DictReader(handle)} >= {DOCS + r"\notes.txt"}
    assert [tuple(row) for row in controller.store._connection.execute("SELECT * FROM events ORDER BY id")] == raw_before


def test_count_cards_state_their_scope_and_use_existing_counts(ui):
    app, create = ui
    controller, window = create()
    open_activity(app, window)
    counts = controller.store.counts()
    assert window.activity_stored_card.value_label.text() == str(counts["events"]) == "6"
    assert window.activity_suspicious_card.value_label.text() == str(counts["suspicious_events"]) == "2"
    assert window.activity_unscored_card.value_label.text() == "1"
    captions = [w.text() for w in window.findChildren(QLabel)]
    for key in ("stored_events", "suspicious", "unscored", "open_alerts", "high_alerts", "reviewed"):
        assert history.COUNT_CAPTIONS[key] in captions, key


def test_empty_history_shows_honest_empty_states(ui):
    app, create = ui
    _controller, window = create(populated=False)
    open_activity(app, window)
    assert window.events_empty.isVisible() and window.events_empty.title_label.text() == history.NO_EVENTS_TITLE
    assert not window.clear_filters_button.isVisible()
    window.navigate("alerts")
    window.refresh_tables()
    pump(app)
    assert window.alerts_empty_label.isVisible() and history.NO_ALERTS in window.alerts_empty_label.text()
    assert window.alert_placeholder_title.isVisible() and not window.acknowledge_button.isEnabled()


# --- Security Alerts ---------------------------------------------------------------------
def open_alerts(app, window):
    window.navigate("alerts")
    window._tables_dirty = True
    window.refresh_tables()
    pump(app)
    return window.alerts_table


def test_alert_list_and_selected_alert_show_recorded_values(ui):
    app, create = ui
    controller, window = create()
    table = open_alerts(app, window)
    headers = [table.horizontalHeaderItem(c).text() for c in range(table.columnCount())]
    assert headers == ["TIME", "RISK", "SOURCE", "STATUS"] and table.accessibleName() == "Alert history"   # B3-D7
    assert [table.item(r, 1).text() for r in range(table.rowCount())] == ["90  High", "50  Uncertain"]
    # R2 (changed expectation): the cell shows the concise label; the tooltip and accessible text
    # keep the full recorded source, as does the selected alert below.
    assert {table.item(r, 2).text() for r in range(2)} == {"Folder"}
    assert {table.item(r, 2).toolTip() for r in range(2)} == {"Folder monitoring"}
    assert {table.item(r, 2).data(Qt.ItemDataRole.AccessibleTextRole) for r in range(2)} == {"Folder monitoring"}
    assert {table.item(r, 3).text() for r in range(2)} == {"Open"}
    assert window.alert_placeholder_title.isVisible() and not window.alert_tabs.isVisible()
    assert window.alert_open_card.value_label.text() == "2" and window.alert_high_card.value_label.text() == "1"
    assert window.alert_reviewed_card.value_label.text() == "0"
    select(app, table, 0)
    assert window.alert_title.text() == history.ALERT_TITLES["High"]
    assert window.alert_score_label.text() == "90/100"
    # UX5 (changed expectation): the former meta line is shown as at-a-glance rows.
    glance = window.alert_glance
    assert glance.value("Policy") == "Policy A · audit only"
    assert glance.value("Source") == "Folder monitoring · Writer not verified"
    assert glance.value("Status").startswith("Open · not yet reviewed · recorded ")
    assert glance.value("Certainty") == history.NOT_CONFIRMED
    assert window.alert_policy_rows.value("Fingerprint") == policy_fingerprint(DETECTION_POLICIES["A"].config)
    assert window.alert_source_note.text() == history.FOLDER_NO_AUTOMATIC
    assert "MISSING / UNCERTAIN EVIDENCE" in window.alert_details.toPlainText()
    assert [window.alert_tabs.tabText(i) for i in range(window.alert_tabs.count())] == [
        "Explanation", "Evidence", "Response"]


def test_acknowledgement_persists_and_has_no_other_effect(ui, monkeypatch):
    app, create = ui
    controller, window = create()
    table = open_alerts(app, window)
    calls = []
    for name in ("pause_lab", "resume_lab", "stop_lab", "select_detection_policy", "start_lab", "toggle_monitor"):
        if hasattr(controller, name):
            monkeypatch.setattr(controller, name, lambda *a, _n=name, **k: calls.append(_n))
    settings = deepcopy(controller.settings)
    events_before = [tuple(row) for row in controller.store._connection.execute("SELECT * FROM events ORDER BY id")]
    alerts_before = {row["id"]: dict(row) for row in controller.store._connection.execute("SELECT * FROM alerts")}
    select(app, table, 0)
    alert_id = table.item(0, 0).data(Qt.ItemDataRole.UserRole)["id"]
    assert window.acknowledge_button.isEnabled() and window.acknowledge_button.text() == "Mark as reviewed"
    assert window.alert_review_note.text() == history.REVIEW_NOTE                                       # B3-D8
    QTest.mouseClick(window.acknowledge_button, Qt.MouseButton.LeftButton)
    pump(app)
    assert table.item(table.currentRow(), 3).text() == "Reviewed"
    assert not window.acknowledge_button.isEnabled() and window.acknowledge_button.text() == "Reviewed"
    assert window.alert_reviewed_card.value_label.text() == "1" and window.alert_open_card.value_label.text() == "1"
    assert "alert acknowledged" in window.actions_label.text()
    assert calls == [] and controller.settings == settings
    assert [tuple(r) for r in controller.store._connection.execute("SELECT * FROM events ORDER BY id")] == events_before
    after = {row["id"]: dict(row) for row in controller.store._connection.execute("SELECT * FROM alerts")}
    assert after[alert_id]["status"] == "acknowledged"
    for key, row in alerts_before.items():                       # only the status of the reviewed alert changed
        expected = dict(row, status="acknowledged") if key == alert_id else row
        assert after[key] == expected
    window.close()
    controller.close()

    reopened, second = create(data="data")                       # same data directory, new controller
    assert {a["id"]: a["status"] for a in reopened.store.recent_alerts(100)}[alert_id] == "acknowledged"
    table = open_alerts(app, second)
    assert table.item(0, 3).text() == "Reviewed"


def test_rebuilt_alert_details_leave_no_stale_widgets_behind(ui):
    app, create = ui
    _controller, window = create()
    table = open_alerts(app, window)
    select(app, table, 0)
    window.acknowledge_selected_alert()          # status change rebuilds the explanation and rows
    select(app, table, 1)
    select(app, table, 0)
    for container in (window.alert_explanation_layout.parentWidget(), window.alert_response_rows,
                      window.alert_policy_rows, window.event_detail_rows):
        children = [w for w in container.findChildren(QLabel) + container.findChildren(QTextEdit)
                    if w.parentWidget() is container]
        layout = container.layout()
        in_layout = {layout.itemAt(i).widget() for i in range(layout.count())}
        assert all(w in in_layout for w in children), container.objectName()   # nothing stale painted
    titles = [w.text() for w in window.alert_explanation_layout.parentWidget().findChildren(QLabel)
              if w.objectName() == "detailHeading"]
    assert titles == list(history.EXPLANATION_TITLES)

def test_legacy_alert_is_labelled_and_reports_missing_audit_fields(ui):
    app, create = ui
    controller, window = create(populated=False)
    assessment = RiskEngine().ingest(FileEvent(time.time() - 300, PROFILE + r"\Archive\old.xlsx", "modified")).to_dict()
    assessment.pop("config")
    with controller.store._connection as connection:
        connection.execute(
            "INSERT INTO alerts (timestamp, key, pid, process_name, level, score, reason, response_action, "
            "response_reason, status, assessment_json, response_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (time.time() - 300, "folder:unattributed", None, "Unattributed activity", "Elevated", 55, "Legacy.",
             "alert_only", "Legacy record.", "open", json.dumps(assessment),
             json.dumps({"action": "alert_only", "allowed": False, "reason": "Legacy record."})))
    table = open_alerts(app, window)
    assert table.item(0, 1).text() == "55  Elevated (legacy)"
    select(app, table, 0)
    assert window.alert_title.text() == history.ALERT_TITLES["Elevated"]
    assert window.alert_policy_rows.value("Recorded policy (audit only)") == history.POLICY_NOT_RECORDED
    assert window.alert_response_rows.value("Actual outcome") == history.NOT_RECORDED
    assert window.alert_glance.value("Policy") == "Policy not recorded"          # UX5: was the meta line
    assert table.item(0, 2).text() == "Folder"                                   # recorded folder key


# --- Accessibility and layout --------------------------------------------------------------
@pytest.mark.parametrize("size", [(1440, 900), (1140, 760)])
def test_columns_fit_their_headers_and_cells_at_supported_sizes(ui, size):
    app, create = ui
    _controller, window = create(size=size)
    table = open_activity(app, window)
    header_font = QFont(table.font())
    header_font.setPixelSize(10)
    header_font.setWeight(QFont.Weight.DemiBold)
    header_metrics, body_metrics = QFontMetrics(header_font), QFontMetrics(table.font())
    for column in range(table.columnCount()):
        width = table.columnWidth(column)
        assert header_metrics.horizontalAdvance(table.horizontalHeaderItem(column).text()) + 18 <= width, column
        if column != 2:
            for row in range(table.rowCount()):
                assert body_metrics.horizontalAdvance(table.item(row, column).text()) + 18 <= width, (column, row)
    assert table.horizontalScrollBar().maximum() == 0
    wanted = Qt.Orientation.Horizontal if size[0] >= window.ACTIVITY_SIDE_BY_SIDE_WIDTH else Qt.Orientation.Vertical
    assert window.activity_splitter.orientation() == wanted


def test_long_paths_wrap_inside_the_detail_panel(ui):
    app, create = ui
    controller, window = create(size=(1440, 900))
    deep = DOCS + "\\" + "\\".join(["a-very-long-folder-name-without-spaces"] * 6) + "\\file.txt"
    event = FileEvent(time.time() + 10, deep, "modified")
    controller.store.record_event(event, RiskEngine().ingest(event), None)
    table = open_activity(app, window)
    select(app, table, row_of(table, "file.txt"))
    pump(app)
    scroll = window.event_detail_scroll
    assert scroll.horizontalScrollBar().maximum() == 0
    assert scroll.widget().width() <= scroll.viewport().width()
    value = next(w for w in window.event_detail_rows.findChildren(QTextEdit)
                 if w.toPlainText().startswith("%USERPROFILE%\\Documents"))
    assert value.toPlainText() == history.display_path(deep)                       # exact text, copyable


def test_tables_show_a_visible_keyboard_focus_ring(ui):
    app, create = ui
    _controller, window = create()
    table = open_activity(app, window)
    window.activateWindow()
    window.search.setFocus(Qt.FocusReason.TabFocusReason)
    pump(app, window.search.hasFocus)
    before = table.grab().toImage().pixelColor(0, table.height() // 2).name().upper()
    table.setFocus(Qt.FocusReason.TabFocusReason)
    pump(app, table.hasFocus)
    image = table.grab().toImage()
    edge = [image.pixelColor(x, image.height() // 2).name().upper() for x in (0, 1)]
    assert edge == [theme.MINT.upper()] * 2 and before != theme.MINT.upper()
    alerts = open_alerts(app, window)
    alerts.setFocus(Qt.FocusReason.TabFocusReason)
    pump(app, alerts.hasFocus)
    image = alerts.grab().toImage()
    assert image.pixelColor(0, image.height() // 2).name().upper() == theme.MINT.upper()


# --- M7-B.3 bounded UX refinement (R1-R3, UX1-UX8) -------------------------------------------
def page_area(window):
    area = window.stack.currentWidget()
    assert isinstance(area, QScrollArea)
    return area


def in_page_viewport(window, widget):
    """True when ``widget`` lies entirely inside the visible part of the current page."""
    area = page_area(window)
    top_left = widget.mapTo(area.viewport(), widget.rect().topLeft())
    return area.viewport().rect().contains(top_left) and area.viewport().rect().contains(
        top_left + widget.rect().bottomRight())


def _luminance(color):
    def channel(value):
        value /= 255
        return value / 12.92 if value <= 0.03928 else ((value + 0.055) / 1.055) ** 2.4
    return 0.2126 * channel(color.red()) + 0.7152 * channel(color.green()) + 0.0722 * channel(color.blue())


def test_r1_privacy_notices_are_page_specific_and_accurate(ui):
    app, create = ui
    _controller, window = create()
    open_activity(app, window)
    activity = window.stack.widget(PAGE_BY_KEY["file_activity"].stack_index)
    alerts = window.stack.widget(PAGE_BY_KEY["alerts"].stack_index)
    activity_texts = [w.text() for w in activity.findChildren(QLabel)]
    alert_texts = [w.text() for w in alerts.findChildren(QLabel)]
    assert history.PRIVACY_NOTE in activity_texts and history.ALERTS_PRIVACY_NOTE not in activity_texts
    assert history.ALERTS_PRIVACY_NOTE in alert_texts and history.PRIVACY_NOTE not in alert_texts
    for note in (history.PRIVACY_NOTE, history.ALERTS_PRIVACY_NOTE):
        assert "copied as displayed" in note and "not anonymization" in note
    # Security Alerts has no technical-record dialog: its notice points to the JSON export only.
    assert "technical record" not in history.ALERTS_PRIVACY_NOTE.lower()
    assert "JSON export" in history.ALERTS_PRIVACY_NOTE and "CSV export contains file events only" in \
        history.ALERTS_PRIVACY_NOTE
    assert not [b for b in alerts.findChildren(QPushButton) if "technical" in b.text().lower()]


def test_r1_copy_gives_the_displayed_text_and_exports_keep_originals(ui, monkeypatch, tmp_path):
    app, create = ui
    controller, window = create()
    table = open_alerts(app, window)
    table.setFocus()
    table.setCurrentCell(0, 2)
    QTest.keyClick(table, Qt.Key.Key_C, Qt.KeyboardModifier.ControlModifier)
    assert QApplication.clipboard().text() == "Folder"                 # copied as displayed (cell)
    targets = iter([str(tmp_path / "e.json"), str(tmp_path / "e.csv")])
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (next(targets), ""))
    window.export_evidence()
    window.export_evidence()
    exported = json.loads((tmp_path / "e.json").read_text(encoding="utf-8"))
    assert len(exported["alerts"]) == 2                                  # original alert records: JSON
    assert all(a["response"]["reason"].endswith(f"({DOCS}).") for a in exported["alerts"])   # full path
    with (tmp_path / "e.csv").open(encoding="utf-8", newline="") as handle:
        assert len(list(csv.DictReader(handle))) == len(exported["events"])   # CSV: file events only


@pytest.mark.parametrize("size", [(1440, 900), (1140, 760)])
def test_r2_source_cells_are_readable_with_full_text_kept(ui, size):
    app, create = ui
    controller, window = create(size=size)
    assessment = RiskEngine().ingest(FileEvent(time.time() - 300, PROFILE + r"\Archive\old.xlsx", "modified")).to_dict()
    with controller.store._connection as connection:                     # legacy row widens RISK
        connection.execute(
            "INSERT INTO alerts (timestamp, key, pid, process_name, level, score, reason, response_action, "
            "response_reason, status, assessment_json, response_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (time.time() - 300, "folder:unattributed", None, "Unattributed activity", "Elevated", 55, "Legacy.",
             "alert_only", "Legacy record.", "acknowledged", json.dumps(assessment), "{}"))
    table = open_alerts(app, window)
    metrics = QFontMetrics(table.font())
    for row in range(table.rowCount()):
        item = table.item(row, 2)
        assert item.text() == "Folder" and item.toolTip() == "Folder monitoring"
        # 18 px cell padding plus 12 px slack: native Segoe UI at 125 % renders wider than offscreen.
        assert metrics.horizontalAdvance(item.text()) + 18 + 12 <= table.columnWidth(2), (size, row)


def test_r2_unknown_source_is_not_abbreviated():
    view = history.AlertView.from_record({"id": 1, "level": "High", "score": 90, "status": "open",
                                          "key": "other:x", "timestamp": 1.0, "assessment": {}})
    assert view.source_short == view.source == "Unavailable"


def test_r3_selected_rows_keep_white_text_with_measured_contrast(ui):
    app, create = ui
    _controller, window = create()
    table = open_activity(app, window)
    assert f"selection-color: {theme.TEXT};" in STYLESHEET
    select(app, table, row_of(table, "notes.txt"))
    rect = table.visualRect(table.model().index(table.currentRow(), 0))
    corner = table.viewport().mapTo(window, rect.topLeft())               # composited window pixels
    background = window.grab().toImage().pixelColor(corner.x() + 3, corner.y() + 3)
    text = QColor(theme.TEXT)
    lighter, darker = sorted([_luminance(text), _luminance(background)], reverse=True)
    # WCAG AA text threshold; native Windows captures measure higher (8.24 : 1 before this stage).
    assert (lighter + .05) / (darker + .05) >= 4.5


def test_ux1_compact_cards_keep_every_caption_and_leave_the_overview_unchanged(ui):
    app, create = ui
    _controller, window = create(size=(1140, 760))
    open_activity(app, window)
    cards = [window.activity_stored_card, window.activity_suspicious_card, window.activity_unscored_card,
             window.alert_open_card, window.alert_high_card, window.alert_reviewed_card]
    for card, key in zip(cards, ("stored_events", "suspicious", "unscored", "open_alerts", "high_alerts", "reviewed")):
        assert card.caption_label.text() == history.COUNT_CAPTIONS[key]
        assert card.minimumHeight() == 96 and card.layout().contentsMargins().top() == 11
        assert "font-size: 11px" in card.caption_label.styleSheet()
    for card in cards[:3]:                                                # visible page: nothing clipped
        caption = card.caption_label
        assert caption.height() >= caption.heightForWidth(caption.width()), card.title_label.text()
    for card in (window.risk_card, window.alerts_card):                   # B.2 Overview cards: default
        assert card.minimumHeight() == 116 and card.layout().contentsMargins().top() == 15
        assert "font-size: 10px" in card.caption_label.styleSheet()
        assert "font-size: 28px" in card.value_label.styleSheet()


def test_ux2_only_positive_suspicious_and_high_counts_are_coloured(ui):
    app, create = ui
    controller, window = create()
    open_alerts(app, window)
    open_activity(app, window)
    assert window.activity_suspicious_card.value_tone == "uncertain"
    assert theme.RISK_UNCERTAIN in window.activity_suspicious_card.value_label.styleSheet()
    assert window.alert_high_card.value_tone == "high"
    for card in (window.activity_stored_card, window.activity_unscored_card, window.alert_open_card,
                 window.alert_reviewed_card):
        assert card.value_tone == "" and theme.TEXT in card.value_label.styleSheet()
    _empty, blank = create(populated=False, data="empty")
    open_alerts(app, blank)
    open_activity(app, blank)
    assert blank.activity_suspicious_card.value_tone == "" and blank.alert_high_card.value_tone == ""


def test_ux3_summary_first_order_and_export_clarified(ui):
    app, create = ui
    _controller, window = create()
    table = open_activity(app, window)
    select(app, table, row_of(table, "presentation.pptx"))
    assert [name for name, _ in window.event_detail_rows.rows] == [
        "Full path", "Recorded operation", "Move source", "Evidence source", "Writer"]
    assert [name for name, _ in window.event_detail_more.rows] == [
        "Recorded time", "Observed by collector", "Sampled Shannon entropy", "Measurement scope",
        "Window assessment", "Recorded thresholds"]
    body = window.event_detail_body.layout()
    order = [body.itemAt(i).widget() for i in range(body.count()) if body.itemAt(i).widget() is not None]
    headings = [w.text() for w in order if isinstance(w, QLabel) and w.objectName() in ("detailHeading",
                                                                                         "missingHeading")]
    assert headings == ["What happened?", "Missing evidence", history.RECORDED_DETAILS, "Recorded response",
                        "Supplementary evidence"]
    assert window.technical_record_button.isVisible()
    assert window.activity_export_button.toolTip() == history.EXPORT_TOOLTIP
    assert window.activity_export_button.text() == "Export JSON / CSV"


def test_ux4_view_selected_evidence_only_scrolls_when_asked(ui):
    app, create = ui
    _controller, window = create(size=(1140, 760))
    table = open_activity(app, window)
    assert window.activity_splitter.orientation() == Qt.Orientation.Vertical
    assert not window.selected_strip.isVisible() and not window.view_evidence_button.isVisible()
    area = page_area(window)
    area.verticalScrollBar().setValue(0)
    window.activateWindow()
    table.setFocus(Qt.FocusReason.TabFocusReason)
    select(app, table, 0)
    QTest.keyClick(table, Qt.Key.Key_Down)                               # keyboard navigation
    pump(app)
    assert area.verticalScrollBar().value() == 0                         # no automatic scrolling
    assert window.selected_strip.isVisible() and window.view_evidence_button.isVisible()
    assert window.selected_strip.text().startswith(history.SELECTED_PREFIX + " presentation.pptx")
    assert not in_page_viewport(window, window.event_detail_card)
    QTest.mouseClick(window.view_evidence_button, Qt.MouseButton.LeftButton)
    pump(app)
    assert area.verticalScrollBar().value() > 0
    assert in_page_viewport(window, window.technical_record_button)
    pump(app, window.technical_record_button.hasFocus)
    assert "investigat" not in window.view_evidence_button.text().lower()


def test_ux4_no_strip_side_by_side(ui):
    app, create = ui
    _controller, window = create(size=(1440, 900))
    table = open_activity(app, window)
    select(app, table, 0)
    assert window.activity_splitter.orientation() == Qt.Orientation.Horizontal
    assert not window.selected_strip.isVisible() and not window.view_evidence_button.isVisible()


@pytest.mark.parametrize("size", [(1440, 900), (1140, 760)])
def test_ux5_ux6_alert_summary_and_review_action_are_visible(ui, size):
    app, create = ui
    _controller, window = create(size=size)
    table = open_alerts(app, window)
    page_area(window).verticalScrollBar().setValue(0)
    select(app, table, 0)
    assert window.alert_score_caption.isVisible() and window.alert_score_caption.text() == history.SCORE_CAPTION
    assert "not a probability of infection" in history.SCORE_CAPTION
    assert [name for name, _ in window.alert_glance.rows] == ["Status", "Source", "Certainty", "Policy",
                                                              "Next step"]
    assert window.acknowledge_button.isEnabled() and in_page_viewport(window, window.acknowledge_button), size
    assert window.alert_review_note.isVisible() and window.alert_review_note.text() == history.REVIEW_NOTE
    assert [window.alert_tabs.tabText(i) for i in range(3)] == ["Explanation", "Evidence", "Response"]


def test_ux6_technical_record_action_is_visible_when_a_record_is_selected(ui):
    app, create = ui
    _controller, window = create(size=(1440, 900))
    table = open_activity(app, window)
    page_area(window).verticalScrollBar().setValue(0)
    assert not window.technical_record_button.isVisible()
    select(app, table, 0)
    assert window.technical_record_button.isVisible() and in_page_viewport(window, window.technical_record_button)


def test_ux7_no_nested_scrollbars_for_the_stacked_detail_and_evidence_text(ui):
    app, create = ui
    _controller, window = create(size=(1140, 760))
    table = open_activity(app, window)
    select(app, table, row_of(table, "assignment.docx"))
    pump(app)
    scroll = window.event_detail_scroll
    assert not scroll.verticalScrollBar().isVisible()
    assert scroll.height() >= window.event_detail_body.heightForWidth(scroll.viewport().width())
    alerts = open_alerts(app, window)
    select(app, alerts, 1)
    window.alert_tabs.setCurrentIndex(1)
    pump(app)
    details = window.alert_details
    assert not details.verticalScrollBar().isVisible()
    assert details.height() >= int(details.document().size().height())
    assert "MISSING / UNCERTAIN EVIDENCE" in details.toPlainText()
    _c2, wide = create(size=(1440, 900), data="wide")                    # side by side: own scroll kept
    wide_table = open_activity(app, wide)
    select(app, wide_table, 0)
    assert wide.event_detail_scroll.verticalScrollBarPolicy() == Qt.ScrollBarPolicy.ScrollBarAsNeeded


def test_ux8_keyboard_order_and_tab_navigation(ui):
    app, create = ui
    _controller, window = create(size=(1140, 760))
    open_activity(app, window)

    def next_control(widget):     # next Tab stop: skip own children and widgets without Tab focus
        following = widget.nextInFocusChain()
        while widget.isAncestorOf(following) or not (
                following.focusPolicy().value & Qt.FocusPolicy.TabFocus.value):
            following = following.nextInFocusChain()
        return following

    assert next_control(window.activity_export_button) is window.events_table
    assert next_control(window.events_table) is window.view_evidence_button
    assert next_control(window.view_evidence_button) is window.technical_record_button
    alerts = open_alerts(app, window)
    select(app, alerts, 0)
    window.activateWindow()
    alerts.setFocus(Qt.FocusReason.TabFocusReason)
    pump(app, alerts.hasFocus)
    window.focusNextChild()
    pump(app, window.acknowledge_button.hasFocus)
    window.focusNextChild()
    bar = window.alert_tabs.tabBar()
    pump(app, bar.hasFocus)
    QTest.keyClick(bar, Qt.Key.Key_Right)
    pump(app)
    assert window.alert_tabs.currentIndex() == 1


def test_ux8_real_tab_key_leaves_both_tables_and_arrows_still_move(ui):
    app, create = ui
    _controller, window = create(size=(1140, 760))
    table = open_activity(app, window)
    assert not table.tabKeyNavigation() and not window.alerts_table.tabKeyNavigation()
    select(app, table, 0)
    window.activateWindow()
    table.setFocus(Qt.FocusReason.TabFocusReason)
    pump(app, table.hasFocus)
    QTest.keyClick(table, Qt.Key.Key_Right)                               # arrow keys move between cells
    pump(app)
    assert table.currentColumn() == 1 and table.hasFocus()
    QTest.keyClick(table, Qt.Key.Key_Tab)                                 # Tab leaves the table
    pump(app, window.view_evidence_button.hasFocus)
    assert window.view_evidence_button.hasFocus()
    table.setFocus(Qt.FocusReason.TabFocusReason)
    pump(app, table.hasFocus)
    QTest.keyClick(table, Qt.Key.Key_Backtab, Qt.KeyboardModifier.ShiftModifier)
    pump(app, window.activity_export_button.hasFocus)
    assert window.activity_export_button.hasFocus()
    alerts = open_alerts(app, window)
    select(app, alerts, 0)
    window.activateWindow()
    alerts.setFocus(Qt.FocusReason.TabFocusReason)
    pump(app, alerts.hasFocus)
    QTest.keyClick(alerts, Qt.Key.Key_Tab)
    pump(app, window.acknowledge_button.hasFocus)
    assert window.acknowledge_button.hasFocus()


# --- UXR-4: selection consistency --------------------------------------------------------
# Two kinds of test are kept apart:
# * "accessibility-interface" tests select through Qt's QAccessibleSelectionInterface in-process:
#   clear(), then select(cell), which is the Qt call the Windows UI Automation SelectionItem.Select()
#   bridge makes. It changes the selection but not Qt's current cell. These are not screen-reader
#   tests; native UI Automation is exercised separately in the packaged application.
# * "ordinary" tests use mouse and keyboard events.
# All records are synthetic and every store is an isolated temporary one.
UXR4_PROTECTIVE = ("pause_lab", "resume_lab", "stop_lab", "select_detection_policy", "start_lab", "toggle_monitor")


def accessible_select(app, table, row):
    table_interface = QAccessible.queryAccessibleInterface(table)
    selection = table_interface.selectionInterface()
    assert selection is not None, "Qt accessibility selection interface unavailable"
    cells = (table_interface.child(i) for i in range(table_interface.childCount()))
    cell = next(c for c in cells if c is not None and c.role() == QAccessible.Role.Cell
                and c.tableCellInterface().rowIndex() == row and c.tableCellInterface().columnIndex() == 0)
    selection.clear()
    assert selection.select(cell)
    pump(app)


def highlighted_row(table):
    """The single highlighted row, read from Qt's selection model (independent of the window code)."""
    rows = {index.row() for index in table.selectionModel().selectedIndexes()}
    return rows.pop() if len(rows) == 1 else None


def alert_statuses(controller):
    return {alert["id"]: alert["status"] for alert in controller.store.recent_alerts(100)}


def guard_actions(controller, monkeypatch):
    """Record any protective action and every acknowledgement (the controller's own method still runs)."""
    protective, acknowledged = [], []
    for name in UXR4_PROTECTIVE:
        if hasattr(controller, name):
            monkeypatch.setattr(controller, name, lambda *a, _n=name, **k: protective.append(_n))
    original = controller.acknowledge_alert
    monkeypatch.setattr(controller, "acknowledge_alert", lambda alert_id: acknowledged.append(alert_id) or original(alert_id))
    return protective, acknowledged


def alert_id(table, row):
    return table.item(row, 0).data(Qt.ItemDataRole.UserRole)["id"]


def test_uxr4_accessibility_selection_shows_and_acknowledges_only_the_highlighted_alert(ui, monkeypatch):
    app, create = ui
    controller, window = create()
    table = open_alerts(app, window)
    protective, acknowledged = guard_actions(controller, monkeypatch)
    before = alert_statuses(controller)
    high_id, uncertain_id = alert_id(table, 0), alert_id(table, 1)
    select(app, table, 1)                                                # ordinary selection first
    assert window.alert_title.text() == history.ALERT_TITLES["Uncertain"]
    accessible_select(app, table, 0)                                     # accessibility-interface selection
    assert highlighted_row(table) == 0 and table.currentRow() == 0   # current cell follows the highlight
    assert window.alert_title.text() == history.ALERT_TITLES["High"] and window.alert_score_label.text() == "90/100"
    assert window.acknowledge_button.isEnabled()
    assert alert_statuses(controller) == before and acknowledged == []    # selecting never acknowledges
    QTest.mouseClick(window.acknowledge_button, Qt.MouseButton.LeftButton)
    pump(app)
    assert acknowledged == [high_id]                                     # exactly the highlighted, displayed alert
    after = alert_statuses(controller)
    assert after[high_id] == "acknowledged" and after[uncertain_id] == "open"
    assert alert_id(table, highlighted_row(table)) == high_id and window.acknowledge_button.text() == "Reviewed"
    assert protective == []


def test_uxr4_accessibility_selection_shows_and_opens_the_highlighted_file_record(ui, monkeypatch):
    app, create = ui
    _controller, window = create()
    table = open_activity(app, window)
    opened = []
    monkeypatch.setattr(window, "show_event_details", lambda t, r: opened.append(t.item(r, 2).text()))
    select(app, table, row_of(table, "notes.txt"))
    target = row_of(table, "assignment.docx")
    accessible_select(app, table, target)
    assert window.event_detail_title.text() == "assignment.docx" and table.currentRow() == target
    window.open_selected_technical_record()
    table.setFocus()
    QTest.keyClick(table, Qt.Key.Key_Return)                             # Enter opens the highlighted record
    pump(app)
    assert opened == ["assignment.docx", "assignment.docx"]
    QTest.keyClick(table, Qt.Key.Key_Down)                               # keyboard continues from the highlight
    pump(app)
    assert highlighted_row(table) == target + 1 == table.currentRow()
    assert window.event_detail_title.text() == table.item(target + 1, 2).text()


def test_uxr4_inconsistent_ambiguous_or_empty_selection_never_acknowledges(ui, monkeypatch):
    app, create = ui
    controller, window = create()
    table = open_alerts(app, window)
    protective, acknowledged = guard_actions(controller, monkeypatch)
    before = alert_statuses(controller)
    rows = QItemSelectionModel.SelectionFlag.Rows
    select(app, table, 0)
    assert window.alert_title.text() == history.ALERT_TITLES["High"]
    # 1. The highlight moves while the panel does not (signals blocked): highlighted and displayed
    #    alerts disagree, so nothing is acknowledged and the panel is re-synchronised instead.
    table.blockSignals(True)
    table.selectionModel().select(table.model().index(1, 0), QItemSelectionModel.SelectionFlag.ClearAndSelect | rows)
    table.blockSignals(False)
    assert window.alert_title.text() == history.ALERT_TITLES["High"]
    window.acknowledge_selected_alert()
    pump(app)
    assert acknowledged == [] and alert_statuses(controller) == before
    assert window.alert_title.text() == history.ALERT_TITLES["Uncertain"]
    # 2. Ambiguous: two rows highlighted (possible through the selection API): no alert is shown
    #    and review is unavailable until one consistent selection exists.
    table.selectionModel().select(table.model().index(0, 0), QItemSelectionModel.SelectionFlag.Select | rows)
    pump(app)
    assert highlighted_row(table) is None
    assert window.alert_placeholder_title.isVisible() and not window.acknowledge_button.isEnabled()
    window.acknowledge_selected_alert()
    pump(app)
    assert acknowledged == [] and alert_statuses(controller) == before
    # 3. Cleared selection.
    table.clearSelection()
    pump(app)
    assert window.alert_placeholder_title.isVisible() and not window.acknowledge_button.isEnabled()
    window.acknowledge_selected_alert()
    pump(app)
    assert acknowledged == [] and alert_statuses(controller) == before and protective == []
    # 4. File Activity: an ambiguous selection shows no record and offers no technical record.
    activity = open_activity(app, window)
    activity.selectionModel().select(activity.model().index(0, 0), QItemSelectionModel.SelectionFlag.ClearAndSelect | rows)
    activity.selectionModel().select(activity.model().index(1, 0), QItemSelectionModel.SelectionFlag.Select | rows)
    pump(app)
    assert window._selected_event_record() is None
    assert window.event_detail_placeholder.isVisible() and not window.technical_record_button.isVisible()


def test_uxr4_selection_follows_the_record_through_refresh_removal_and_filtering(ui, monkeypatch):
    app, create = ui
    controller, window = create()
    table = open_alerts(app, window)
    protective, acknowledged = guard_actions(controller, monkeypatch)
    uncertain_id = alert_id(table, 1)
    accessible_select(app, table, 1)
    engine = RiskEngine()                                                # a newer alert shifts every row down
    event = FileEvent(time.time() + 5, DOCS + r"\later.docx", "modified")
    controller.store.record_alert(replace(engine.ingest(event), level="High", score=90, signals=_signals(90)),
                                  _response())
    window._tables_dirty = True
    window.refresh_tables()
    pump(app)
    row = highlighted_row(table)
    assert row == 2 and alert_id(table, row) == uncertain_id and table.currentRow() == 2
    assert window.alert_title.text() == history.ALERT_TITLES["Uncertain"]
    with controller.store._connection as connection:                     # the selected record leaves the list
        connection.execute("DELETE FROM alerts WHERE id = ?", (uncertain_id,))
    window._tables_dirty = True
    window.refresh_tables()
    pump(app)
    assert highlighted_row(table) is None                       # no other alert inherits the highlight
    assert window.alert_placeholder_title.isVisible() and not window.acknowledge_button.isEnabled()
    assert acknowledged == [] and protective == []

    activity = open_activity(app, window)
    accessible_select(app, activity, row_of(activity, "assignment.docx"))
    newer = FileEvent(time.time() + 5, DOCS + r"\newest.txt", "modified")   # new evidence arrives
    controller.store.record_event(newer, engine.ingest(newer), None)
    window._events_dirty = True
    window.refresh_tables()
    pump(app)
    assert activity.item(highlighted_row(activity), 2).text() == "assignment.docx"
    assert window.event_detail_title.text() == "assignment.docx"
    window.search.setText("assignment")                                  # the filter keeps the record
    window.refresh_tables()
    pump(app)
    assert activity.item(highlighted_row(activity), 2).text() == "assignment.docx"
    window.search.setText("notes")                                       # the filter removes it
    window.refresh_tables()
    pump(app)
    assert highlighted_row(activity) is None and window._selected_event_record() is None
    assert window.event_detail_placeholder.isVisible() and not window.technical_record_button.isVisible()


def test_uxr4_ordinary_mouse_and_keyboard_selection_is_unchanged(ui, monkeypatch):
    app, create = ui
    controller, window = create()
    table = open_activity(app, window)

    def click(view, row):
        rect = view.visualRect(view.model().index(row, 1))
        QTest.mouseClick(view.viewport(), Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier, rect.center())
        pump(app)

    notes = row_of(table, "notes.txt")
    click(table, notes)
    assert window.event_detail_title.text() == "notes.txt" and highlighted_row(table) == notes == table.currentRow()
    table.setFocus()
    QTest.keyClick(table, Qt.Key.Key_Up)
    pump(app)
    assert highlighted_row(table) == notes - 1 == table.currentRow()
    assert window.event_detail_title.text() == table.item(notes - 1, 2).text()

    alerts = open_alerts(app, window)
    protective, acknowledged = guard_actions(controller, monkeypatch)
    click(alerts, 1)
    assert window.alert_title.text() == history.ALERT_TITLES["Uncertain"]
    alerts.setFocus()
    QTest.keyClick(alerts, Qt.Key.Key_Up)
    pump(app)
    assert window.alert_title.text() == history.ALERT_TITLES["High"] and alerts.currentRow() == 0
    high_id = alert_id(alerts, 0)
    QTest.mouseClick(window.acknowledge_button, Qt.MouseButton.LeftButton)
    pump(app)
    assert acknowledged == [high_id] and protective == []
