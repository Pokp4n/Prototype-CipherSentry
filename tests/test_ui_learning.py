"""M7-C.2 Learning Centre: static lessons, educational examples, the knowledge check and Sentry.

Test names carry the acceptance-criterion IDs (LC-C, LC-M, LC-EX, QC, SN, NAV-L, SAFE-L, A11Y-L,
LAY-L). Presentation only: no workload, ETW session, process action or file measurement."""
from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import re
import sqlite3
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import QEventLoop, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import (
    QAbstractButton, QApplication, QCheckBox, QLabel, QLineEdit, QPushButton, QRadioButton, QScrollArea, QTextEdit,
    QWidget,
)

from ciphersentry import block_entropy, chi_square, engine, file_header
from ciphersentry.controller import Controller
from ciphersentry.ui import assets, learning_content as lc, navigation, theme
from ciphersentry.ui.explanations import forbidden_terms_in
from ciphersentry.ui.learning_page import (
    LEARNING_PAGE_STYLE, SIDE_BY_SIDE_WIDTH, ExampleBlockGrid, ExampleFrame, LearningPage, MascotView,
)
from ciphersentry.ui.theme import STYLESHEET
from ciphersentry.ui.window import MainWindow

CONTROLLER_ACTIONS = ["start_monitor", "stop_monitor", "choose_folder", "start_lab", "pause_lab", "resume_lab",
                      "stop_lab", "save_settings", "select_detection_policy", "acknowledge_alert", "export"]
# Related pages per module (preparation document 03, LC-OD-9).
EXPECTED_LINKS = {1: ["alerts"], 2: ["overview"], 3: ["investigation", "simulation"],
                  4: ["investigation", "simulation"], 5: ["alerts"], 6: ["simulation"]}
EXPECTED_POSES = {1: "teaching", 2: "teaching", 3: "teaching", 4: "investigating", 5: "teaching", 6: "experiment"}


# --- fixtures and helpers -------------------------------------------------------------------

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
    # One window per module (construction dominates GUI test cost); each test sets the state it asserts.
    app = QApplication.instance() or QApplication([])
    if app.styleSheet() != STYLESHEET:
        app.setStyleSheet(STYLESHEET)
    controller = Controller(tmp_path_factory.mktemp("learning") / "data")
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
    window.navigate("learning")
    page = window.learning_page
    page.quiz.restart()
    for view in page.modules:
        view.sources.set_expanded(False)
    page.show_home()
    pump(app)
    return app, controller, window, page


def spy_controller(monkeypatch, controller):
    calls = []
    for name in CONTROLLER_ACTIONS:
        monkeypatch.setattr(controller, name, lambda *a, _n=name, **k: calls.append(_n))
    return calls


def visible_texts(widget: QWidget) -> list[str]:
    return [label.text() for label in widget.findChildren(QLabel) if label.isVisibleTo(widget) and label.text()]


def all_texts(widget: QWidget) -> list[str]:
    """Every label and button text, accessible name/description and tooltip below ``widget``."""
    texts = []
    for child in [widget, *widget.findChildren(QWidget)]:
        texts += [child.accessibleName(), child.accessibleDescription(), child.toolTip()]
        if isinstance(child, (QLabel, QAbstractButton)):
            texts.append(child.text())
    return [text for text in texts if text]


def openers(page):
    return [page.show_home, *(lambda n=n: page.open_module(n) for n in range(1, 7)), page.open_quiz]


def tab_chain(view: QWidget) -> list[QWidget]:
    """Visible Tab stops inside ``view``, in focus-chain order."""
    result, widget = [], view.nextInFocusChain()
    for _ in range(200000):
        if widget is view:
            break
        if (view.isAncestorOf(widget) and widget.isVisibleTo(view) and widget.isEnabled()
                and widget.focusPolicy().value & Qt.FocusPolicy.TabFocus.value):
            result.append(widget)
        widget = widget.nextInFocusChain()
    return result


def data_snapshot(controller) -> tuple:
    connection = sqlite3.connect(str(controller.store.path))
    try:
        counts = tuple(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                       for table in ("events", "alerts", "actions"))
    finally:
        connection.close()
    files = sorted((str(p.relative_to(controller.data_dir)), p.stat().st_size)
                   for p in controller.data_dir.rglob("*") if p.is_file() and not p.name.endswith(("-wal", "-shm")))
    return json.dumps(controller.settings, sort_keys=True, default=str), counts, files


# --- content (Qt-free) ----------------------------------------------------------------------

def test_lc_c1_six_modules_in_order_with_required_parts():
    assert [m.number for m in lc.MODULES] == [1, 2, 3, 4, 5, 6]
    assert [m.eyebrow for m in lc.MODULES] == [f"MODULE 0{n}" for n in range(1, 7)]
    for module in lc.MODULES:
        assert module.title and module.objective and module.takeaway and module.sentry and module.summary
        assert module.pose == EXPECTED_POSES[module.number]
        assert module.sources, module.number
        assert [link.target for link in module.links] == EXPECTED_LINKS[module.number]


def test_lc_c2_five_questions_in_approved_order():
    assert len(lc.QUESTIONS) == 5
    assert "".join(q.correct_letter for q in lc.QUESTIONS) == "BBCAB"
    for question in lc.QUESTIONS:
        assert len(question.options) == 3 and len(set(question.options)) == 3
        assert question.explanation


def test_lc_c3_link_targets_are_allowlisted_registered_pages():
    assert lc.LINK_TARGETS == {"overview", "alerts", "investigation", "simulation"}
    for target in lc.LINK_TARGETS:
        assert navigation.resolve_page_key(target) == target
    assert {link.target for module in lc.MODULES for link in module.links} <= lc.LINK_TARGETS


def test_lc_c4_every_fixed_string_passes_the_vocabulary_guard():
    texts = lc.fixed_texts()
    assert len(texts) > 200
    assert [(text, forbidden_terms_in(text)) for text in texts if forbidden_terms_in(text)] == []


def test_lc_c4_every_rendered_page_string_passes_the_vocabulary_guard(ui):
    app, _controller, _window, page = ui
    seen = set()
    for open_view in openers(page):
        open_view()
        seen |= set(all_texts(page.current))
    quiz = page.quiz
    for index, question in enumerate(lc.QUESTIONS):        # feedback and result strings too
        quiz.options[(question.correct + index % 2) % 3].radio.click()
        quiz.check_answer()
        seen |= set(all_texts(quiz))
        quiz.next()
    seen |= set(all_texts(quiz))
    assert [(text, forbidden_terms_in(text)) for text in sorted(seen) if forbidden_terms_in(text)] == []


def test_lc_c5_lesson_numbers_come_from_the_code_constants():
    weights, config = engine.DEFAULT_WEIGHTS, engine.RiskConfig()
    badges = {item.key: item.badge for item in lc.MODULES[2].indicators}
    assert badges == {"frequency": f"{weights['frequency']} max points", "entropy": f"{weights['entropy']} max points",
                      "operations": f"{weights['operations']} max points", "spread": f"{weights['spread']} max points",
                      "context": "Descriptive"}
    assert weights["context"] == 0
    takeaway = lc.MODULES[2].takeaway
    assert f"High ≥{config.high_threshold}" in takeaway and f"Low <{config.uncertain_threshold}" in takeaway
    assert f"Uncertain {config.uncertain_threshold}–{config.high_threshold - 1}" in takeaway
    assert f"use {config.window_seconds:g} seconds" in takeaway
    assert lc.SAMPLE_KIB * 1024 == block_entropy.MAX_SAMPLE_BYTES
    assert lc.BLOCK_KIB * 1024 == block_entropy.BLOCK_SIZE
    shannon, blocks, header, chi = lc.MODULES[3].topics
    assert f"First {lc.SAMPLE_KIB} KiB" in shannon.coverage and f"{lc.BLOCK_KIB} KiB blocks" in shannon.coverage
    assert f"up to {block_entropy.MAX_BLOCKS}." in blocks.paragraphs[0]
    assert f"first {file_header.WINDOW_BYTES:,} bytes" in header.paragraphs[0]
    assert f"{chi_square.DEGREES_OF_FREEDOM} degrees of freedom" in chi.paragraphs[0]
    assert f"{chi_square.MIN_SAMPLE_BYTES:,} bytes" in chi.paragraphs[2]
    assert lc.CHI_CRITERION == (f"Criterion: p > {chi_square.P_THRESHOLD:g} · minimum sample "
                                f"{chi_square.MIN_SAMPLE_BYTES:,} bytes")
    assert lc.uniformity_text(chi_square.P_THRESHOLD) == lc.UNIFORMITY_REJECTED            # strict p > threshold
    assert lc.uniformity_text(lc.CHI_EXAMPLE.after_p) == lc.UNIFORMITY_NOT_REJECTED
    assert lc.uniformity_text(lc.CHI_EXAMPLE.before_p) == lc.UNIFORMITY_REJECTED


def test_lc_c5_code_constants_are_not_typed_twice_in_the_content_module():
    source = Path(lc.__file__).read_text(encoding="utf-8")
    strings = [node.value for node in ast.walk(ast.parse(source))
               if isinstance(node, ast.Constant) and isinstance(node.value, str)]
    typed = re.compile(r"\b(?:64|4) KiB\b|\b1,?024\b|\b255\b|\b1,?280\b|\b65,?536\b|\b4,?096\b|"
                       r"\b(?:30|35|25|10) max points\b|≥\s*75|\b40\b|\b10 seconds\b")
    assert [text for text in strings if typed.search(text)] == []


# Approved wording (handover Lessons_and_Quiz.md) with the reviewed LC-OD-2 edits and the owner's final
# refinements of 16 Dec 2026 applied; pinned so that any later change is a reviewed decision.
APPROVED = {
    "Q1": ("A program modifies many files quickly. Does this confirm ransomware?",
           ("Yes.", "No, legitimate software can behave similarly.", "Only if the computer is slow."),
           "Rapid modification is a behavioural indicator. Supporting evidence matters."),
    "Q2": ("A compressed ZIP has high entropy. What can we conclude?",
           ("It contains ransomware.", "High entropy is measured, but the cause is not established.",
            "Automatically suspend the creator."),
           "Legitimate compressed or encrypted files can have high entropy. More evidence is needed."),
    "Q3": ("A score of 90/100 means:",
           ("90% infection probability.", "Exactly 90 affected files.",
            "90 rule-based points in the associated assessment."),
           "The score is not a calibrated probability or a file count."),
    "Q4": ("An ETW record has two candidate PIDs. Is the writer verified?",
           ("No, both remain unverified candidates.", "Both must be malware.", "Highest PID is responsible."),
           "Candidate association is audit-only. It does not verify the writer or authorise any response."),
    "Q5": ("Can ordinary folder monitoring automatically suspend arbitrary processes?",
           ("Yes, when High.",
            "No. Automatic suspension is restricted to eligible, verified lab workers and still needs separate "
            "safety checks.",
            "Yes, under Policy D."),
           "Ordinary monitoring and Policy D assessments remain alert-only. Manual controls for a verified lab "
           "worker are separate."),
}
APPROVED_CAPTIONS = {
    "alerts": "Opens the Security Alerts page. Nothing is acknowledged.",
    "investigation": ("Opens the Investigation page. To investigate a stored record, open it from File Activity "
                      "or Security Alerts."),
    "simulation": "Opens the Simulation Lab page. Nothing starts until you activate a scenario's start button there.",
    "zip": ("Opens the Simulation Lab page, where the ZIP creation scenario is listed. Nothing starts until you "
            "activate a scenario's start button there."),
}
APPROVED_TAKEAWAYS = {
    1: "Suspicious behaviour is evidence, not proof.",
    2: "CipherSentry is a selected-folder behavioural prototype, not an end-to-end incident detector.",
    4: "Multiple signals and limitations matter.",
    5: "Monitoring is one piece of defence.",
    6: "Simulation compares controlled, harmless workloads. It does not measure real-world detection.",
}


def test_lc_c6_approved_wording_with_reviewed_edits_only():
    for index, question in enumerate(lc.QUESTIONS, start=1):
        assert (question.text, question.options, question.explanation) == APPROVED[f"Q{index}"]
    assert lc.ALERTS_LINK.caption == APPROVED_CAPTIONS["alerts"]
    assert lc.INVESTIGATION_LINK.caption == APPROVED_CAPTIONS["investigation"]
    assert lc.SIMULATION_LINK.caption == APPROVED_CAPTIONS["simulation"]
    assert lc.ZIP_LINK.caption == APPROVED_CAPTIONS["zip"]
    for number, takeaway in APPROVED_TAKEAWAYS.items():
        assert lc.MODULES[number - 1].takeaway == takeaway
    assert ("This example illustrates how sampled content measurements can be compared. These values are "
            "educational illustrations, not measurements from an actual file.") in lc.BLOCK_EXAMPLE.text
    assert [m.title for m in lc.MODULES] == ["Ransomware Basics", "How Ransomware Works",
                                             "Recognising Suspicious Behaviour", "Understanding File Evidence",
                                             "Stay Safer", "Learn by Simulation"]
    assert lc.SENTRY_DISCLOSURE == ("Sentry is a predefined learning guide. Sentry does not analyse your files or "
                                    "give live security advice.")


def test_lc_c7_sources_are_catalogued_and_labelled_as_background():
    for module in lc.MODULES:
        for source in module.sources:
            assert source.supports and source.citation
            if source.number is not None:
                assert re.search(r"\(\d{4}\)|\(preprint\)", source.citation), source.citation
                assert source.text.startswith(f"Paper #{source.number} · ")
            else:
                assert source.citation in ("General defensive guidance", "CipherSentry project engineering")
    assert lc.SOURCES_NOTE.endswith("none of them evaluated it.")


def test_lc_ex4_historical_counts_are_the_verified_records():
    rows = [(r.affected, r.affected_total, r.legitimate, r.legitimate_total) for r in lc.HISTORICAL.rows]
    assert rows == [(0, 58, 6, 200), (58, 58, 80, 200), (58, 58, 8, 200)]
    texts = [lc.HISTORICAL.title, *lc.HISTORICAL.visible, lc.HISTORICAL.provenance, *lc.HISTORICAL.limitations,
             *(r.condition for r in lc.HISTORICAL.rows), *lc.HISTORY_HEADERS]
    assert not any("%" in text for text in texts)
    assert "Not live detection, real-world recall or overall detector accuracy." in lc.HISTORICAL.visible[0]
    assert lc.HISTORICAL.visible[1].startswith("No independent holdout.")


# --- modules and examples (page) -------------------------------------------------------------

@pytest.mark.parametrize("number", range(1, 7))
def test_lc_m1_to_m6_module_opens_from_home_with_its_parts(ui, number):
    app, _controller, _window, page = ui
    module = lc.MODULES[number - 1]
    QTest.mouseClick(page.home.cards[number - 1].explore, Qt.MouseButton.LeftButton)
    pump(app)
    assert page.current_view == f"module{number}"
    view = page.modules[number - 1]
    texts = visible_texts(view)
    assert module.title in texts and f"{lc.OBJECTIVE}: {module.objective}" in texts
    assert module.takeaway in texts and module.sentry in texts
    for paragraph in module.paragraphs + module.after:
        assert paragraph in texts
    for link, button in zip(module.links, view.link_buttons):
        assert button.text() == link.text and link.caption in texts
    assert not view.sources.expanded and not any(source.text in t for source in module.sources for t in texts)
    view.sources.toggle.click()
    assert all(f"• {source.text}" in visible_texts(view) for source in module.sources)
    view.sources.toggle.click()
    assert (view.previous_button is None) == (number == 1) and (view.next_button is None) == (number == 6)
    if view.next_button is not None:
        view.next_button.click()
        assert page.current_view == f"module{number + 1}"
        page.open_module(number)
    if view.previous_button is not None:
        view.previous_button.click()
        assert page.current_view == f"module{number - 1}"
        page.open_module(number)
    view.back_button.click()
    assert page.current_view == "home"


def test_lc_m2_five_stages_with_bounded_stage_navigation(ui):
    _app, _controller, _window, page = ui
    page.open_module(2)
    view = page.modules[1]
    assert [b.accessibleName() for b in view.stage_buttons] == [
        f"Stage {i} of 5: {s.title}" for i, s in enumerate(lc.MODULES[1].stages, start=1)]
    view.select_stage(0)
    assert not view.previous_stage.isEnabled() and view.next_stage.isEnabled()
    for index in range(1, 5):
        view.next_stage.click()
        assert view.stage_index == index and view.stage_buttons[index].isChecked()
        assert view.stage_marker.isVisibleTo(view) == (index == 3)
    assert view.previous_stage.isEnabled() and not view.next_stage.isEnabled()
    QTest.mouseClick(view.stage_buttons[1], Qt.MouseButton.LeftButton)
    assert view.stage_index == 1 and view.stage_title.text() == "Execution"


def test_lc_m3_five_indicator_rows_with_points_and_descriptive_context(ui):
    _app, _controller, _window, page = ui
    page.open_module(3)
    view = page.modules[2]
    assert [b.badge.text() for b in view.indicator_buttons] == [
        "30 max points", "35 max points", "25 max points", "10 max points", "Descriptive"]
    QTest.mouseClick(view.indicator_buttons[4], Qt.MouseButton.LeftButton)
    item = lc.MODULES[2].indicators[4]
    assert view.indicator_title.text() == item.name and view.indicator_limitation.text() == item.limitation
    assert view.indicator_shows.text() == item.shows
    texts = visible_texts(view)
    assert texts.index(lc.SHOWS_LABEL) < texts.index(lc.LIMITATION_LABEL)          # always visible
    assert not view.technical.expanded and item.measures not in texts               # technical note, collapsed
    view.technical.toggle.click()
    assert view.technical.toggle.text() == "Hide technical note"
    assert view.indicator_measures.isVisibleTo(view) and view.indicator_measures.text() == item.measures
    view.technical.toggle.click()
    assert "Encrypted and compressed content may both have high entropy." in lc.MODULES[2].indicators[1].shows


def test_lc_m4_four_topics_one_visible_at_a_time(ui):
    _app, _controller, _window, page = ui
    page.open_module(4)
    view = page.modules[3]
    assert [b.text() for b in view.topic_buttons] == ["Shannon entropy", "Block entropy", "Header evidence",
                                                      "Pearson chi-square"]
    for index in range(4):
        QTest.mouseClick(view.topic_buttons[index], Qt.MouseButton.LeftButton)
        assert [panel.isVisibleTo(view) for panel in view.topic_panels] == [i == index for i in range(4)]


def test_lc_m5_check_icon_list_without_checkboxes(ui):
    _app, _controller, _window, page = ui
    page.open_module(5)
    view = page.modules[4]
    assert view.findChildren(QCheckBox) == [] and view.findChildren(QRadioButton) == []
    texts = visible_texts(view)
    assert all(item in texts for item in lc.MODULES[4].checklist)
    assert all(f"• {item}" in texts for item in lc.MODULES[4].limits)


def test_lc_m6_static_loop_and_scenarios_without_run_buttons(ui):
    _app, _controller, _window, page = ui
    page.open_module(6)
    view = page.modules[5]
    texts = visible_texts(view)
    assert all(step in texts for step in lc.MODULES[5].loop)
    assert all(title in texts and text in texts for title, text in lc.MODULES[5].scenarios)
    buttons = [b.text() for b in view.findChildren(QPushButton)]
    assert buttons == ["Open Simulation Lab", "Show sources", "Back to learning modules", "Previous module"]


def test_lc_ex1_examples_only_in_module_four_with_both_labels(ui):
    _app, _controller, window, page = ui
    frames = page.findChildren(ExampleFrame)
    assert len(frames) == 2 and all(page.modules[3].isAncestorOf(frame) for frame in frames)
    for frame in frames:
        texts = all_texts(frame)
        assert lc.EXAMPLE_PILL in texts and lc.EXAMPLE_NOTE in texts
    for key in ("overview", "file_activity", "alerts", "investigation", "simulation", "settings"):
        other = window.stack.widget(navigation.PAGE_BY_KEY[key].stack_index)
        assert not any(lc.EXAMPLE_PILL in text for text in all_texts(other)), key


def test_lc_ex2_examples_carry_no_record_identity_or_measurement(ui):
    _app, _controller, _window, page = ui
    text = " ".join(" ".join(all_texts(frame)) for frame in page.findChildren(ExampleFrame))
    for pattern in (r"\bPID\b", r"[A-Za-z]:\\", r"\\\\", r"/[A-Za-z]+/", r"\b\d{1,2}:\d{2}\b", r"\b20\d\d-\d\d",
                    r"\brecord (?:id|#)", r"score\s*\d", r"\d+\s*/\s*100", "χ", r"\bstatistic\b", r"sample size",
                    r"\.sqlite", r"\.(?:docx|pdf|zip|txt)\b"):
        assert not re.search(pattern, text, re.IGNORECASE), pattern


def test_lc_ex3_block_example_prints_every_cell_with_legend_and_descriptions(ui):
    app, _controller, _window, page = ui
    page.open_module(4)
    view = page.modules[3]
    view.select_topic(1)
    pump(app)
    grid = page.findChild(ExampleBlockGrid)
    values = [grid.cell_text(row, i) for row in (0, 1) for i in range(16)]
    assert len(values) == 32 and all(re.fullmatch(r"\d\.\d\d", value) for value in values)
    assert grid.ROWS == ("Before", "After")                           # no statuses in the example (LC-OD-3)
    description = grid.accessibleDescription().split("; ")
    assert len(description) == 16
    assert description[0] == "Example block 1: before 4.30, after 7.95"
    assert lc.BLOCK_EXAMPLE.bin_note in visible_texts(view)
    assert not re.search(r"\b(?:changed|unchanged|missing)\b", grid.accessibleDescription())
    assert grid.focusPolicy() == Qt.FocusPolicy.StrongFocus and not grid.grab().isNull()


def test_lc_ex4_historical_disclosure_collapsed_with_visible_limitations(ui):
    _app, _controller, _window, page = ui
    page.open_module(4)
    view = page.modules[3]
    view.select_topic(3)
    disclosure = view.historical
    assert not disclosure.expanded and disclosure.toggle.text() == "Show historical research details"
    texts = visible_texts(view)
    assert lc.HISTORY_PILL in all_texts(view) and all(sentence in texts for sentence in lc.HISTORICAL.visible)
    assert "58 of 58" not in texts and lc.HISTORICAL.provenance not in texts
    disclosure.toggle.click()
    texts = visible_texts(view)
    assert texts.count("58 of 58") == 2 and {"0 of 58", "6 of 200", "80 of 200", "8 of 200"} <= set(texts)
    assert not any("%" in text for text in all_texts(disclosure.parentWidget()))      # counts, never rates
    assert all(f"• {item}" in texts for item in lc.HISTORICAL.limitations)
    disclosure.toggle.click()
    assert not disclosure.expanded
    view.select_topic(0)


# --- knowledge check ---------------------------------------------------------------------------

def test_qc1_qc2_starts_unselected_and_selection_enables_check(ui):
    _app, _controller, _window, page = ui
    page.open_quiz()
    quiz = page.quiz
    assert quiz.selected is None and quiz.state == "unanswered"
    assert quiz.action_button.text() == lc.CHECK_ANSWER and not quiz.action_button.isEnabled()
    assert lc.CORRECT_ANSWER not in " ".join(visible_texts(quiz))
    QTest.mouseClick(quiz.options[2], Qt.MouseButton.LeftButton)          # clicking the row selects
    assert quiz.selected == 2 and quiz.action_button.isEnabled()
    quiz.options[0].radio.click()
    assert quiz.selected == 0 and quiz.state == "selected"


@pytest.mark.parametrize("correct", [True, False])
def test_qc3_checking_locks_options_and_shows_feedback_for_every_question(ui, correct):
    _app, _controller, _window, page = ui
    page.open_quiz()
    quiz = page.quiz
    for index, question in enumerate(lc.QUESTIONS):
        chosen = question.correct if correct else (question.correct + 1) % 3
        quiz.options[chosen].radio.click()
        quiz.action_button.click()
        assert quiz.state == ("correct" if correct else "incorrect")
        assert not any(option.radio.isEnabled() for option in quiz.options)
        expected = lc.CORRECT if correct else f"Not quite. The correct answer is {question.correct_letter}."
        assert quiz.feedback_heading.text() == expected
        assert quiz.explanation.text() == question.explanation
        assert lc.YOUR_ANSWER in quiz.options[chosen].marker.text()
        assert lc.CORRECT_ANSWER in quiz.options[question.correct].marker.text()
        others = {0, 1, 2} - {chosen, question.correct}
        assert all(quiz.options[i].marker.text() == "" for i in others)
        quiz.action_button.click()
    assert quiz.state == "result"


def test_qc4_feedback_pairs_icon_and_word_without_risk_colours(ui):
    _app, _controller, _window, page = ui
    page.open_quiz()
    quiz = page.quiz
    quiz.options[1].radio.click()
    quiz.check_answer()
    assert quiz.correct_icon.isVisibleTo(quiz) and not quiz.incorrect_icon.isVisibleTo(quiz)
    quiz.next()
    quiz.options[0].radio.click()
    quiz.check_answer()
    assert quiz.incorrect_icon.isVisibleTo(quiz) and not quiz.correct_icon.isVisibleTo(quiz)
    for colour in (theme.RISK_HIGH, theme.RISK_UNCERTAIN, theme.RISK_LOW):
        assert colour.upper() not in LEARNING_PAGE_STYLE.upper() and colour.upper() not in quiz.styleSheet().upper()
    assert {quiz.correct_icon.color, quiz.incorrect_icon.color} == {theme.MINT, theme.VIOLET}


def test_qc5_qc7_result_screen_and_progress_track_the_real_position(ui):
    _app, _controller, _window, page = ui
    page.open_quiz()
    quiz = page.quiz
    pattern = [True, False, True, True, False]
    for index, (question, right) in enumerate(zip(lc.QUESTIONS, pattern)):
        assert quiz.progress.value() == index and quiz.counter.text() == f"QUESTION {index + 1} OF 5"
        quiz.options[question.correct if right else (question.correct + 2) % 3].radio.click()
        quiz.check_answer()
        assert quiz.progress.value() == index + 1
        assert quiz.action_button.text() == (lc.SEE_RESULT if index == 4 else lc.NEXT_QUESTION)
        quiz.action_button.click()
    assert quiz.state == "result" and quiz.progress.value() == quiz.progress.maximum() == 5
    texts = visible_texts(quiz)
    assert lc.result_text(3) in texts and lc.RESULT_DISCLAIMER in lc.result_text(3)
    assert [row.text() for row in quiz.result_rows] == [
        "Question 1: Correct", "Question 2: Not correct", "Question 3: Correct", "Question 4: Correct",
        "Question 5: Not correct"]
    # The only position display is the bar and "QUESTION n OF 5"; the result is a count, never a rate.
    assert not quiz.progress.isTextVisible()
    assert not any("%" in text for text in [quiz.counter.text(), *visible_texts(quiz),
                                            quiz.progress.accessibleDescription()])


def test_qc6_start_again_resets_from_result_and_mid_check(ui):
    _app, _controller, _window, page = ui
    page.open_quiz()
    quiz = page.quiz
    assert not quiz.restart_button.isEnabled()                      # nothing to restart yet
    quiz.options[1].radio.click()
    quiz.check_answer()
    quiz.next()
    quiz.options[2].radio.click()
    assert quiz.restart_button.isEnabled()
    quiz.restart_button.click()
    assert quiz.index == 0 and quiz.selected is None and quiz.state == "unanswered" and quiz.progress.value() == 0
    for question in lc.QUESTIONS:
        quiz.options[question.correct].radio.click()
        quiz.check_answer()
        quiz.next()
    assert quiz.state == "result" and quiz.action_button.text() == lc.START_AGAIN
    assert not quiz.restart_button.isVisibleTo(quiz)
    quiz.action_button.click()
    assert quiz.index == 0 and quiz.selected is None and quiz.state == "unanswered"
    assert all(option.radio.isEnabled() and option.marker.text() == "" for option in quiz.options)


def test_qc8_quiz_state_survives_page_switches(ui):
    app, _controller, window, page = ui
    page.open_quiz()
    quiz = page.quiz
    quiz.options[1].radio.click()
    quiz.check_answer()
    quiz.next()
    quiz.options[2].radio.click()
    window.navigate("overview")
    window.navigate("learning")
    pump(app)
    assert page.current_view == "quiz" and quiz.index == 1 and quiz.selected == 2 and quiz.outcomes[0] is True


def test_qc9_a_full_check_changes_no_settings_records_or_files(ui, monkeypatch):
    _app, controller, _window, page = ui
    calls = spy_controller(monkeypatch, controller)
    before = data_snapshot(controller)
    page.open_quiz()
    quiz = page.quiz
    for question in lc.QUESTIONS:
        quiz.options[question.correct].radio.click()
        quiz.action_button.click()
        quiz.action_button.click()
    quiz.action_button.click()
    assert calls == [] and data_snapshot(controller) == before


def test_qc10_keyboard_only_answering(ui):
    app, _controller, window, page = ui
    window.activateWindow()
    page.open_quiz()
    quiz = page.quiz
    pump(app, quiz.heading.hasFocus)
    radios = [option.radio for option in quiz.options]
    window.focusNextChild()                                           # Tab into the options
    pump(app, lambda: QApplication.focusWidget() in radios)
    start = radios.index(QApplication.focusWidget())
    key, target = (Qt.Key.Key_Down, start + 1) if start < 2 else (Qt.Key.Key_Up, start - 1)
    QTest.keyClick(radios[start], key)                                # arrows move between options
    pump(app, radios[target].hasFocus)
    QTest.keyClick(radios[target], Qt.Key.Key_Space)                  # Space selects
    assert quiz.selected == target
    window.focusNextChild()                                           # Tab to Check answer
    pump(app, quiz.action_button.hasFocus)
    QTest.keyClick(quiz.action_button, Qt.Key.Key_Return)             # Enter checks
    pump(app, quiz.feedback_heading.hasFocus)
    assert quiz.state == ("correct" if target == lc.QUESTIONS[0].correct else "incorrect")
    quiz.restart()
    quiz.options[0].radio.click()
    quiz.options[0].radio.setFocus(Qt.FocusReason.TabFocusReason)
    QTest.keyClick(quiz.options[0].radio, Qt.Key.Key_Enter)           # Enter on a selected option checks too
    assert quiz.state == "incorrect"
    quiz.restart()
    quiz.back_button.setFocus(Qt.FocusReason.TabFocusReason)
    QTest.keyClick(quiz.back_button, Qt.Key.Key_Return)               # Enter elsewhere does not check
    assert quiz.state == "unanswered"


# --- Sentry and assets ------------------------------------------------------------------------

def test_sn1_mascot_assets_are_allowlisted_and_contained(tmp_path):
    for pose in lc.POSES:
        data = assets.mascot_svg(pose)
        assert data and data.lstrip().startswith(b"<svg"), pose
        assert assets.mascot_path(pose).parent == (assets.ASSET_ROOT / "mascot").resolve()
    assert assets.MASCOT_POSES == set(lc.POSES)
    for bad in ["unknown", "", "Welcome", "sentry_welcome", "../mascot/sentry_welcome", "welcome.svg",
                "..\\icons\\check", None, 1, b"welcome", ("welcome",)]:
        assert assets.mascot_path(bad) is None, bad
        assert assets.mascot_svg(bad) is None, bad
    copy = tmp_path / "sentry_welcome.svg"
    copy.write_bytes(assets.mascot_svg("welcome"))
    assert assets._contained(copy) is None                            # a copy outside the asset folder
    assert assets.icon_svg("sentry_welcome", theme.MINT) is None      # poses are not recolourable icons
    for name in ("activity", "repeat", "chart", "file", "lock"):
        assert assets.icon_svg(name, theme.VIOLET).count(theme.VIOLET.encode()) == 1, name


def test_sn2_poses_follow_the_learning_context(ui):
    _app, _controller, _window, page = ui
    assert page.home.mascot.pose == lc.HOME_POSE == "welcome"
    for number, view in enumerate(page.modules, start=1):
        assert view.sentry.mascot.pose == EXPECTED_POSES[number]
    page.open_quiz()
    quiz = page.quiz
    assert quiz.sentry.mascot.pose == "teaching"
    quiz.options[1].radio.click()
    quiz.check_answer()
    assert quiz.sentry.mascot.pose == "encouragement"
    quiz.next()
    assert quiz.sentry.mascot.pose == "teaching"
    quiz.options[0].radio.click()
    quiz.check_answer()
    assert quiz.sentry.mascot.pose == "guidance"
    quiz.next()
    for question in lc.QUESTIONS[2:]:
        quiz.options[question.correct].radio.click()
        quiz.check_answer()
        quiz.next()
    assert quiz.state == "result" and quiz.sentry.mascot.pose == "encouragement"


def test_sn3_mascots_are_named_described_and_not_focusable(ui):
    _app, _controller, _window, page = ui
    mascots = page.findChildren(MascotView)
    assert len(mascots) == 8                                          # home, six modules, quiz
    for mascot in mascots:
        assert mascot.accessibleName() == "Sentry, the learning guide"
        assert mascot.accessibleDescription() == lc.POSE_DESCRIPTIONS[mascot.pose]
        assert mascot.focusPolicy() == Qt.FocusPolicy.NoFocus and mascot.uses_asset


def test_sn4_missing_mascot_folder_hides_only_the_illustration(tmp_path, monkeypatch):
    app = QApplication.instance() or QApplication([])
    monkeypatch.setattr(assets, "ASSET_ROOT", tmp_path)
    assets.mascot_svg.cache_clear()
    assets.icon_svg.cache_clear()
    try:
        page = LearningPage()
        page.resize(1200, 800)
        page.show()
        pump(app)
        assert all(not m.uses_asset and m.isHidden() for m in page.findChildren(MascotView))
        assert lc.SENTRY_DISCLOSURE in visible_texts(page.home)
        for view in page.modules:
            page.open_module(view.module.number)
            assert view.module.sentry in visible_texts(view) and lc.SENTRY_TITLE in visible_texts(view)
        page.open_quiz()
        assert lc.GENERAL_REMINDER in visible_texts(page.quiz)
        page.close()
        page.deleteLater()
    finally:
        monkeypatch.undo()
        assets.mascot_svg.cache_clear()
        assets.icon_svg.cache_clear()


def test_sn5_bundled_svgs_contain_no_active_or_external_content():
    for path in assets.ASSET_ROOT.rglob("*.svg"):
        text = path.read_text(encoding="utf-8").lower()
        for token in ("<script", "href", "<image", "<style", "url(", "foreignobject", "@import", "javascript:"):
            assert token not in text, (path.name, token)


def test_sn6_disclosure_and_no_input_network_or_ai_code(ui):
    _app, _controller, _window, page = ui
    assert lc.SENTRY_DISCLOSURE in visible_texts(page.home)
    assert page.findChildren(QLineEdit) == [] and page.findChildren(QTextEdit) == []


def test_safe_l4_learning_modules_import_only_presentation_and_constants():
    import ciphersentry.ui.learning_page as page_module
    allowed = {lc: {"__future__", "dataclasses", "ciphersentry.block_entropy", "ciphersentry.chi_square",
                    "ciphersentry.engine", "ciphersentry.file_header"},
               page_module: {"__future__", "PySide6.QtCore", "PySide6.QtGui", "PySide6.QtWidgets",
                             "ciphersentry.ui", "ciphersentry.ui.theme", "ciphersentry.ui.widgets"}}
    for module, permitted in allowed.items():
        tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
        imported, names_from = set(), {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported |= {alias.name for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                base = "ciphersentry.ui" if node.level == 1 else "ciphersentry" if node.level == 2 else ""
                key = ".".join(part for part in (base, node.module) if part)
                imported.add(key)
                names_from.setdefault(key, set()).update(alias.name for alias in node.names)
        assert imported <= permitted, (module.__name__, imported - permitted)
        names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
        assert not names & {"open", "subprocess", "psutil", "socket", "urllib", "requests", "eval", "exec"}
    assert names_from_content() == {"ciphersentry.block_entropy": {"BLOCK_SIZE", "MAX_BLOCKS", "MAX_SAMPLE_BYTES"},
                                    "ciphersentry.chi_square": {"DEGREES_OF_FREEDOM", "MIN_SAMPLE_BYTES",
                                                                "P_THRESHOLD"},
                                    "ciphersentry.engine": {"DEFAULT_WEIGHTS", "RiskConfig"},
                                    "ciphersentry.file_header": {"WINDOW_BYTES"}}
    page_source = Path(page_module.__file__).read_text(encoding="utf-8")
    assert "controller" not in page_source.lower().replace("no controller", "")


def names_from_content() -> dict:
    tree = ast.parse(Path(lc.__file__).read_text(encoding="utf-8"))
    result = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level == 2:
            result.setdefault(f"ciphersentry.{node.module}", set()).update(a.name for a in node.names)
    return result


# --- navigation and safety -------------------------------------------------------------------------

def test_nav_l1_l3_links_open_exactly_their_page_and_start_nothing(ui, monkeypatch):
    app, controller, window, page = ui
    calls = spy_controller(monkeypatch, controller)
    lab_before = dict(controller.lab)
    for view in page.modules:
        for link, button in zip(view.module.links, view.link_buttons):
            window.navigate("learning")
            page.open_module(view.module.number)
            QTest.mouseClick(button, Qt.MouseButton.LeftButton)
            pump(app)
            spec = navigation.PAGE_BY_KEY[link.target]
            assert window.current_page_key == link.target and window.stack.currentIndex() == spec.stack_index
            assert window.page_title.text() == spec.title
            assert window.breadcrumb.text() == f"WORKSPACE  /  {spec.label.upper()}"
            assert [k for k, nav in window.nav_by_key.items() if nav.isChecked()] == [link.target]
    assert calls == [] and not controller.lab_active and dict(controller.lab) == lab_before
    assert not controller.monitoring and controller.settings["response_mode"] == "alert_only"


@pytest.mark.parametrize("target", ["settings", "file_activity", "learning", "unknown", "", "Overview", 0, 2,
                                    None, "overview; settings"])
def test_nav_l2_forged_targets_fail_closed(ui, target):
    app, _controller, window, page = ui
    page.open_module(1)
    emitted = []
    page.navigate_requested.connect(emitted.append)
    try:
        page._open_link(target)
        assert emitted == []
        window._navigate_from_learning(target)                    # a forged signal reaching the window
        pump(app)
        assert window.current_page_key == "learning" and page.current_view == "module1"
    finally:
        page.navigate_requested.disconnect(emitted.append)


def test_safe_l2_no_operational_button_text_or_danger_variant(ui):
    _app, _controller, _window, page = ui
    page.open_quiz()
    for question in lc.QUESTIONS:                                    # collect every quiz button label too
        page.quiz.options[question.correct].radio.click()
        page.quiz.check_answer()
        page.quiz.next()
    texts = {button.text() for button in page.findChildren(QPushButton)} | {lc.CHECK_ANSWER, lc.NEXT_QUESTION,
                                                                          lc.SEE_RESULT, lc.START_AGAIN}
    for button in page.findChildren(QPushButton):
        assert button.property("variant") != "danger", button.text()
    for text in texts:
        if text == lc.START_AGAIN:
            continue
        assert not re.search(r"\b(?:Run|Start|Stop|Acknowledge|Mark|Apply|Save|Suspend|Resume|Delete|Export)\b",
                             text), text


def test_safe_l3_keyboard_navigation_does_not_land_on_an_operational_control(ui, monkeypatch):
    app, controller, window, page = ui
    calls = spy_controller(monkeypatch, controller)
    operational = {window.suspicious_button, window.save_policy_button}
    operational |= {b for b in window.findChildren(QPushButton)
                    if not page.isAncestorOf(b) and b.text() in {"Mark as reviewed", "Export evidence"}}
    window.activateWindow()
    for view in page.modules:
        for button in view.link_buttons:
            window.navigate("learning")
            page.open_module(view.module.number)
            button.setFocus(Qt.FocusReason.TabFocusReason)
            pump(app, button.hasFocus)
            QTest.keyClick(button, Qt.Key.Key_Space)
            pump(app)
            focused = QApplication.focusWidget()
            assert window.current_page_key != "learning"
            assert focused not in operational and isinstance(focused, QScrollArea), type(focused)
            for key in (Qt.Key.Key_Space, Qt.Key.Key_Return, Qt.Key.Key_Enter):
                QTest.keyClick(focused, key)
            pump(app)
    assert calls == [] and not controller.lab_active


# --- accessibility and layout -----------------------------------------------------------------------

def test_a11y_l1_tab_order_follows_the_visual_order(ui):
    _app, _controller, _window, page = ui
    page.show_home()
    chain = tab_chain(page.home)
    assert chain == [card.explore for card in page.home.cards] + [page.home.check_button]
    for view in page.modules:
        page.open_module(view.module.number)
        chain = tab_chain(view)
        # Qt makes an exclusive group one Tab stop (the button last focused); arrow keys move within it.
        group = view.stage_buttons + view.indicator_buttons + view.topic_buttons
        stops = [b for b in group if b in chain]
        assert len(stops) == (1 if group else 0), view.module.number
        ordered = [*stops,
                   *view.link_buttons, view.sources.toggle, view.back_button,
                   *(b for b in (view.previous_button, view.next_button) if b is not None)]
        missing = [w.accessibleName() for w in ordered if w not in chain]
        assert not missing, (view.module.number, missing, [w.accessibleName() for w in chain])
        positions = [chain.index(widget) for widget in ordered]
        assert positions == sorted(positions), view.module.number
        tops = [w.mapTo(view, w.rect().topLeft()).y() for w in chain]
        assert all(b >= a - 2 or chain[i + 1] in (view.previous_button, view.next_button)
                   or chain[i + 1] in view.stage_buttons + view.topic_buttons
                   for i, (a, b) in enumerate(zip(tops, tops[1:]))), view.module.number
    page.open_quiz()
    quiz = page.quiz
    quiz.options[0].radio.click()
    chain = tab_chain(quiz)
    # Tab treats the exclusive options as one stop (see QC-10); they precede the buttons, which follow
    # the visual left-to-right order.
    radios = [o.radio for o in quiz.options]
    assert chain[0] in radios and all(w in radios for w in chain[:-3])
    assert chain[-3:] == [quiz.action_button, quiz.restart_button, quiz.back_button]


def assert_mint_edge(widget):
    """The 2 px keyboard focus ring: the second pixel column in from the left edge is mint (the outer
    column may be antialiased against the background)."""
    image = widget.grab().toImage()
    edge = image.pixelColor(1, image.height() // 2)
    expected = (int(theme.MINT[1:3], 16), int(theme.MINT[3:5], 16), int(theme.MINT[5:7], 16))
    assert max(abs(a - b) for a, b in zip((edge.red(), edge.green(), edge.blue()), expected)) <= 40, edge.name()


def test_a11y_l2_every_tab_stop_is_named_and_shows_the_focus_ring(ui):
    app, _controller, window, page = ui
    for open_view in openers(page):
        open_view()
        for widget in page.current.findChildren(QWidget):
            if widget.isVisibleTo(page.current) and widget.focusPolicy().value & Qt.FocusPolicy.TabFocus.value:
                assert widget.accessibleName().strip(), (type(widget).__name__, getattr(widget, "text", str)())
    window.activateWindow()
    page.open_module(3)
    choice = page.modules[2].indicator_buttons[1]
    page.open_quiz()
    radio = page.quiz.options[0].radio
    radio.setFocus(Qt.FocusReason.TabFocusReason)
    pump(app, radio.hasFocus)
    assert_mint_edge(radio)
    page.open_module(3)
    choice.setFocus(Qt.FocusReason.TabFocusReason)
    pump(app, choice.hasFocus)
    assert_mint_edge(choice)
    page.open_module(4)
    page.modules[3].select_topic(1)
    grid = page.findChild(ExampleBlockGrid)
    grid.setFocus(Qt.FocusReason.TabFocusReason)
    pump(app, grid.hasFocus)
    assert_mint_edge(grid)
    page.modules[3].select_topic(0)


def test_a11y_l3_entering_a_view_focuses_its_heading(ui):
    app, _controller, window, page = ui
    window.activateWindow()
    for open_view, view in zip(openers(page), [page.home, *page.modules, page.quiz]):
        open_view()
        pump(app, view.heading.hasFocus)
        assert view.heading.focusPolicy() == Qt.FocusPolicy.ClickFocus      # focusable, not a Tab stop
    page.show_home()
    pump(app, page.home.heading.hasFocus)
    # "Back to learning modules" returns focus to the card of the module just left (document 07).
    for number in (1, 4, 6):
        page.open_module(number)
        pump(app, page.modules[number - 1].heading.hasFocus)
        QTest.keyClick(page.modules[number - 1].back_button, Qt.Key.Key_Space)
        pump(app, page.home.cards[number - 1].explore.hasFocus)
        assert page.current_view == "home"


@pytest.mark.parametrize("size", [(1440, 900), (1140, 760)])
def test_lay_l1_l2_no_clipping_or_horizontal_scrolling(ui, size):
    app, _controller, window, page = ui
    window.resize(*size)
    pump(app)
    wide = size[0] == 1440
    assert page.wide == wide and (page.width() >= SIDE_BY_SIDE_WIDTH) == wide
    assert page.home.columns == (3 if wide else 2)
    area = window.stack.currentWidget()

    def check_view(name):
        pump(app)
        assert area.horizontalScrollBar().maximum() == 0, name
        view = page.current
        for widget in view.findChildren(QWidget):
            if not widget.isVisibleTo(view) or widget.width() == 0:
                continue
            if isinstance(widget, QPushButton):
                assert widget.width() >= widget.minimumSizeHint().width() - 1, (name, widget.text())
                assert widget.height() >= widget.minimumSizeHint().height() - 1, (name, widget.text())
            elif isinstance(widget, QLabel) and widget.text():
                if widget.wordWrap():
                    assert widget.height() >= widget.heightForWidth(widget.width()) - 2, (name, widget.text())
                else:
                    assert widget.width() >= widget.sizeHint().width() - 1, (name, widget.text())
            elif isinstance(widget, ExampleBlockGrid):
                assert widget.height() >= widget.heightForWidth(widget.width()) - 2, name

    for open_view in openers(page):
        open_view()
        check_view(page.current_view)
        if page.current_view in [f"module{n}" for n in range(1, 7)]:
            view = page.current
            assert view.side_by_side == wide and view.sentry.compact == (not wide)
    view = page.modules[3]
    page.open_module(4)
    for index in range(4):
        view.select_topic(index)
        view.historical.set_expanded(index == 3)
        check_view(f"module4 topic {index}")
    view.historical.set_expanded(False)
    view.select_topic(0)
    page.open_quiz()
    for question in lc.QUESTIONS:
        page.quiz.options[question.correct].radio.click()
        page.quiz.check_answer()
        check_view("quiz feedback")
        page.quiz.next()
    check_view("quiz result")
