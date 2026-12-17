"""M7-B.1 shell: stable page keys, historical index compatibility, honest planned
pages, bundled assets, theme tokens, accessibility and layout. Presentation only."""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
from pathlib import Path
import re
import tomllib

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import QEvent, Qt
from PySide6.QtGui import QFocusEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import (
    QAbstractSpinBox, QApplication, QCheckBox, QComboBox, QFrame, QLabel, QLineEdit, QProgressBar,
    QPushButton, QSlider, QSpinBox, QTableWidget, QTextEdit, QVBoxLayout,
)

from ciphersentry.controller import Controller
from ciphersentry.ui import assets, navigation, theme
from ciphersentry.ui.theme import STYLESHEET
from ciphersentry.ui.widgets import Icon
from ciphersentry.ui.window import MainWindow

REPO = Path(__file__).resolve().parents[1]

EXPECTED_PAGES = [
    ("overview", "Overview", "monitor", 0, True),
    ("file_activity", "File Activity", "monitor", 1, True),
    ("alerts", "Security Alerts", "monitor", 4, True),
    ("investigation", "Investigation", "investigate", 5, True),     # M7-C.1 (OD-7: was False)
    ("learning", "Learning Centre", "learn", 6, True),              # M7-C.2
    ("simulation", "Simulation Lab", "learn", 2, True),
    ("settings", "Settings", "configure", 3, True),
]

EXPECTED_ASSETS = {
    "logo/cipher_shield.svg": "46bf3532866cc2b9612257ab1cf3a4015a0070d3dadcd57e3a477f5f4dd72513",
    "logo/CipherSentry.ico": "92b8c594d585eace9ef2062e289b1bda44eb01770c20ab34803090d4667bad4b",
    "icons/overview.svg": "bcae21d0811230d8a3b4dbe50150538a3756336dcecc3b21ce9301c44bbb3ed0",
    "icons/file_activity.svg": "431f0d2ca59663139d3bfe9b885157bb24001b4ee51cab1395f14757635c2a05",
    "icons/security_alerts.svg": "7b09a6eb50ef681d777565919819aed716313140b35747d14dd8825db5e8a1cf",
    "icons/investigation.svg": "8be40be72f126bfce9fd178fca29bebc3650262db9f4516229c37688b76e073d",
    "icons/learning_centre.svg": "a207c2a4560194491a4284647e7f2c7508180f44573cf641f4d45ccbc2814534",
    "icons/simulation_lab.svg": "d9d700b7dc02739bcb883f6fc4e9936ff81df653a6f51a8b4f5dd1fac82c17e9",
    "icons/settings.svg": "4c7abd5f16849b9a9f5372e715c8bf2c94df22678f23f3dc3cdaaf6cdaf85a30",
    "icons/shield.svg": "c03d2b99863bc4165882a8660380072793a3af6712d370155b389d554598e5a7",
    "icons/info.svg": "0f997500793ecc01fd3d497f22e8eabd276996ccada39771c4d7497225e1e916",
    "icons/warning.svg": "2e99c9c246647c018a819e928b5136971a66dc33c83ab171824972920c5cfc82",
    "icons/check.svg": "087e4f83d3fd040f5b9077538054d16c4a4ae4a7b4dc9e11eb1c9a988cb6e032",
    # M7-C.2 Learning Centre.
    "icons/activity.svg": "fd291728f1d8562e4bab2992f5ae39b8fcc8a71a0bc0cdd50a7a0b6fa0cf0b08",
    "icons/repeat.svg": "b1f30ef7e43f10422804c66e0f0dfbb38c42a14b582c6cc2bd6fb7961890db26",
    "icons/chart.svg": "e3f1862dee080e229035f2d952e84ede85fd7f26843894dd7a7566ee4c19ccde",
    "icons/file.svg": "415d38d01d27e81b1af0bcc49083573843e85b521a7f261de3debbe9c13261f8",
    "icons/lock.svg": "29e38d2ee817ec0d0956d30fefbef2ed31ef54a063a5ec46f7100a84dadb7a4f",
    "mascot/sentry_welcome.svg": "e2c0004087b042abd7121379f6997bea1e20148df21df195d63454d8f128d1c6",
    "mascot/sentry_teaching.svg": "67f5558f60e66f9155367c9c1bb6819bb02d5590d4fd6b316073710a8b58b9b5",
    "mascot/sentry_guidance.svg": "0753215260065c6c0ef34d186216f1e12543c775857b45138025ae0a995c89a1",
    "mascot/sentry_investigating.svg": "fad97fb2498aac7d9ab8103ec05f9beebb0e3ee8878fa5b5b83fe4be2457ecd3",
    "mascot/sentry_encouragement.svg": "6e9990f0e07679d3130b9723a37e09ddcc9b9f9d0349a073e3ef33d20bc0e8f3",
    "mascot/sentry_experiment.svg": "1836a719229de79c494acfc4e3b888573081b768070d8903f9f1b8dc98fa676a",
}

BAD_TARGETS = ["unknown", "", "Overview", "OVERVIEW", 7, -1, 99, True, False, None, 1.0, b"overview"]


@pytest.fixture(scope="module")
def _module_shell(tmp_path_factory):
    # One window per module: window construction/teardown is the dominant cost of
    # GUI tests in the full suite. Every test sets the page state it asserts on.
    app = QApplication.instance() or QApplication([])
    app.setStyleSheet(STYLESHEET)
    controller = Controller(tmp_path_factory.mktemp("shell") / "data")
    window = MainWindow(controller)
    window.show()
    app.processEvents()
    try:
        yield app, controller, window
    finally:
        window.close()
        app.processEvents()


@pytest.fixture
def shell(_module_shell):
    app, _controller, window = _module_shell
    window.resize(1480, 980)
    window.navigate("overview")
    app.processEvents()
    return _module_shell


def label_texts(widget) -> list[str]:
    return [child.text() for child in widget.findChildren(QLabel)]


# --- registry (Qt-free) -----------------------------------------------------

def test_registry_has_seven_destinations_in_design_order_and_historical_indices():
    assert [(p.key, p.label, p.group, p.stack_index, p.implemented) for p in navigation.PAGES] == EXPECTED_PAGES
    assert [g.key for g in navigation.GROUPS] == ["monitor", "investigate", "learn", "configure"]
    assert dict(navigation.LEGACY_INDEX) == {0: "overview", 1: "file_activity", 2: "simulation",
                                             3: "settings", 4: "alerts"}
    assert [p.stack_index for p in navigation.pages_in_stack_order()] == list(range(7))
    planned = {p.key: p.planned_stage for p in navigation.PAGES if not p.implemented}
    assert planned == {}                                              # M7-C.1 (OD-7) and M7-C.2 implemented


@pytest.mark.parametrize("target", BAD_TARGETS)
def test_resolve_page_key_fails_closed(target):
    with pytest.raises(ValueError):
        navigation.resolve_page_key(target)


# --- navigation in the window -------------------------------------------------

def test_every_key_shows_its_page_title_breadcrumb_and_single_selection(shell):
    app, _controller, window = shell
    for spec in navigation.PAGES:
        window.navigate(spec.key)
        app.processEvents()
        assert window.stack.currentIndex() == spec.stack_index
        assert window.current_page_key == spec.key
        assert window.page_title.text() == spec.title
        assert window.page_subtitle.text() == spec.subtitle
        assert window.breadcrumb.text() == f"WORKSPACE  /  {spec.label.upper()}"
        checked = [key for key, nav in window.nav_by_key.items() if nav.isChecked()]
        assert checked == [spec.key]


def test_sidebar_visual_order_follows_the_design(shell):
    _app, _controller, window = shell
    tops = [window.nav_by_key[p.key].mapTo(window.sidebar, window.nav_by_key[p.key].rect().topLeft()).y()
            for p in navigation.PAGES]
    assert tops == sorted(tops) and len(set(tops)) == len(tops)
    assert [window.nav_by_key[p.key].text() for p in navigation.PAGES] == [p.label for p in navigation.PAGES]


def test_historical_numeric_navigation_and_nav_buttons_keep_their_meaning(shell):
    app, _controller, window = shell
    assert len(window.nav_buttons) == 7
    for index, key in navigation.LEGACY_INDEX.items():
        assert window.nav_buttons[index] is window.nav_by_key[key]
        window.navigate("overview" if key != "overview" else "settings")
        window.navigate(index)
        assert window.current_page_key == key
        window.navigate("overview" if key != "overview" else "settings")
        QTest.mouseClick(window.nav_buttons[index], Qt.MouseButton.LeftButton)
        app.processEvents()
        assert window.current_page_key == key
    # Existing callers (live ETW viewer, scripts) address the File Activity page as stack widget 1.
    assert window.stack.widget(1).isAncestorOf(window.events_table)
    assert window.stack.widget(1).isAncestorOf(window.etw_candidate_table)
    assert window.stack.widget(4).isAncestorOf(window.alerts_table)
    assert window.stack.widget(2).isAncestorOf(window.suspicious_button)
    assert window.stack.widget(3).isAncestorOf(window.save_policy_button)


def test_window_navigation_fails_closed_without_changing_page(shell):
    _app, _controller, window = shell
    window.navigate("settings")
    for target in BAD_TARGETS:
        with pytest.raises(ValueError):
            window.navigate(target)
        assert window.current_page_key == "settings", target
        assert window.page_title.text() == "Settings"
        assert [k for k, nav in window.nav_by_key.items() if nav.isChecked()] == ["settings"]


def test_status_badge_text_is_unchanged(shell):
    _app, _controller, window = shell
    assert window.status_badge.text() == "●  Folder monitor idle"


# --- honest planned pages -----------------------------------------------------

def test_no_planned_placeholders_remain(shell):
    # M7-C.1 (OD-7) implemented Investigation and M7-C.2 the Learning Centre: every destination is real.
    _app, _controller, window = shell
    assert window.planned_pages == {}
    for spec in navigation.PAGES:
        nav = window.nav_by_key[spec.key]
        assert navigation.PLANNED_DESCRIPTION not in nav.accessibleDescription()
        assert "Planned" not in nav.toolTip()


def test_planned_placeholder_contract_is_kept(shell):
    """The placeholder builder stays honest for any later planned destination (synthetic spec)."""
    _app, _controller, window = shell
    stage = "M7-X"
    spec = navigation.PageSpec("example", "Example Page", "learn", "learning_centre", "file", 99, "Example Page",
                               "Planned for a later stage.", implemented=False, planned_stage=stage,
                               planned_body="Lessons are planned for a later stage. Nothing is shown yet.")
    page = window._planned_page(spec)
    texts = label_texts(page)
    assert f"{spec.label} is not yet implemented" in texts
    assert f"PLANNED · {stage}" in texts
    assert spec.planned_body in texts
    for kind in (QTableWidget, QAbstractSpinBox, QCheckBox, QComboBox, QSlider, QLineEdit,
                 QProgressBar, QTextEdit):
        assert page.findChildren(kind) == [], kind
    assert {b.text() for b in page.findChildren(QPushButton)} == set()
    # No invented numbers: the only digits are in the stage name.
    assert not re.search(r"\d", re.sub(r"M7-X", "", " ".join(texts)))
    assert window.planned_pages.pop("example").parent() is not None


def test_investigation_placeholder_links_only_navigate(shell):
    app, _controller, window = shell
    page = window.stack.widget(navigation.PAGE_BY_KEY["investigation"].stack_index)
    targets = {"Open File Activity": "file_activity", "Open Security Alerts": "alerts"}
    for text, expected in targets.items():
        window.navigate("investigation")
        button = next(b for b in page.findChildren(QPushButton) if b.text() == text)
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        app.processEvents()
        assert window.current_page_key == expected


def test_navigation_never_calls_controller_actions_or_changes_settings(shell, monkeypatch):
    app, controller, window = shell
    calls = []
    for name in ["start_monitor", "stop_monitor", "choose_folder", "start_lab", "pause_lab", "resume_lab",
                 "stop_lab", "save_settings", "select_detection_policy", "acknowledge_alert", "export"]:
        monkeypatch.setattr(controller, name, lambda *a, _n=name, **k: calls.append(_n))
    settings_before = json.dumps(controller.settings, sort_keys=True, default=str)
    policy_before = controller.detection_policy
    lab_before = dict(controller.lab)
    for spec in navigation.PAGES:
        window.navigate(spec.key)
        QTest.mouseClick(window.nav_by_key[spec.key], Qt.MouseButton.LeftButton)
        app.processEvents()
    for index in range(7):
        window.navigate(index)
    page = window.stack.widget(navigation.PAGE_BY_KEY["investigation"].stack_index)
    for button in page.findChildren(QPushButton):
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
    app.processEvents()
    # M7-C.2: every Learning Centre button, in every view, only changes what is shown.
    learning = window.learning_page
    clicked = 0
    for opener in [learning.show_home, *(lambda n=n: learning.open_module(n) for n in range(1, 7)),
                   learning.open_quiz]:
        opener()
        for button in learning.current.findChildren(QPushButton):
            window.navigate("learning")
            opener()
            if learning.quiz.isVisible() and learning.quiz.selected is None:
                learning.quiz.options[0].radio.click()
            if button.isVisibleTo(learning) and button.isEnabled():
                QTest.mouseClick(button, Qt.MouseButton.LeftButton)
                clicked += 1
        app.processEvents()
    assert clicked > 40
    assert calls == []
    assert json.dumps(controller.settings, sort_keys=True, default=str) == settings_before
    assert controller.settings["response_mode"] == "alert_only"
    assert controller.detection_policy == policy_before
    assert dict(controller.lab) == lab_before
    assert not controller.monitoring and not controller.lab_active


# --- assets ---------------------------------------------------------------------

def test_bundled_assets_match_recorded_provenance():
    files = sorted(str(p.relative_to(assets.ASSET_ROOT)).replace("\\", "/")
                   for p in assets.ASSET_ROOT.rglob("*") if p.is_file())
    assert files == sorted([*EXPECTED_ASSETS, "SOURCE.md"])
    source = (assets.ASSET_ROOT / "SOURCE.md").read_text(encoding="utf-8")
    for relative, digest in EXPECTED_ASSETS.items():
        assert hashlib.sha256((assets.ASSET_ROOT / relative).read_bytes()).hexdigest() == digest
        assert f"`{relative}`" in source and digest in source


@pytest.mark.parametrize("name", sorted(assets.ICON_NAMES))
def test_each_icon_recolours_to_a_token_and_renders(name):
    QApplication.instance() or QApplication([])
    raw = assets.icon_path(name).read_bytes()
    assert len(raw) <= assets.MAX_SVG_BYTES and raw.count(assets.DESIGN_STROKE) == 1
    # MUTED equals the design stroke itself, so it is checked separately.
    assert assets.icon_svg(name, theme.MUTED) == raw
    for color in (theme.MINT, theme.CYAN, theme.VIOLET, theme.TEXT):
        data = assets.icon_svg(name, color)
        assert data is not None and color.encode() in data and assets.DESIGN_STROKE not in data
        assert assets.renderer(data) is not None


def test_logo_and_window_icon_load(shell):
    _app, _controller, window = shell
    assert assets.renderer(assets.logo_svg()) is not None
    icon = assets.app_icon()
    assert not icon.isNull() and len(icon.availableSizes()) >= 5
    assert not window.windowIcon().isNull()
    assert window.brand_mark.uses_asset
    assert all(nav.icon_widget.uses_asset for nav in window.nav_by_key.values())


@pytest.mark.parametrize("name, color", [
    ("../logo/cipher_shield", theme.MINT), ("sentry_welcome", theme.MINT), ("OVERVIEW", theme.MINT),
    ("overview", "red"), ("overview", "#12345"), ("overview", "#5BD9B1;x"), (None, theme.MINT),
])
def test_asset_loader_refuses_names_outside_the_allowlist_and_invalid_colours(name, color):
    assert assets.icon_svg(name, color) is None


def test_asset_loader_refuses_files_outside_the_asset_folder(tmp_path):
    outside = tmp_path / "overview.svg"
    outside.write_bytes(assets.icon_path("overview").read_bytes())
    assert assets._contained(outside) is None
    assert assets._contained(assets.ASSET_ROOT / "icons" / ".." / ".." / "assets.py") is None


def test_missing_assets_fall_back_to_painted_icons(tmp_path, monkeypatch):
    QApplication.instance() or QApplication([])
    assets.icon_svg.cache_clear()
    assets.logo_svg.cache_clear()
    monkeypatch.setattr(assets, "ASSET_ROOT", tmp_path)
    try:
        icon = Icon("grid", 20, theme.MUTED, asset="overview")
        assert not icon.uses_asset
        assert not icon.grab().isNull()
        assert assets.app_icon().isNull()
    finally:
        monkeypatch.undo()
        assets.icon_svg.cache_clear()
        assets.logo_svg.cache_clear()


# --- accessibility and layout ----------------------------------------------------

def test_nav_buttons_are_named_checkable_and_reachable_by_keyboard(shell):
    app, _controller, window = shell
    for spec in navigation.PAGES:
        nav = window.nav_by_key[spec.key]
        assert nav.accessibleName() == spec.label
        assert nav.isCheckable()
        assert nav.focusPolicy() & Qt.FocusPolicy.TabFocus
        assert (nav.accessibleDescription() == "") == spec.implemented
    # Tab order through the sidebar follows the visual order.
    order, widget = [], window.nav_by_key["overview"]
    for _ in range(100):
        if widget in window.nav_by_key.values() and widget not in order:
            order.append(widget)
        widget = widget.nextInFocusChain()
    assert [w.text() for w in order] == [p.label for p in navigation.PAGES]
    nav = window.nav_by_key["alerts"]
    QTest.keyClick(nav, Qt.Key.Key_Space)
    app.processEvents()
    assert window.current_page_key == "alerts"


def test_nav_focus_ring_is_shown_for_keyboard_focus_only(shell):
    app, _controller, window = shell
    nav = window.nav_by_key["file_activity"]
    for reason, expected in [(Qt.FocusReason.TabFocusReason, True), (Qt.FocusReason.BacktabFocusReason, True),
                             (Qt.FocusReason.MouseFocusReason, False),
                             (Qt.FocusReason.ActiveWindowFocusReason, False),
                             (Qt.FocusReason.OtherFocusReason, False)]:
        QApplication.sendEvent(nav, QFocusEvent(QEvent.Type.FocusIn, reason))
        assert nav.keyboard_focus is expected, reason
        QApplication.sendEvent(nav, QFocusEvent(QEvent.Type.FocusOut, Qt.FocusReason.OtherFocusReason))
        assert nav.keyboard_focus is False
    assert 'QPushButton[variant="nav"][keyboardFocus="true"]' in STYLESHEET


def test_sidebar_fits_at_minimum_window_size(shell):
    app, _controller, window = shell
    assert (window.minimumWidth(), window.minimumHeight()) == (1140, 760)
    window.resize(1140, 760)
    app.processEvents()
    sidebar = window.sidebar
    assert sidebar.width() == theme.SIDEBAR_WIDTH
    assert sidebar.minimumSizeHint().height() <= 760
    for nav in window.nav_by_key.values():
        top_left = nav.mapTo(sidebar, nav.rect().topLeft())
        assert nav.height() >= theme.NAV_ITEM_HEIGHT
        assert 0 <= top_left.y() and top_left.y() + nav.height() <= sidebar.height()
    last = sidebar.layout().itemAt(sidebar.layout().count() - 1).widget()
    assert last.mapTo(sidebar, last.rect().bottomLeft()).y() <= sidebar.height()


# --- theme tokens -----------------------------------------------------------------

def test_theme_tokens_equal_design_system_v1():
    assert theme.DESIGN_TOKENS == {
        "Background": "#0B1421", "Sidebar": "#101C2B", "Card": "#142335", "Raised": "#1B2D42",
        "Border": "#293A4D", "Text": "#F0F5FC", "Muted": "#A3B6C9", "Monitor": "#5BD9B1",
        "Investigate": "#65C9F0", "Learn": "#B1A2F4", "Low": "#4DC598", "Uncertain": "#E9BB62",
        "High": "#FA848B", "Unscored": "#8995A4",
    }
    assert theme.ACCENTS == {"monitor": theme.MINT, "investigate": theme.CYAN,
                             "learn": theme.VIOLET, "configure": theme.TEXT}


def test_stylesheet_keeps_existing_selectors_and_uses_only_token_colours():
    for selector in ['QFrame[card="true"]', "QFrame#hero", "QFrame#heroPanel", "QFrame#divider",
                     "QWidget#sidebar", "QLabel#title", "QLabel#subtitle", "QLabel#eyebrow", "QLabel#muted",
                     "QLabel#sectionTitle", "QLabel#heroTitle", "QLabel#bodyStrong", "QLabel#brand",
                     "QLabel#statusBadge", "QLabel#badge", 'QPushButton[variant="primary"]',
                     'QPushButton[variant="secondary"]', 'QPushButton[variant="danger"]',
                     'QPushButton[variant="ghost"]', 'QPushButton[variant="nav"]', "QTableWidget",
                     "QHeaderView::section", "QTextEdit", "QCheckBox::indicator", "QProgressBar::chunk"]:
        assert selector in STYLESHEET, selector
    allowed = {value.upper() for value in theme.DESIGN_TOKENS.values()}
    allowed |= {value.upper() for value in theme._VALUES.values()
                if isinstance(value, str) and re.fullmatch(r"#[0-9A-Fa-f]{6}", value)}
    assert {c.upper() for c in re.findall(r"#[0-9A-Fa-f]{6}\b", STYLESHEET)} <= allowed
    assert "$" not in STYLESHEET


@pytest.mark.parametrize("module", ["window.py", "widgets.py", "navigation.py", "assets.py",
                                    "learning_page.py", "learning_content.py"])
def test_ui_modules_contain_no_hard_coded_colours(module):
    source = (REPO / "ciphersentry" / "ui" / module).read_text(encoding="utf-8")
    assert not re.findall(r"#[0-9A-Fa-f]{6}\b", source.replace('b"#A3B6C9"', ""))


# --- accessibility refinements after owner visual review --------------------------

def _contrast(first: str, second: str) -> float:
    def luminance(color: str) -> float:
        channels = [int(color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
        return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]
    high, low = sorted((luminance(first), luminance(second)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def test_interactive_control_boundaries_meet_three_to_one_contrast():
    control = theme._VALUES["control_border"]
    for background in (theme.SURFACE, theme.BACKGROUND, theme.SIDEBAR, theme._VALUES["input_bg"]):
        assert _contrast(control, background) >= 3.0, background
    # rgba(High, 0.70) composited over a card.
    assert _contrast(theme.mix(theme.SURFACE, theme.RISK_HIGH, 0.70), theme.SURFACE) >= 3.0
    assert _contrast(theme.MUTED, theme._VALUES["input_bg"]) >= 3.0  # checkbox indicator
    assert theme._VALUES["danger_border"] == theme.rgba(theme.RISK_HIGH, 0.70)
    button_rule = re.search(r"QPushButton \{[^}]*\}", STYLESHEET).group(0)
    input_rule = re.search(r"QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox \{[^}]*\}", STYLESHEET).group(0)
    for rule in (button_rule, input_rule):
        assert f"border: 1px solid {control}" in rule


def _edge_pixels(widget) -> tuple[str, str]:
    image = widget.grab().toImage()
    y = image.height() // 2
    return tuple(image.pixelColor(x, y).name().upper() for x in (0, 1))


@pytest.fixture
def control_card():
    app = QApplication.instance() or QApplication([])
    card = QFrame()
    card.setProperty("card", True)
    card.setStyleSheet(STYLESHEET)
    layout = QVBoxLayout(card)
    controls = {}
    for variant in ("secondary", "primary", "danger", "ghost"):
        controls[variant] = QPushButton(f"{variant} action")
        controls[variant].setProperty("variant", variant)
    controls["plain"] = QPushButton("Dialog button")  # e.g. message-box buttons
    controls["lineedit"], controls["spin"], controls["combo"] = QLineEdit("text"), QSpinBox(), QComboBox()
    controls["checkbox"], controls["checked_checkbox"] = QCheckBox("Option"), QCheckBox("Checked option")
    controls["checked_checkbox"].setChecked(True)
    for widget in controls.values():
        layout.addWidget(widget)
    card.resize(420, 560)
    card.show()
    card.activateWindow()
    app.processEvents()
    try:
        yield app, card, controls
    finally:
        card.close()
        app.processEvents()


def test_shared_controls_show_two_pixel_focus_ring_without_resizing(control_card):
    app, card, controls = control_card
    expected = {"secondary": theme.MINT, "danger": theme.MINT, "ghost": theme.MINT, "plain": theme.MINT,
                "primary": theme.TEXT, "lineedit": theme.MINT, "spin": theme.MINT, "combo": theme.MINT,
                "checkbox": theme.MINT, "checked_checkbox": theme.TEXT}
    for name, widget in controls.items():
        card.setFocus()
        app.processEvents()
        unfocused, size = _edge_pixels(widget), widget.size()
        widget.setFocus(Qt.FocusReason.TabFocusReason)
        app.processEvents()
        assert widget.hasFocus(), name
        focused = _edge_pixels(widget)
        assert focused == (expected[name].upper(),) * 2, (name, unfocused, focused)
        assert focused != unfocused, name
        assert widget.size() == size, name


def test_selected_destination_bar_is_distinct_from_keyboard_focus_ring(shell):
    app, _controller, window = shell
    for spec in navigation.PAGES:
        window.navigate(spec.key)
        app.processEvents()
        accent = theme.ACCENTS[spec.group].upper()
        selected = window.nav_by_key[spec.key]
        bar = selected.selection_bar_rect()
        image = selected.grab().toImage()
        assert image.pixelColor(int(bar.center().x()), selected.height() // 2).name().upper() == accent, spec.key
        # Selected without keyboard focus: no outline ring.
        assert not selected.keyboard_focus
        assert _edge_pixels(selected)[0] not in {theme.MINT.upper(), theme.TEXT.upper()}, spec.key
        for other in window.nav_by_key.values():
            if other is not selected:
                image = other.grab().toImage()
                assert image.pixelColor(int(bar.center().x()), other.height() // 2).name().upper() != accent
    # Keyboard focus is an outline: mint on an unselected item, text on the selected one.
    window.navigate("settings")
    app.processEvents()
    for key, ring in (("overview", theme.MINT), ("settings", theme.TEXT)):
        nav = window.nav_by_key[key]
        QApplication.sendEvent(nav, QFocusEvent(QEvent.Type.FocusIn, Qt.FocusReason.TabFocusReason))
        app.processEvents()
        try:
            assert nav.keyboard_focus
            assert _edge_pixels(nav) == (ring.upper(),) * 2, key
            if key == "overview":  # keyboard-focused but not selected: no selection bar
                bar = nav.selection_bar_rect()
                assert nav.grab().toImage().pixelColor(int(bar.center().x()), nav.height() // 2).name().upper() \
                    != theme.MINT.upper()
        finally:
            QApplication.sendEvent(nav, QFocusEvent(QEvent.Type.FocusOut, Qt.FocusReason.OtherFocusReason))
            app.processEvents()


def test_settings_selection_is_stronger_than_raised_and_other_group_tints():
    configure = theme.mix(theme.SIDEBAR, theme.TEXT, 0.14)  # rgba(Text, 0.14) over the sidebar
    assert theme._VALUES["configure_select"] == theme.rgba(theme.TEXT, 0.14)
    assert _contrast(configure, theme.SIDEBAR) > _contrast(theme.RAISED, theme.SIDEBAR)
    for accent in (theme.MINT, theme.CYAN, theme.VIOLET):
        assert _contrast(configure, theme.SIDEBAR) > _contrast(theme.mix(theme.SIDEBAR, accent, 0.14), theme.SIDEBAR)
    assert ('QPushButton[variant="nav"][accent="configure"]:checked { color: '
            f'{theme.TEXT}; background: {theme._VALUES["configure_select"]}; }}') in STYLESHEET


# --- packaging configuration ---------------------------------------------------------

def test_packaging_configuration_includes_every_bundled_asset():
    config = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    patterns = config["tool"]["setuptools"]["package-data"]["ciphersentry.ui"]
    for path in assets.ASSET_ROOT.rglob("*"):
        if path.is_file():
            relative = "assets/" + str(path.relative_to(assets.ASSET_ROOT)).replace("\\", "/")
            assert any(fnmatch.fnmatch(relative, pattern) for pattern in patterns), relative
    assert config["project"]["dependencies"] == ["PySide6==6.8.3", "watchdog==6.0.0", "psutil==7.0.0"]
    spec = (REPO / "CipherSentry.spec").read_text(encoding="utf-8")
    assert ("datas += [(os.path.join(SPECPATH, 'ciphersentry', 'ui', 'assets'), "
            "os.path.join('ciphersentry', 'ui', 'assets'))]") in spec
    assert "'CipherSentry.ico'" in spec
