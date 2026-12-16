"""Shared design tokens and Qt styles for CipherSentry (Design System v1.0, M7-B.1).

Every colour used by the desktop shell and shared widgets comes from the token
values below. Hover, pressed and tinted states are *derived* from these tokens
with :func:`mix` and :func:`rgba`, so no other palette exists. Presentation only:
nothing here affects monitoring, scoring, policies or responses.
"""
from __future__ import annotations

from string import Template

# --- Design System v1.0 colour tokens ----------------------------------------
BACKGROUND = "#0B1421"
SIDEBAR = "#101C2B"
SURFACE = "#142335"      # card
RAISED = "#1B2D42"
BORDER = "#293A4D"
TEXT = "#F0F5FC"
MUTED = "#A3B6C9"
MINT = "#5BD9B1"         # Monitor accent
CYAN = "#65C9F0"         # Investigate / evidence accent
VIOLET = "#B1A2F4"       # Learn accent
RISK_LOW = "#4DC598"
RISK_UNCERTAIN = "#E9BB62"
RISK_HIGH = "#FA848B"
UNSCORED = "#8995A4"

DESIGN_TOKENS = {
    "Background": BACKGROUND, "Sidebar": SIDEBAR, "Card": SURFACE, "Raised": RAISED,
    "Border": BORDER, "Text": TEXT, "Muted": MUTED, "Monitor": MINT, "Investigate": CYAN,
    "Learn": VIOLET, "Low": RISK_LOW, "Uncertain": RISK_UNCERTAIN, "High": RISK_HIGH,
    "Unscored": UNSCORED,
}

# Navigation group accents (sidebar selection colour per group).
ACCENTS = {"monitor": MINT, "investigate": CYAN, "learn": VIOLET, "configure": TEXT}

# --- Geometry and typography -------------------------------------------------
SIDEBAR_WIDTH = 230
NAV_ITEM_HEIGHT = 42
RADIUS_CARD = 12
RADIUS_BUTTON = 8
GAP = 16
PAGE_PADDING = 28
# Inter is preferred by the design but is not bundled; Segoe UI / DejaVu Sans
# are the fallbacks. The Inter-first stack is applied to shell text only, so
# body text on the existing pages keeps its current metrics until each page's
# own M7 stage. Selawik (Microsoft's open-source Segoe UI fallback; not bundled,
# not identical) is listed explicitly after Segoe UI: Qt matches the families
# in order, so where Segoe UI is absent and Selawik is installed (the Ubuntu CI
# reference font) Selawik is chosen ahead of DejaVu Sans. Windows still
# resolves Segoe UI first.
SHELL_FONT = '"Inter", "Segoe UI", "Selawik", "DejaVu Sans", sans-serif'
BODY_FONT = '"Segoe UI", "Selawik", "DejaVu Sans", sans-serif'
MONO_FONT = '"Consolas", "DejaVu Sans Mono", monospace'


def _rgb(color: str) -> tuple[int, int, int]:
    value = color.lstrip("#")
    if len(value) != 6:
        raise ValueError(f"Expected #RRGGBB colour, got {color!r}")
    return int(value[0:2], 16), int(value[2:4], 16), int(value[4:6], 16)


def mix(first: str, second: str, amount: float) -> str:
    """Blend two token colours; ``amount`` is the share of ``second`` (0..1)."""
    amount = min(1.0, max(0.0, amount))
    a, b = _rgb(first), _rgb(second)
    return "#" + "".join(f"{round(x + (y - x) * amount):02X}" for x, y in zip(a, b))


def rgba(color: str, alpha: float) -> str:
    """A QSS ``rgba()`` tint of a token colour."""
    red, green, blue = _rgb(color)
    return f"rgba({red}, {green}, {blue}, {min(1.0, max(0.0, alpha)):.2f})"


def toast_style(error: bool) -> str:
    tone = RISK_HIGH if error else MINT
    return (f"color: {mix(tone, TEXT, 0.35)}; background: {rgba(tone, 0.12)}; "
            f"border: 1px solid {rgba(tone, 0.40)}; border-radius: {RADIUS_BUTTON}px; padding: 11px;")


_VALUES = {
    "background": BACKGROUND, "sidebar": SIDEBAR, "surface": SURFACE, "raised": RAISED,
    "border": BORDER, "text": TEXT, "muted": MUTED, "mint": MINT, "cyan": CYAN, "violet": VIOLET,
    "high": RISK_HIGH, "unscored": UNSCORED,
    "body_font": BODY_FONT, "shell_font": SHELL_FONT,
    "radius_card": RADIUS_CARD, "radius_button": RADIUS_BUTTON,
    # QSS min-height applies to the content box: 42 = 20 + 2 x 9 padding + 2 x 2 border.
    "nav_content_height": NAV_ITEM_HEIGHT - 2 * 9 - 2 * 2,
    # Derived states (blends/tints of the tokens above only).
    "input_bg": mix(BACKGROUND, SURFACE, 0.30),
    "alt_row": mix(SURFACE, RAISED, 0.35),
    "grid": mix(BORDER, SURFACE, 0.45),
    "hover": mix(RAISED, BORDER, 0.35),
    "border_strong": mix(BORDER, MUTED, 0.25),
    # M7-B.1 refinement: boundary of interactive controls (buttons, inputs). At
    # least 3:1 against card, page, input and sidebar backgrounds (WCAG 1.4.11);
    # decorative card borders keep the quieter Border token.
    "control_border": mix(BORDER, MUTED, 0.50),
    "danger_border": rgba(RISK_HIGH, 0.70),
    # Selected Configure destination: neutral text tint, stronger than Raised.
    "configure_select": rgba(TEXT, 0.14),
    "disabled_text": mix(UNSCORED, SURFACE, 0.45),
    "disabled_bg": mix(SURFACE, BACKGROUND, 0.40),
    "mint_hover": mix(MINT, TEXT, 0.25),
    "mint_pressed": mix(MINT, BACKGROUND, 0.18),
    "mint_soft": mix(MINT, TEXT, 0.45),
    "high_soft": mix(RISK_HIGH, TEXT, 0.35),
    "mint_tint": rgba(MINT, 0.14), "mint_tint_border": rgba(MINT, 0.34),
    "mint_badge": rgba(MINT, 0.12), "mint_badge_border": rgba(MINT, 0.32),
    "mint_hero": rgba(MINT, 0.07), "mint_hero_border": rgba(MINT, 0.28),
    "mint_select": rgba(MINT, 0.18),
    "cyan_tint": rgba(CYAN, 0.14), "cyan_tint_border": rgba(CYAN, 0.34),
    "violet_tint": rgba(VIOLET, 0.14), "violet_tint_border": rgba(VIOLET, 0.34),
    "high_tint": rgba(RISK_HIGH, 0.12), "high_tint_border": rgba(RISK_HIGH, 0.40),
    "high_hover": rgba(RISK_HIGH, 0.20),
    "uncertain": RISK_UNCERTAIN, "uncertain_tint": rgba(RISK_UNCERTAIN, 0.12),
    "uncertain_tint_border": rgba(RISK_UNCERTAIN, 0.40),
    # M7-B.2 Overview states: neutral (not monitoring / no assessment) and
    # risk-card borders. Tints of existing tokens only; always paired with text.
    "unscored_tint": rgba(UNSCORED, 0.14), "unscored_tint_border": rgba(UNSCORED, 0.40),
    "low_border": rgba(RISK_LOW, 0.55), "uncertain_border": rgba(RISK_UNCERTAIN, 0.70),
}

_STYLESHEET = Template("""
QWidget {
    color: $text;
    font-family: $body_font;
    font-size: 12px;
}
QMainWindow, QWidget#appRoot, QWidget#page, QStackedWidget {
    background: $background;
}
QWidget#sidebar, QFrame#sidebar { background: $sidebar; border-right: 1px solid $grid; }
QFrame[card="true"] {
    background: $surface;
    border: 1px solid $border;
    border-radius: ${radius_card}px;
}
QFrame#hero, QFrame#heroPanel { background: $mint_hero; border: 1px solid $mint_hero_border; border-radius: ${radius_card}px; }
QFrame#divider { background: $border; border: 0; max-height: 1px; }
QLabel { background: transparent; border: none; }
QLabel#title { font-family: $shell_font; font-size: 30px; font-weight: 600; letter-spacing: -0.5px; }
QLabel#subtitle { color: $muted; font-size: 12px; }
QLabel#eyebrow { color: $muted; font-size: 10px; font-weight: 600; letter-spacing: 1.5px; }
QLabel#muted { color: $muted; }
QLabel#sectionTitle { font-size: 15px; font-weight: 600; }
QLabel#heroTitle { font-size: 20px; font-weight: 600; letter-spacing: -0.3px; }
QLabel#bodyStrong { font-weight: 600; }
QLabel#brand { font-family: $shell_font; font-size: 18px; font-weight: 700; letter-spacing: -0.4px; }
QLabel#brandSubtitle { font-family: $shell_font; color: $muted; font-size: 11px; }
QLabel#navGroup { font-family: $shell_font; color: $muted; font-size: 10px; font-weight: 600; letter-spacing: 1.2px; padding: 0 0 0 10px; }
QLabel#breadcrumb { font-family: $shell_font; color: $muted; font-size: 10px; font-weight: 600; letter-spacing: 1.2px; }
QLabel#footerLabel { font-family: $shell_font; color: $muted; font-size: 10px; font-weight: 600; letter-spacing: 1.2px; }
QLabel#versionLabel { font-family: $shell_font; color: $muted; font-size: 10px; font-weight: 600; letter-spacing: 1.2px; padding-left: 6px; }
QLabel#statusBadge {
    color: $mint_soft;
    background: $mint_badge;
    border: 1px solid $mint_badge_border;
    border-radius: 10px;
    padding: 5px 10px;
    font-size: 10px;
    font-weight: 500;
}
QLabel#badge {
    color: $mint;
    background: $mint_badge;
    border: 1px solid $mint_badge_border;
    border-radius: 11px;
    padding: 4px 9px;
    font-size: 10px;
    font-weight: 600;
}
QPushButton {
    color: $text;
    background: $raised;
    border: 1px solid $control_border;
    border-radius: ${radius_button}px;
    padding: 9px 15px;
    font-weight: 600;
    min-height: 17px;
}
QPushButton:hover { background: $hover; border-color: $muted; }
QPushButton:pressed { background: $background; }
QPushButton:focus { border: 2px solid $mint; padding: 8px 14px; }
QPushButton:disabled { color: $disabled_text; background: $disabled_bg; border-color: $border; }
QPushButton[variant="primary"] { color: $background; background: $mint; border-color: $mint; }
QPushButton[variant="primary"]:hover { background: $mint_hover; border-color: $mint_hover; }
QPushButton[variant="primary"]:pressed { background: $mint_pressed; }
QPushButton[variant="primary"]:focus { border: 2px solid $text; padding: 8px 14px; }
QPushButton[variant="primary"]:disabled { color: $disabled_text; background: $disabled_bg; border-color: $border; }
QPushButton[variant="secondary"] { background: $raised; border-color: $control_border; }
QPushButton[variant="secondary"]:hover { border-color: $muted; }
QPushButton[variant="danger"] { color: $high_soft; background: $high_tint; border-color: $danger_border; }
QPushButton[variant="danger"]:hover { background: $high_hover; }
/* Keyboard focus ring: 2px, declared after each variant so no variant cancels it;
   padding shrinks by 1px so the control does not change size. */
QPushButton[variant="secondary"]:focus, QPushButton[variant="danger"]:focus { border: 2px solid $mint; padding: 8px 14px; }
QPushButton[variant="danger"]:disabled { color: $disabled_text; background: $disabled_bg; border-color: $border; }
QPushButton[variant="ghost"] { background: transparent; color: $muted; border: 1px solid transparent; padding: 7px 10px; }
QPushButton[variant="ghost"]:hover { color: $text; background: $raised; }
QPushButton[variant="ghost"]:focus { color: $text; border: 2px solid $mint; padding: 6px 9px; }
QPushButton[variant="nav"] {
    font-family: $shell_font;
    font-size: 13px;
    background: transparent;
    border: 2px solid transparent;
    border-radius: ${radius_button}px;
    color: $muted;
    text-align: left;
    padding: 9px 12px 9px 44px;
    min-height: ${nav_content_height}px;
    font-weight: 500;
}
QPushButton[variant="nav"]:hover { color: $text; background: $raised; }
QPushButton[variant="nav"]:focus { border-color: transparent; }
QPushButton[variant="nav"]:checked { font-weight: 600; }
QPushButton[variant="nav"][accent="monitor"]:checked { color: $mint; background: $mint_tint; }
QPushButton[variant="nav"][accent="investigate"]:checked { color: $cyan; background: $cyan_tint; }
QPushButton[variant="nav"][accent="learn"]:checked { color: $violet; background: $violet_tint; }
QPushButton[variant="nav"][accent="configure"]:checked { color: $text; background: $configure_select; }
QPushButton[variant="nav"][keyboardFocus="true"] { border-color: $mint; color: $text; }
QPushButton[variant="nav"][keyboardFocus="true"]:checked { border-color: $text; }
QFrame#statusPill { border-radius: 11px; padding: 0; }
QFrame#statusPill[tone="info"] { background: $cyan_tint; border: 1px solid $cyan_tint_border; }
QFrame#statusPill[tone="planned"] { background: $violet_tint; border: 1px solid $violet_tint_border; }
QFrame#statusPill[tone="success"] { background: $mint_badge; border: 1px solid $mint_badge_border; }
QFrame#statusPill[tone="warning"] { background: $uncertain_tint; border: 1px solid $uncertain_tint_border; }
QLabel#statusPillText { font-family: $shell_font; font-size: 10px; font-weight: 600; letter-spacing: 1px; }
QFrame#statusPill[tone="info"] QLabel#statusPillText { color: $cyan; }
QFrame#statusPill[tone="planned"] QLabel#statusPillText { color: $violet; }
QFrame#statusPill[tone="success"] QLabel#statusPillText { color: $mint; }
QFrame#statusPill[tone="warning"] QLabel#statusPillText { color: $uncertain; }
QFrame#statusPill[tone="neutral"] { background: $unscored_tint; border: 1px solid $unscored_tint_border; }
QFrame#statusPill[tone="danger"] { background: $high_tint; border: 1px solid $high_tint_border; }
QFrame#statusPill[tone="neutral"] QLabel#statusPillText { color: $muted; }
QFrame#statusPill[tone="danger"] QLabel#statusPillText { color: $high; }
QFrame[card="true"][tone="low"] { border: 1px solid $low_border; }
QFrame[card="true"][tone="uncertain"] { border: 1px solid $uncertain_border; }
QFrame[card="true"][tone="high"] { border: 1px solid $danger_border; }
QLabel#statDetail { color: $text; font-size: 11px; font-weight: 600; }
/* Indicator meters are keyboard focusable: same 2px mint focus ring as B.1 controls. */
QFrame#signalMeter { background: transparent; border: 2px solid transparent; border-radius: 6px; }
QFrame#signalMeter:focus { border: 2px solid $mint; }
QLabel#meterDetail { color: $muted; background: $raised; border-radius: 6px; padding: 7px 9px; }
QLabel#emptyTitle { font-family: $shell_font; font-size: 20px; font-weight: 600; }
QLabel#emptyBody { color: $muted; font-size: 13px; }
/* M7-B.3 File Activity and Security Alerts record presentation. */
QLabel#detailTitle { font-family: $shell_font; font-size: 20px; font-weight: 600; }
QLabel#detailHeading { font-family: $shell_font; font-size: 14px; font-weight: 600; }
QLabel#detailBody { color: $muted; font-size: 12px; }
QLabel#missingHeading { color: $uncertain; font-family: $shell_font; font-size: 13px; font-weight: 600; }
QLabel#kvLabel { color: $muted; font-size: 11px; }
QLabel#kvValue { color: $text; font-size: 12px; }
QTextEdit#kvValue { color: $text; font-size: 12px; background: transparent; border: none; padding: 0; }
QLabel#privacyNote { color: $muted; font-size: 11px; }
/* M7-B.3 UX refinement: selected-record strip (stacked layout) and the alert score caption. */
QLabel#selectedStrip { color: $text; font-size: 12px; }
QLabel#scoreCaption { color: $muted; font-size: 11px; }
QLabel#alertScore { font-family: $shell_font; font-size: 24px; font-weight: 650; }
QLabel#alertScore[tone="danger"] { color: $high; }
QLabel#alertScore[tone="warning"] { color: $uncertain; }
QLabel#alertScore[tone="success"] { color: $mint; }
QLabel#alertScore[tone="neutral"] { color: $muted; }
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox {
    background: $input_bg;
    border: 1px solid $control_border;
    border-radius: 6px;
    padding: 8px 10px;
    color: $text;
    selection-background-color: $mint_select;
}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus { border: 2px solid $mint; padding: 7px 9px; }
QComboBox::drop-down { border: none; width: 26px; }
QComboBox QAbstractItemView { background: $raised; border: 1px solid $border_strong; selection-background-color: $mint_select; }
QCheckBox { color: $text; spacing: 9px; padding: 4px 0; }
QCheckBox::indicator { width: 16px; height: 16px; border: 1px solid $muted; border-radius: 4px; background: $input_bg; }
QCheckBox::indicator:checked { background: $mint; border-color: $mint; }
QCheckBox::indicator:focus { border: 2px solid $mint; width: 14px; height: 14px; }
QCheckBox::indicator:checked:focus { border-color: $text; }
QCheckBox::indicator:disabled { background: $disabled_bg; border-color: $border; }
QProgressBar { border: none; border-radius: 3px; background: $raised; min-height: 5px; max-height: 5px; text-align: center; }
QProgressBar::chunk { background: $mint; border-radius: 3px; }
QTableWidget, QTableView {
    background: transparent;
    alternate-background-color: $alt_row;
    /* M7-B.3: a transparent 2px border reserves space for the keyboard focus ring. */
    border: 2px solid transparent;
    border-radius: 6px;
    gridline-color: $grid;
    selection-background-color: $mint_select;
    selection-color: $text;
    outline: 0;
}
QTableWidget::item, QTableView::item { border-bottom: 1px solid $grid; padding: 7px 9px; }
QSplitter::handle { background: transparent; }   /* native styles otherwise paint a dark bar */
/* Keyboard focus (mint ring, as for B.1 controls) is distinct from the selected row (mint tint). */
QTableWidget:focus, QTableView:focus { border: 2px solid $mint; }
QTableWidget::item:selected, QTableView::item:selected { background: $mint_select; }
QHeaderView::section {
    background: $surface;
    color: $muted;
    border: none;
    border-bottom: 1px solid $border;
    padding: 10px 9px;
    text-align: left;
    font-size: 10px;
    font-weight: 600;
}
QTableCornerButton::section { background: $surface; border: none; }
QScrollArea { border: none; background: transparent; }
QScrollArea > QWidget > QWidget { background: transparent; }
QScrollBar:vertical { background: transparent; width: 7px; margin: 2px 0; }
QScrollBar::handle:vertical { background: $border; border-radius: 3px; min-height: 30px; }
QScrollBar::handle:vertical:hover { background: $border_strong; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: transparent; }
QScrollBar:horizontal { background: transparent; height: 7px; margin: 0 2px; }
QScrollBar::handle:horizontal { background: $border; border-radius: 3px; min-width: 30px; }
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0; }
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal { background: transparent; }
QTextEdit, QPlainTextEdit {
    background: $input_bg;
    border: 1px solid $border;
    border-radius: 7px;
    padding: 9px;
    color: $text;
    selection-background-color: $mint_select;
}
QTabWidget::pane { border: 1px solid $border; border-radius: ${radius_button}px; background: $surface; }
QTabBar::tab { background: transparent; padding: 11px 17px; color: $muted; border-bottom: 2px solid transparent; }
QTabBar::tab:selected { color: $mint; border-bottom-color: $mint; }
QTabBar::tab:hover { background: $raised; }
QStatusBar { background: $sidebar; border-top: 1px solid $border; color: $muted; font-size: 10px; }
QStatusBar::item { border: none; }
QToolTip { color: $text; background: $raised; border: 1px solid $border_strong; padding: 7px; }
QMessageBox, QFileDialog, QDialog { background-color: $surface; color: $text; }
QDialog QTextEdit, QDialog QPlainTextEdit { background-color: $input_bg; color: $text; }
QMenu { background: $raised; border: 1px solid $border_strong; padding: 5px; }
QMenu::item { padding: 7px 22px; }
QMenu::item:selected { background: $mint_select; }
""")

STYLESHEET = _STYLESHEET.substitute(_VALUES)
