"""Investigation workspace page (M7-C.1): one pinned, stored record in five read-only sections.

Presentation only. The page renders an ``investigation.InvestigationView`` built from
a stored record; it holds no controller reference, performs no query of its own and
offers no process, acknowledgement, export or settings action. Its only controls
are tab switching, detail disclosure, "View original record" (a read-only dialog
owned by the window) and, in the empty state, navigation to File Activity and
Security Alerts. Colours and fonts come from the existing theme tokens; the cyan
Investigate accent is applied to this page only.
"""
from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QBoxLayout, QFrame, QHBoxLayout, QLabel, QPushButton, QSizePolicy, QTabWidget, QVBoxLayout, QWidget,
)

from . import investigation as inv
from .history import display_text
from .theme import CYAN, RADIUS_BUTTON, TEXT, rgba
from .widgets import BlockStrip, EmptyState, EvidenceBar, KeyValueList, StatusPill

# Page-local styling: existing tokens only (no new colour values), scoped to this page.
PAGE_STYLE = f"""
QLabel#investigationEyebrow {{ color: {CYAN}; font-size: 10px; font-weight: 600; letter-spacing: 1.4px; }}
QLabel#investigationSummary {{ color: {TEXT}; font-size: 13px; }}
QLabel#investigationCount {{ color: {TEXT}; font-size: 18px; font-weight: 600; }}
QFrame#investigationHeader {{ border-left: 3px solid {CYAN}; }}
QFrame#investigationCountCard {{ background: {rgba(CYAN, 0.06)}; border: 1px solid {rgba(CYAN, 0.30)};
    border-radius: {RADIUS_BUTTON}px; }}
QTabWidget#investigationTabs QTabBar::tab {{ padding: 11px 14px; }}
QTabWidget#investigationTabs QTabBar::tab:selected {{ color: {CYAN}; border-bottom-color: {CYAN}; }}
"""
# Below this page width the evidence-context card moves under the tabs.
SIDE_BY_SIDE_WIDTH = 1000


def _label(text: str, name: str = "", wrap: bool = True, selectable: bool = False) -> QLabel:
    result = QLabel(text)
    result.setTextFormat(Qt.TextFormat.PlainText)
    result.setWordWrap(wrap)
    if name:
        result.setObjectName(name)
    if selectable:
        result.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return result


def _button(text: str, slot, variant: str = "secondary") -> QPushButton:
    result = QPushButton(text)
    result.setProperty("variant", variant)
    result.setCursor(Qt.CursorShape.PointingHandCursor)
    result.setMinimumHeight(38)
    result.clicked.connect(slot)
    return result


def _card() -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    frame.setProperty("card", True)
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(18, 16, 18, 16)
    layout.setSpacing(10)
    return frame, layout


class GroupCard(QFrame):
    """One recorded-evidence group: heading and status pill, then the recorded values."""

    def __init__(self, group: inv.Group, parent: QWidget | None = None):
        super().__init__(parent)
        self.group = group
        self.setProperty("card", True)
        self.setObjectName("investigationGroup")
        self.setAccessibleName(group.title)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(9)
        heading = QHBoxLayout()
        heading.setSpacing(10)
        heading.addWidget(_label(group.title, "detailHeading", wrap=False))
        self.pill = StatusPill(group.status, group.tone) if group.status else None
        if self.pill is not None:
            heading.addWidget(self.pill)
        heading.addStretch()
        self.toggle = None
        if group.detail:
            self.toggle = _button("Show details", self._toggle, "ghost")
            self.toggle.setAccessibleName(f"Show details: {group.title}")
            heading.addWidget(self.toggle)
        layout.addLayout(heading)
        self.body = QWidget()
        body = QVBoxLayout(self.body)
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(8)
        self.indicators: list[QFrame] = []
        for signal in group.signals:
            body.addWidget(self._indicator(signal))
        if group.cards:
            cards = QHBoxLayout()
            cards.setSpacing(10)
            for caption, value in group.cards:
                card = QFrame()
                card.setObjectName("investigationCountCard")
                card.setAccessibleName(f"{caption}: {value}")
                card_layout = QVBoxLayout(card)
                card_layout.setContentsMargins(12, 8, 12, 8)
                card_layout.setSpacing(2)
                card_layout.addWidget(_label(value, "investigationCount", wrap=False))
                card_layout.addWidget(_label(caption, "kvLabel"))
                cards.addWidget(card, 1)
            body.addLayout(cards)
        self.strip = None
        if group.blocks is not None:
            self.strip = BlockStrip(group.blocks)
            body.addWidget(self.strip)
            body.addWidget(_label(BlockStrip.LEGEND, "privacyNote"))
        self.rows = None
        if group.rows:
            self.rows = KeyValueList()
            self.rows.setAccessibleName(group.title)
            self.rows.set_rows(group.rows)
            body.addWidget(self.rows)
        for note in group.notes:
            body.addWidget(_label(note, "privacyNote"))
        layout.addWidget(self.body)
        self.body.setVisible(not group.detail)

    def _indicator(self, signal) -> QFrame:
        """A focusable indicator row: name, recorded status and bar, and its recorded explanation
        as visible text (nothing is hover-only)."""
        frame = QFrame()
        frame.setObjectName("signalMeter")            # existing 2px focus ring
        frame.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        explanation = display_text(signal.explanation)
        frame.setAccessibleName(f"{signal.name}: {signal.status}")
        frame.setAccessibleDescription(explanation)
        layout = QVBoxLayout(frame)
        layout.setContentsMargins(6, 4, 6, 5)
        layout.setSpacing(4)
        layout.addWidget(EvidenceBar(signal.name, signal.status, signal.bar, explanation))
        if explanation:
            layout.addWidget(_label(explanation, "privacyNote", selectable=True))
        self.indicators.append(frame)
        return frame

    def _toggle(self) -> None:
        shown = not self.body.isVisible()
        self.body.setVisible(shown)
        self.toggle.setText("Hide details" if shown else "Show details")
        self.toggle.setAccessibleName(f"{'Hide' if shown else 'Show'} details: {self.group.title}")

    def focusables(self) -> list[QWidget]:
        return ([self.toggle] if self.toggle is not None else []) + list(self.indicators)


class SectionView(QWidget):
    """One tab: the recorded summary first, then the evidence groups, then fixed notes."""

    def __init__(self, section: inv.Section, parent: QWidget | None = None):
        super().__init__(parent)
        self.section = section
        self.active = True       # only the current tab contributes height (see InvestigationPage._fit_tabs)
        self.setAccessibleName(section.title)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)
        self.summary = _label(section.summary, "investigationSummary", selectable=True)
        self.summary.setAccessibleName(f"{section.title} summary")
        layout.addWidget(self.summary)
        self.cards = [GroupCard(group) for group in section.groups]
        for card in self.cards:
            layout.addWidget(card)
        for note in section.notes:
            layout.addWidget(_label(note, "privacyNote"))
        layout.addStretch()

    def focusables(self) -> list[QWidget]:
        return [widget for card in self.cards for widget in card.focusables()]

    def heightForWidth(self, width: int) -> int:
        # QStackedLayout takes the largest height-for-width of all tabs regardless of size policy;
        # an inactive section reports none, so a short section leaves no blank space below it.
        return super().heightForWidth(width) if self.active else 0


class InvestigationPage(QWidget):
    """The Investigation destination. ``show_record`` pins one stored record."""

    navigate_requested = Signal(str)
    original_requested = Signal()

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("investigationPage")
        self.setStyleSheet(PAGE_STYLE)
        self.view: inv.InvestigationView | None = None
        self.kind: str | None = None
        self.record: dict | None = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(16)
        self.empty_files_button = _button("Open File Activity", lambda: self.navigate_requested.emit("file_activity"))
        self.empty_alerts_button = _button("Open Security Alerts", lambda: self.navigate_requested.emit("alerts"))
        self.empty = EmptyState(inv.EMPTY_TITLE, inv.EMPTY_BODY, icon="investigation", icon_color=CYAN,
                                actions=[self.empty_files_button, self.empty_alerts_button])
        layout.addWidget(self.empty)

        self.content = QWidget()
        content = QVBoxLayout(self.content)
        content.setContentsMargins(0, 0, 0, 0)
        content.setSpacing(14)
        header, header_layout = _card()
        header.setObjectName("investigationHeader")
        header.setAccessibleName("Selected historical record")
        self.eyebrow = _label("", "investigationEyebrow", wrap=False)
        self.title = _label("", "detailTitle", selectable=True)
        self.title.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.meta = _label("", "detailBody", selectable=True)
        text = QVBoxLayout()
        text.setSpacing(4)
        text.addWidget(self.eyebrow)
        text.addWidget(self.title)
        text.addWidget(self.meta)
        self.score = _label("", "alertScore", wrap=False)
        self.score.setAlignment(Qt.AlignmentFlag.AlignRight)
        self.level_pill = StatusPill("", "neutral")
        score = QVBoxLayout()
        score.setSpacing(6)
        score.addWidget(self.score, 0, Qt.AlignmentFlag.AlignRight)
        score.addWidget(self.level_pill, 0, Qt.AlignmentFlag.AlignRight)
        score.addWidget(_label("Heuristic score, not a probability", "scoreCaption", wrap=False), 0,
                        Qt.AlignmentFlag.AlignRight)
        top = QHBoxLayout()
        top.setSpacing(16)
        top.addLayout(text, 1)
        top.addLayout(score)
        header_layout.addLayout(top)
        self.original_button = _button(inv.ORIGINAL_RECORD, self.original_requested.emit)
        self.original_button.setAccessibleDescription(
            "Opens the original stored record, shown as recorded. It can contain full paths.")
        actions = QHBoxLayout()
        actions.addWidget(self.original_button)
        actions.addWidget(_label(inv.READ_ONLY_NOTE, "privacyNote"), 1)
        header_layout.addLayout(actions)
        content.addWidget(header)

        self.body = QBoxLayout(QBoxLayout.Direction.LeftToRight)
        self.body.setSpacing(16)
        self.tabs = QTabWidget()
        self.tabs.setObjectName("investigationTabs")
        self.tabs.setAccessibleName("Investigation sections")
        self.tabs.setUsesScrollButtons(True)
        self.tabs.currentChanged.connect(self._fit_tabs)
        self.sections: dict[str, SectionView] = {}
        context, context_layout = _card()
        context.setMinimumWidth(270)
        context.setAccessibleName("Evidence context")
        context_layout.addWidget(_label("Evidence context", "sectionTitle", wrap=False))
        self.context_rows = KeyValueList()
        self.context_rows.setAccessibleName("Evidence context")
        context_layout.addWidget(self.context_rows)
        context_layout.addWidget(_label("Known limitations", "missingHeading", wrap=False))
        self.limitations = _label("", "detailBody", selectable=True)
        self.limitations.setAccessibleName("Known limitations")
        context_layout.addWidget(self.limitations)
        context_layout.addStretch()
        self.context = context
        self.body.addWidget(self.tabs, 3)
        self.body.addWidget(context, 1)
        self.body.setAlignment(context, Qt.AlignmentFlag.AlignTop)
        self.body.setAlignment(self.tabs, Qt.AlignmentFlag.AlignTop)
        content.addLayout(self.body)
        content.addStretch()
        layout.addWidget(self.content)
        layout.addStretch()
        self.content.hide()

    # --- state -----------------------------------------------------------------------
    @property
    def pinned_identity(self) -> str | None:
        return self.view.identity if self.view is not None else None

    def show_record(self, kind: str, record: dict, etw_candidates: list | None = None) -> None:
        """Pin one stored record (a copy is kept by the caller) and show its five sections."""
        view = inv.build(kind, record, etw_candidates)
        self.view, self.kind, self.record = view, kind, record
        self.eyebrow.setText(f"{inv.EYEBROW}  ·  {view.identity.upper()}")
        self.title.setText(view.title)
        self.title.setToolTip(view.title)
        self.meta.setText(view.meta)
        self.score.setText(view.score_text)
        if self.score.property("tone") != view.tone:
            self.score.setProperty("tone", view.tone)
            self.score.style().unpolish(self.score)
            self.score.style().polish(self.score)
        self.level_pill.set_status(view.level_text.upper(), view.tone)
        self.score.setAccessibleName(f"Recorded score {view.score_text}, {view.level_text}")
        self.context_rows.set_rows(view.context)
        self.limitations.setText("\n".join(f"• {item}" for item in view.limitations) or "None listed in this record.")
        self.tabs.blockSignals(True)
        while self.tabs.count():
            widget = self.tabs.widget(0)
            self.tabs.removeTab(0)
            widget.hide()
            widget.setParent(None)
            widget.deleteLater()
        self.sections = {}
        for section in view.sections:
            page = SectionView(section)
            self.sections[section.key] = page
            self.tabs.addTab(page, section.title)
        self.tabs.blockSignals(False)
        self.tabs.setCurrentIndex(0)                 # a newly opened record starts at Risk Breakdown
        self._fit_tabs(0)
        self.empty.hide()
        self.content.show()
        self._set_tab_order()

    def clear(self) -> None:
        self.view = self.kind = self.record = None
        self.content.hide()
        self.empty.show()

    # --- layout and keyboard ------------------------------------------------------------
    def _fit_tabs(self, index: int) -> None:
        """Size the tab widget to the current section only, so the page has one scroll area."""
        for position in range(self.tabs.count()):
            widget = self.tabs.widget(position)
            policy = QSizePolicy.Policy.Preferred if position == index else QSizePolicy.Policy.Ignored
            widget.setSizePolicy(QSizePolicy.Policy.Preferred, policy)
            if isinstance(widget, SectionView):
                widget.active = position == index
            widget.updateGeometry()
        self.tabs.updateGeometry()
        self._set_tab_order()

    def _set_tab_order(self) -> None:
        page = self.tabs.currentWidget()
        chain = [self.original_button, self.tabs.tabBar()]
        if isinstance(page, SectionView):
            chain += page.focusables()
        chain += [self.context_rows]
        chain = [widget for widget in chain if widget.focusPolicy() != Qt.FocusPolicy.NoFocus]
        for first, second in zip(chain, chain[1:]):
            QWidget.setTabOrder(first, second)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        direction = (QBoxLayout.Direction.LeftToRight if self.width() >= SIDE_BY_SIDE_WIDTH
                     else QBoxLayout.Direction.TopToBottom)
        if self.body.direction() != direction:
            self.body.setDirection(direction)

    @property
    def side_by_side(self) -> bool:
        return self.body.direction() == QBoxLayout.Direction.LeftToRight
