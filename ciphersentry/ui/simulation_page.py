"""Simulation Lab page (M7-C.3): presentation of the existing controlled lab.

The page renders a ``simulation.LabView`` (recorded values only). It holds no controller
reference: the window passes four plain callables bound to the same existing controller
methods as before (start a named existing scenario, manual pause, release, stop). Button
enable rules come from ``simulation.controls`` and equal the pre-C.3 rules. Colours and fonts
come from the existing theme tokens; nothing here starts a workload on construction, on
``apply`` or when the page is shown.
"""
from __future__ import annotations

from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import (
    QFrame, QGridLayout, QHBoxLayout, QLabel, QProgressBar, QPushButton, QVBoxLayout, QWidget,
)

from . import simulation as sim
from .theme import BORDER, CYAN, MINT, MUTED, RADIUS_CARD, RISK_HIGH, RISK_UNCERTAIN, TEXT, VIOLET, rgba
from .widgets import Icon, KeyValueList, RiskGauge, StatCard, StatusPill, WrappingText

# Page-local styling: existing tokens only (no new colour values), scoped to this page.
PAGE_STYLE = f"""
QFrame#labBanner {{ background: {rgba(MINT, 0.07)}; border: 1px solid {rgba(MINT, 0.32)};
    border-radius: {RADIUS_CARD}px; }}
QLabel#labBannerTitle {{ color: {MINT}; font-size: 14px; font-weight: 600; }}
QLabel#labBannerText {{ color: {TEXT}; font-size: 12px; }}
QLabel#labCardTitle {{ font-size: 15px; font-weight: 600; }}
QLabel#labCardBody {{ color: {MUTED}; font-size: 12px; }}
QLabel#labExperimentTitle {{ font-size: 19px; font-weight: 600; }}
QLabel#labProgressCount {{ font-size: 17px; font-weight: 600; }}
QTextEdit#labMessageText {{ color: {TEXT}; font-size: 13px; background: transparent; border: none; padding: 0; }}
QFrame#labMessage {{ background: {rgba(VIOLET, 0.07)}; border: 1px solid {rgba(VIOLET, 0.30)};
    border-radius: {RADIUS_CARD}px; }}
QFrame#labMessage[tone="warning"] {{ background: {rgba(RISK_UNCERTAIN, 0.07)};
    border: 1px solid {rgba(RISK_UNCERTAIN, 0.34)}; }}
QFrame#labMessage[tone="danger"] {{ background: {rgba(RISK_HIGH, 0.07)}; border: 1px solid {rgba(RISK_HIGH, 0.34)}; }}
"""
_MESSAGE_ICON = {"info": ("info", VIOLET), "warning": ("warning", RISK_UNCERTAIN), "danger": ("warning", RISK_HIGH)}
_CARD_ICON_COLOUR = {"suspicious": RISK_HIGH, "benign": CYAN, "compression": CYAN}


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


def _card(margins=(20, 14, 20, 14), spacing: int = 10) -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    frame.setProperty("card", True)
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(*margins)
    layout.setSpacing(spacing)
    return frame, layout


class LabGauge(RiskGauge):
    """The existing peak gauge. Until a lab event has been accepted in the run it shows
    "No assessment yet" instead of a score, so a missing assessment never reads as 0."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.available = False
        self.level = sim.NO_ASSESSMENT

    def set_score(self, score: int, level: str) -> None:
        self.available = True
        super().set_score(score, level)

    def set_unavailable(self, text: str = sim.NO_ASSESSMENT) -> None:
        self.available = False
        self.score = 0
        self.level = text
        self.update()

    def paintEvent(self, event) -> None:
        if self.available:
            super().paintEvent(event)
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        size = min(self.width(), self.height()) - 20
        circle = QRectF((self.width() - size) / 2, (self.height() - size) / 2, size, size)
        painter.setPen(QPen(QColor(BORDER), 7, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        painter.drawArc(circle, 90 * 16, -360 * 16)
        font = self.font()
        font.setPixelSize(30)
        font.setWeight(QFont.Weight.DemiBold)
        painter.setFont(font)
        painter.setPen(QColor(MUTED))
        painter.drawText(circle.adjusted(0, -16, 0, -16), Qt.AlignmentFlag.AlignCenter, sim.UNAVAILABLE)
        font.setPixelSize(10)
        font.setWeight(QFont.Weight.Normal)
        painter.setFont(font)
        text_box = circle.adjusted(18, size / 2 + 2, -18, -14)
        painter.drawText(text_box, int(Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop)
                         | int(Qt.TextFlag.TextWordWrap), self.level.upper())


class SimulationLabPage(QWidget):
    """Banner, three existing scenarios, the current experiment, recorded metrics and outcome."""

    def __init__(self, start, pause, release, stop, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("simulationLabPage")
        self.setStyleSheet(PAGE_STYLE)
        self.view: sim.LabView | None = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(11)

        # Safety banner (static).
        self.banner = QFrame()
        self.banner.setObjectName("labBanner")
        banner_layout = QHBoxLayout(self.banner)
        banner_layout.setContentsMargins(18, 8, 18, 8)
        banner_layout.setSpacing(12)
        banner_layout.addWidget(Icon("shield", 22, MINT, asset="shield"), 0, Qt.AlignmentFlag.AlignVCenter)
        banner_text = QVBoxLayout()
        banner_text.setSpacing(2)
        banner_text.addWidget(_label(sim.BANNER_TITLE, "labBannerTitle"))
        banner_text.addWidget(_label(sim.BANNER_TEXT, "labBannerText"))
        banner_layout.addLayout(banner_text, 1)
        self.banner.setAccessibleName(sim.BANNER_TITLE)
        self.banner.setAccessibleDescription(sim.BANNER_TEXT)
        layout.addWidget(self.banner)

        # Three equal scenario cards; each Run button starts only its own existing scenario.
        cards = QHBoxLayout()
        cards.setSpacing(14)
        self.run_buttons: dict[str, QPushButton] = {}
        self.scenario_cards: dict[str, QFrame] = {}
        for scenario in sim.SCENARIOS:
            card, card_layout = _card(spacing=8)
            head = QHBoxLayout()
            head.setSpacing(10)
            head.addWidget(Icon(scenario.icon, 20, _CARD_ICON_COLOUR[scenario.key], asset=scenario.asset))
            head.addWidget(_label(scenario.name, "labCardTitle"), 1)
            card_layout.addLayout(head)
            card_layout.addWidget(_label(scenario.eyebrow.upper(), "eyebrow"))
            card_layout.addWidget(_label(scenario.description, "labCardBody"))
            card_layout.addStretch()
            run = _button(sim.RUN_LABEL, lambda _checked=False, key=scenario.key: start(key),
                          "primary" if scenario.key == "suspicious" else "secondary")
            run.setAccessibleName(sim.run_accessible_name(scenario))
            run.setToolTip(sim.run_tooltip(scenario))
            card_layout.addWidget(run)
            card.setAccessibleName(scenario.name)
            self.run_buttons[scenario.key] = run
            self.scenario_cards[scenario.key] = card
            cards.addWidget(card, 1)
        layout.addLayout(cards)
        self.suspicious_button = self.run_buttons["suspicious"]
        self.benign_button = self.run_buttons["benign"]
        self.compression_button = self.run_buttons["compression"]

        # Current experiment.
        experiment, run_layout = _card(margins=(22, 14, 22, 14))
        body = QHBoxLayout()
        body.setSpacing(20)
        self.gauge = LabGauge()
        self.gauge.setFixedSize(132, 132)
        self.gauge.setAccessibleName(sim.PEAK_TITLE)
        body.addWidget(self.gauge, 0, Qt.AlignmentFlag.AlignTop)
        details = QVBoxLayout()
        details.setSpacing(6)
        details.addWidget(_label("CURRENT EXPERIMENT", "eyebrow", wrap=False))
        heading = QHBoxLayout()
        self.title_label = _label(sim.NO_SCENARIO, "labExperimentTitle")
        heading.addWidget(self.title_label, 1)
        self.status_pill = StatusPill("Ready", "neutral")
        heading.addWidget(self.status_pill, 0, Qt.AlignmentFlag.AlignTop)
        details.addLayout(heading)
        configuration = QGridLayout()
        configuration.setHorizontalSpacing(14)
        configuration.setVerticalSpacing(4)
        configuration.setColumnStretch(1, 1)
        self.configuration_keys: dict[str, QLabel] = {}
        self.configuration_values: dict[str, QLabel] = {}
        for index, name in enumerate(("Detection policy (current)", "Configured response",
                                      "Effective automatic response", "Policy D")):
            key = _label(name, "kvLabel", wrap=False)
            value = _label("", "kvValue", selectable=True)
            value.setAccessibleName(name)
            configuration.addWidget(key, index, 0, Qt.AlignmentFlag.AlignTop)
            configuration.addWidget(value, index, 1, Qt.AlignmentFlag.AlignTop)
            self.configuration_keys[name] = key
            self.configuration_values[name] = value
        details.addLayout(configuration)
        self.mode_label = self.configuration_values["Configured response"]
        progress_row = QHBoxLayout()
        self.progress_label = _label("Fixtures processed", "muted", wrap=False)
        progress_row.addWidget(self.progress_label)
        progress_row.addStretch()
        self.elapsed_label = _label("", "muted", wrap=False)      # only while a run is active (OD-C3-6)
        self.elapsed_label.hide()
        progress_row.addWidget(self.elapsed_label)
        progress_row.addSpacing(14)
        self.progress_count = _label("0 / 60", "labProgressCount", wrap=False)
        progress_row.addWidget(self.progress_count)
        details.addLayout(progress_row)
        self.progress = QProgressBar()
        self.progress.setRange(0, 60)
        self.progress.setValue(0)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(5)
        self.progress.setAccessibleName("Lab progress")
        details.addWidget(self.progress)
        self.worker_label = _label("", "muted", selectable=True)
        self.worker_label.setAccessibleName("Lab worker")
        details.addWidget(self.worker_label)
        self.folder_rows = KeyValueList()          # a long path wraps anywhere (WrappingText)
        details.addWidget(self.folder_rows)
        body.addLayout(details, 1)
        run_layout.addLayout(body)
        controls = QHBoxLayout()
        controls.setSpacing(12)
        self.pause_button = _button(sim.PAUSE_LABEL, lambda _checked=False: pause())
        self.resume_button = _button(sim.RELEASE_LABEL, lambda _checked=False: release(), "primary")
        self.stop_button = _button(sim.STOP_LABEL, lambda _checked=False: stop(), "danger")
        self.pause_button.setToolTip(sim.PAUSE_TIP)
        self.resume_button.setToolTip(sim.RELEASE_TIP)
        self.stop_button.setToolTip(sim.STOP_TIP)
        for widget in (self.pause_button, self.resume_button, self.stop_button):
            controls.addWidget(widget, 0, Qt.AlignmentFlag.AlignVCenter)
        controls.addSpacing(8)
        self.release_note = _label(sim.RELEASE_NOTE, "muted")
        controls.addWidget(self.release_note, 1, Qt.AlignmentFlag.AlignVCenter)
        run_layout.addLayout(controls)
        layout.addWidget(experiment)

        # Recorded metrics (existing StatCards, re-labelled with their definitions).
        metrics = QHBoxLayout()
        metrics.setSpacing(14)
        self.latency_card = StatCard(sim.LATENCY_TITLE, sim.UNAVAILABLE, sim.NO_RUN_YET, "activity", compact=True)
        self.impact_card = StatCard(sim.PROGRESS_PAUSED_TITLE, sim.UNAVAILABLE, sim.NO_RUN_YET, "file", compact=True)
        self.peak_card = StatCard(sim.PEAK_TITLE, sim.UNAVAILABLE, sim.NO_RUN_YET, "shield", compact=True)
        for card in (self.latency_card, self.impact_card, self.peak_card):
            metrics.addWidget(card, 1)
        layout.addLayout(metrics)

        # Status message (fixed templates over recorded values).
        self.message = QFrame()
        self.message.setObjectName("labMessage")
        self.message.setProperty("tone", "info")
        message_layout = QHBoxLayout(self.message)
        message_layout.setContentsMargins(18, 12, 18, 12)
        message_layout.setSpacing(12)
        self.message_icon = Icon("info", 18, VIOLET, asset="info")
        message_layout.addWidget(self.message_icon, 0, Qt.AlignmentFlag.AlignTop)
        self.message_label = WrappingText("")     # recorded errors may hold long unbroken tokens
        self.message_label.setObjectName("labMessageText")
        self.message_label.setAccessibleName("Experiment status")
        message_layout.addWidget(self.message_label, 1)
        layout.addWidget(self.message)

        # Pause outcome (shown only after a pause attempt, failure or release).
        self.outcome, outcome_layout = _card(margins=(20, 14, 20, 14), spacing=8)
        outcome_layout.addWidget(_label("Pause outcome (recorded)", "sectionTitle", wrap=False))
        self.outcome_rows = KeyValueList()
        outcome_layout.addWidget(self.outcome_rows)
        self.outcome.hide()
        layout.addWidget(self.outcome)

        # Provenance and limitation footer.
        self.footer_label = _label(f"{sim.CONFIGURATION_NOTE} {sim.PROVENANCE}\n{sim.LIMITATION}", "muted")
        layout.addWidget(self.footer_label)
        layout.addStretch()

        for first, second in ((self.suspicious_button, self.benign_button),
                              (self.benign_button, self.compression_button),
                              (self.compression_button, self.pause_button),
                              (self.pause_button, self.resume_button),
                              (self.resume_button, self.stop_button)):
            QWidget.setTabOrder(first, second)
        self.apply(sim.LabView())

    # --- state ------------------------------------------------------------------------------------

    def apply(self, view: sim.LabView) -> None:
        """Render one recorded lab snapshot. Presentation only."""
        self.view = view
        state = sim.controls(view)
        for button in self.run_buttons.values():
            button.setEnabled(state.run)
        self.pause_button.setEnabled(state.pause)
        self.resume_button.setEnabled(state.release)
        self.stop_button.setEnabled(state.stop)
        descriptions = sim.control_descriptions(view)
        for button in self.run_buttons.values():
            button.setAccessibleDescription(descriptions["run"] or button.toolTip())
        self.pause_button.setAccessibleDescription(descriptions["pause"])
        self.resume_button.setAccessibleDescription(descriptions["release"])
        self.stop_button.setAccessibleDescription(descriptions["stop"])

        chip_text, chip_tone = sim.chip(view)
        self.status_pill.set_status(chip_text, chip_tone)
        self.title_label.setText(sim.title(view))
        rows = dict(sim.configuration_rows(view))
        for name, value in self.configuration_values.items():
            shown = name in rows
            value.setText(rows.get(name, ""))
            value.setAccessibleDescription(rows.get(name, ""))
            value.setVisible(shown)
            self.configuration_keys[name].setVisible(shown)
        unit, count, value, maximum = sim.progress(view)
        self.progress_label.setText(unit)
        self.progress_count.setText(count)
        self.progress.setMaximum(maximum)
        self.progress.setValue(value)
        self.progress.setAccessibleDescription(f"{unit} {count}")
        self.worker_label.setText(sim.worker_detail(view))
        folder = sim.run_folder(view)
        self.folder_rows.set_rows([("Run folder", folder)] if folder else [])
        self.folder_rows.setVisible(bool(folder))
        elapsed = sim.elapsed_text(view)
        self.elapsed_label.setText(elapsed)
        self.elapsed_label.setVisible(bool(elapsed))

        if sim.assessment_available(view):
            self.gauge.set_score(view.peak_score, sim.GAUGE_LEVEL)
        else:
            self.gauge.set_unavailable(sim.gauge_unavailable_text(view))
        peak = sim.peak_metric(view)
        self.gauge.setAccessibleDescription(f"{peak.value} {peak.suffix} · {peak.caption}".replace("  ", " "))
        for card, metric in ((self.latency_card, sim.latency_metric(view)), (self.impact_card, sim.paused_metric(view)),
                             (self.peak_card, peak)):
            card.set_value(metric.value, metric.caption)
            card.set_suffix(metric.suffix)

        text = sim.status_message(view)
        tone = sim.message_tone(view)
        if self.message_label.toPlainText() != text:
            self.message_label.setPlainText(text)
        self.message_label.setAccessibleDescription(text)
        self.message.setVisible(bool(text))
        if self.message.property("tone") != tone:
            self.message.setProperty("tone", tone)
            self.message.style().unpolish(self.message)
            self.message.style().polish(self.message)
            asset, colour = _MESSAGE_ICON[tone]
            self.message_icon.asset = asset
            self.message_icon.set_color(colour)
        outcome = sim.outcome_rows(view)
        self.outcome_rows.set_rows(outcome)
        self.outcome.setVisible(bool(outcome))
