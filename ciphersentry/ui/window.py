"""CipherSentry's native desktop dashboard and experiment controls."""
from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path, PureWindowsPath
import platform
import time

from PySide6.QtCore import QCoreApplication, QEvent, QItemSelectionModel, QPoint, Qt, QTimer
from PySide6.QtGui import QColor, QCloseEvent, QFont, QFontMetrics
from PySide6.QtWidgets import (
    QAbstractItemView, QCheckBox, QComboBox, QDialog, QDoubleSpinBox, QFileDialog, QFrame,
    QGridLayout, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMainWindow,
    QProgressBar, QPushButton, QScrollArea, QSizePolicy, QSpinBox, QSplitter,
    QStackedWidget, QTabWidget, QTableWidget, QTableWidgetItem, QTextEdit, QVBoxLayout, QWidget,
)

from ..controller import Controller
from ..engine import UNSCORED_LEVEL
from ..etw_sidecar import FILE_FOUND, FILE_NOT_CHECKED
from .assets import app_icon
from .explanations import (
    ASSESSED_LEVELS, AssessmentView, OverviewSnapshot, OverviewState, build_view, coverage_incomplete,
    SCORE_NOTE, assessment_source, files_observed_text, is_start_failure, policy_text, recorded_threshold,
    response_text,
)
from .history import (
    ALERT_PLACEHOLDER_BODY, ALERT_PLACEHOLDER_TITLE, ALERTS_PRIVACY_NOTE, COUNT_CAPTIONS, EVENT_PLACEHOLDER,
    EXPORT_NOTE, EXPORT_TOOLTIP, INVESTIGATION_NOTE, NO_ALERTS, NO_EVENTS_BODY, NO_EVENTS_TITLE, NO_MATCH_BODY,
    NO_MATCH_TITLE, PRIVACY_NOTE, RECORDED_DETAILS, REVIEW_NOTE, SCORE_CAPTION, SELECTED_PREFIX, SUPPLEMENTARY_NOTE,
    TECHNICAL_RECORD_NOTE, VIEW_EVIDENCE, AlertView, EventRecordView, display_path, display_text, format_time,
    search_text,
)
from .investigation import ALERT, ETW_LOOKUP_LIMIT, EVENT, TECHNICAL_ALERT_HEADING
from .investigation_page import InvestigationPage
from .learning_content import LINK_TARGETS
from .learning_page import LearningPage
from .navigation import (
    GROUPS, PAGE_BY_INDEX, PAGE_BY_KEY, PAGES, PLANNED_DESCRIPTION, PageSpec, accent_for,
    pages_in_stack_order, resolve_page_key,
)
from .theme import (
    ACCENTS, MINT, MUTED, RISK_HIGH, RISK_LOW, RISK_UNCERTAIN, SIDEBAR_WIDTH, toast_style,
)
from .widgets import (
    BrandMark, ChartLegend, EmptyState, EvidenceBar, Icon, KeyValueList, NavButton, RiskChart, RiskGauge,
    ShieldMark, SignalMeter, StatCard, StatusPill,
)


def label(text: str, name: str = "", wrap: bool = False) -> QLabel:
    result = QLabel(text)
    result.setTextFormat(Qt.TextFormat.PlainText)
    if name:
        result.setObjectName(name)
    result.setWordWrap(wrap)
    return result


def button(text: str, slot=None, variant: str = "secondary") -> QPushButton:
    result = QPushButton(text)
    result.setProperty("variant", variant)
    result.setCursor(Qt.CursorShape.PointingHandCursor)
    result.setMinimumHeight(38)
    if slot:
        result.clicked.connect(slot)
    return result


def panel() -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    frame.setProperty("card", True)
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(22, 20, 22, 20)
    layout.setSpacing(12)
    return frame, layout


def row(*widgets: QWidget, stretch: bool = False) -> QHBoxLayout:
    result = QHBoxLayout()
    result.setSpacing(12)
    for widget in widgets:
        result.addWidget(widget)
    if stretch:
        result.addStretch()
    return result


_NO_SAMPLE = object()   # chart sentinel: nothing to plot (distinct from a None gap sample)


class MainWindow(QMainWindow):
    # (title, subtitle) by stack index; kept for compatibility. Pages are
    # identified by the stable keys in navigation.PAGES.
    TITLES = [(page.title, page.subtitle) for page in pages_in_stack_order()]
    INDICATORS = [("frequency", "File modification frequency", 30),
                  ("entropy", "Entropy change", 35),
                  ("operations", "Repeated operations", 25),
                  ("spread", "Directory spread", 10),
                  ("context", "Process context", 0)]

    def __init__(self, controller: Controller):
        super().__init__()
        self.controller = controller
        self.setWindowTitle("CipherSentry — Behavioural Security")
        icon = app_icon()
        if not icon.isNull():
            self.setWindowIcon(icon)
        self.resize(1480, 980)
        self.setMinimumSize(1140, 760)
        self._events_dirty = True
        self._event_records: list[dict] = []
        self._table_snapshots: dict[QTableWidget, tuple] = {}
        self._tables_dirty = True
        self._filters_dirty = True
        self._alert_snapshot = None
        self._store_counts: dict[str, int] = {}
        self._event_detail_id = None
        self._alert_detail_key = None
        self._last_chart_sample = 0.0
        self._last_chart_score = _NO_SAMPLE
        # Overview display memory only (M7-B.2): never persisted or sent to the controller.
        self._current_assessment = None
        self._chart_session = None
        self._chart_segment = None
        self._segment_had_assessment = False
        self._start_failure: str | None = None
        self._start_failure_folder = None
        self.overview_view = None
        self._build()
        controller.changed.connect(self.refresh)
        controller.event_received.connect(self.on_event)
        controller.assessment_changed.connect(self.on_assessment)
        controller.lab_changed.connect(self.refresh_lab)
        controller.etw_candidate_recorded.connect(self.refresh_etw_readiness)
        controller.message.connect(self.show_message)
        controller.error.connect(self._on_controller_error)
        self.refresh_timer = QTimer(self)
        self.refresh_timer.timeout.connect(self.refresh_tables)
        self.refresh_timer.start(300)
        self.refresh()
        self.refresh_lab()
        self.refresh_tables()
        self.on_assessment(None)

    def _build(self) -> None:
        root = QWidget()
        self.setCentralWidget(root)
        outer = QHBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(SIDEBAR_WIDTH)
        self.sidebar = sidebar
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(14, 22, 14, 18)
        side.setSpacing(4)
        self.brand_mark = BrandMark(40)
        brand_text = QVBoxLayout()
        brand_text.setSpacing(0)
        brand_text.addWidget(label("CipherSentry", "brand"))
        brand_text.addWidget(label("FYP research prototype", "brandSubtitle"))
        brand = QHBoxLayout()
        brand.setContentsMargins(6, 0, 0, 0)
        brand.setSpacing(10)
        brand.addWidget(self.brand_mark)
        brand.addLayout(brand_text)
        brand.addStretch()
        side.addLayout(brand)
        side.addSpacing(14)
        # Sidebar in the approved visual order; pages are addressed by stable key.
        self.nav_by_key: dict[str, NavButton] = {}
        for position, group in enumerate(GROUPS):
            if position:
                side.addSpacing(10)
            side.addWidget(label(group.label, "navGroup"))
            side.addSpacing(2)
            for spec in (page for page in PAGES if page.group == group.key):
                description = "" if spec.implemented else f"{PLANNED_DESCRIPTION} ({spec.planned_stage})"
                nav = NavButton(spec.label, spec.icon, spec.fallback_icon, accent_for(spec), description)
                nav.clicked.connect(lambda checked=False, key=spec.key: self.navigate(key))
                side.addWidget(nav)
                self.nav_by_key[spec.key] = nav
        # Compatibility view: nav_buttons[i] is the button for stack index i
        # (0 overview, 1 file_activity, 2 simulation, 3 settings, 4 alerts, ...).
        self.nav_buttons = [self.nav_by_key[spec.key] for spec in pages_in_stack_order()]
        side.addStretch()
        endpoint, endpoint_layout = panel()
        endpoint_layout.setContentsMargins(14, 12, 14, 12)
        endpoint_layout.setSpacing(4)
        endpoint_layout.addLayout(row(Icon("shield", 18, MINT, asset="shield"), label("Local endpoint", "bodyStrong"),
                                      stretch=True))
        endpoint_layout.addWidget(label(f"{platform.system()} · User-mode", "muted"))
        endpoint_layout.addWidget(label("Research environment", "muted"))
        side.addWidget(endpoint)
        side.addSpacing(12)
        side.addWidget(label("FYP  /  v0.1.0", "versionLabel"))
        outer.addWidget(sidebar)

        main = QWidget()
        main_layout = QVBoxLayout(main)
        main_layout.setContentsMargins(30, 25, 30, 18)
        main_layout.setSpacing(16)
        self.breadcrumb = label("", "breadcrumb")
        breadcrumb = row(self.breadcrumb)
        breadcrumb.addStretch()
        self.status_badge = label("●  Folder monitor idle", "statusBadge")
        breadcrumb.addWidget(self.status_badge)
        main_layout.addLayout(breadcrumb)
        heading = QHBoxLayout()
        heading_text = QVBoxLayout()
        heading_text.setSpacing(5)
        self.page_title = label("", "title")
        self.page_subtitle = label("", "subtitle")
        heading_text.addWidget(self.page_title)
        heading_text.addWidget(self.page_subtitle)
        heading.addLayout(heading_text)
        heading.addStretch()
        heading.addWidget(button("Export evidence", self.export_evidence))
        main_layout.addLayout(heading)
        self.toast = label("", "toast", wrap=True)
        self.toast.hide()
        main_layout.addWidget(self.toast)

        self.stack = QStackedWidget()
        builders = {"overview": self._overview, "file_activity": self._events_page,
                    "simulation": self._lab_page, "settings": self._settings_page,
                    "alerts": self._alerts_page, "investigation": self._investigation_page,
                    "learning": self._learning_page}
        self.planned_pages: dict[str, EmptyState] = {}
        # Historical insertion order is preserved (see navigation.py).
        for spec in pages_in_stack_order():
            content = builders[spec.key]() if spec.implemented else self._planned_page(spec)
            scroll = QScrollArea()
            scroll.setWidgetResizable(True)
            scroll.setFrameShape(QFrame.Shape.NoFrame)
            scroll.setWidget(content)
            if self.stack.addWidget(scroll) != spec.stack_index:
                raise RuntimeError(f"Page {spec.key!r} must be at stack index {spec.stack_index}")
        main_layout.addWidget(self.stack, 1)
        footer = row(label("LOCAL EVIDENCE  /  TRANSPARENT DECISIONS", "footerLabel"))
        footer.addStretch()
        self.resource_label = label("", "muted")
        footer.addWidget(self.resource_label)
        main_layout.addLayout(footer)
        outer.addWidget(main, 1)
        self._show_page(PAGE_BY_KEY["overview"])

    def _planned_page(self, spec: PageSpec) -> QWidget:
        """Honest placeholder for a destination planned in a later M7 stage:
        explanatory text only, no data, scores, progress or functional controls."""
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        actions = []
        if spec.key == "investigation":
            # Navigation only: these open existing pages and change nothing else.
            actions = [button("Open File Activity", lambda: self.navigate("file_activity")),
                       button("Open Security Alerts", lambda: self.navigate("alerts"))]
        state = EmptyState(f"{spec.label} is not yet implemented", spec.planned_body,
                           icon=spec.icon, icon_color=ACCENTS[accent_for(spec)],
                           pill=StatusPill(f"PLANNED · {spec.planned_stage}", "planned"), actions=actions)
        self.planned_pages[spec.key] = state
        layout.addWidget(state)
        layout.addStretch()
        return page

    def _investigation_page(self) -> QWidget:
        """M7-C.1: read-only workspace for one pinned stored record (presentation only)."""
        self.investigation_page = InvestigationPage()
        self.investigation_page.navigate_requested.connect(self.navigate)
        self.investigation_page.original_requested.connect(self.show_investigation_original)
        return self.investigation_page

    def _learning_page(self) -> QWidget:
        """M7-C.2: static lessons and a session-only knowledge check (presentation only)."""
        self.learning_page = LearningPage()
        self.learning_page.navigate_requested.connect(self._navigate_from_learning)
        return self.learning_page

    def _navigate_from_learning(self, key: str) -> None:
        """Learning links open an allowlisted existing page and nothing else."""
        if isinstance(key, str) and key in LINK_TARGETS:
            self.navigate(key)

    def open_investigation(self, kind: str, record: dict) -> None:
        """Pin a copy of one stored record in Investigation and show the page. Events also use the
        existing bounded ETW audit lookup (latest 100, exact folder-event ID only). Navigation
        only: no controller action, acknowledgement or change to any record."""
        if kind not in (EVENT, ALERT) or not isinstance(record, dict):
            return
        pinned = json.loads(json.dumps(record, default=str))
        candidates = self.controller.store.recent_etw_candidates(ETW_LOOKUP_LIMIT) if kind == EVENT else None
        self.investigation_page.show_record(kind, pinned, candidates)
        self.navigate("investigation")

    def open_selected_event_investigation(self) -> None:
        """UXR-4: only the record that is both highlighted and displayed is opened."""
        record = self._selected_event_record()
        if record is None or record["id"] != self._event_detail_id:
            self._show_selected_event()
            return
        self.open_investigation(EVENT, record)

    def open_selected_alert_investigation(self) -> None:
        """UXR-4: only the alert that is both highlighted and displayed is opened; never acknowledged."""
        row = self._selected_row(self.alerts_table)
        record = self.alerts_table.item(row, 0).data(Qt.ItemDataRole.UserRole) if row is not None else None
        if record is None or self._alert_detail_key != (record["id"], record["status"]):
            self.show_selected_alert()
            return
        self.open_investigation(ALERT, record)

    def show_investigation_original(self) -> None:
        page = self.investigation_page
        if page.record is None:
            return
        if page.kind == EVENT:
            self.show_record_details(page.record)
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("Original alert record")
        dialog.resize(760, 600)
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.addWidget(label(f"{TECHNICAL_ALERT_HEADING} · {page.view.identity}", "sectionTitle"))
        layout.addWidget(label(TECHNICAL_RECORD_NOTE, "privacyNote", True))
        details = QTextEdit()
        details.setReadOnly(True)
        details.setPlainText(json.dumps(page.record, indent=2, ensure_ascii=False, default=str))
        layout.addWidget(details)
        layout.addWidget(button("Close", dialog.accept, "primary"))
        dialog.exec()

    def _overview(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(18)

        # Primary panel: monitoring state, folder and the only monitoring controls.
        hero, hero_layout = panel()
        hero.setObjectName("heroPanel")
        hero_top = QHBoxLayout()
        hero_top.setSpacing(20)
        shield_column = QWidget()
        shield_column.setFixedWidth(58)
        shield_layout = QVBoxLayout(shield_column)
        shield_layout.setContentsMargins(0, 0, 0, 0)
        shield_layout.addWidget(ShieldMark(58))
        shield_layout.addStretch()
        hero_top.addWidget(shield_column)
        copy = QVBoxLayout()
        copy.setSpacing(6)
        self.overview_pill = StatusPill("IDLE", "neutral")
        copy.addWidget(self.overview_pill, 0, Qt.AlignmentFlag.AlignLeft)
        self.hero_title = label("Choose a folder to begin", "heroTitle", True)
        self.hero_subtitle = label("", "subtitle", True)
        copy.addWidget(self.hero_title)
        copy.addWidget(self.hero_subtitle)
        self.folder_label = label("No folder selected", "muted")
        self.folder_label.setWordWrap(True)
        copy.addWidget(self.folder_label)
        hero_top.addLayout(copy, 1)
        controls = QVBoxLayout()
        self.choose_button = button("Choose folder", self.choose_folder)
        self.monitor_button = button("Start monitoring", self.toggle_monitor, "primary")
        # Navigation only: opens File Activity, where the recorded error is listed. It never restarts monitoring.
        self.review_error_button = button("Review error  →", lambda: self.navigate("file_activity"), "danger")
        for control in (self.choose_button, self.monitor_button, self.review_error_button):
            control.setFixedWidth(185)
            controls.addWidget(control)
        self.review_error_button.hide()
        controls.addStretch()
        hero_top.addLayout(controls)
        hero_layout.addLayout(hero_top)
        self.collector_health_label = label("Folder collector: path notifications only · writer PID unavailable", "muted", True)
        hero_layout.addWidget(self.collector_health_label)
        layout.addWidget(hero)

        stats = QHBoxLayout()
        stats.setSpacing(14)
        self.risk_card = StatCard("CURRENT RISK", "—", "No assessment", "shield")
        self.risk_card.setToolTip(SCORE_NOTE)
        self.files_card = StatCard("UNIQUE PATHS OBSERVED", "0", "Since application start", "file")
        self.alerts_card = StatCard("OPEN ALERTS", "0", "Stored alert history", "activity")
        self.response_card = StatCard("RESPONSE MODE", "Alert-only", "No automatic process action", "pause")
        for card in [self.risk_card, self.files_card, self.alerts_card, self.response_card]:
            stats.addWidget(card, 1)
        layout.addLayout(stats)
        self.alert_summary = label("0 suspicious event assessments stored · 0 evidence records stored locally", "bodyStrong")
        summary = row(self.alert_summary)
        summary.addStretch()
        summary.addWidget(button("Review security alerts  →", lambda: self.navigate("alerts"), "ghost"))
        layout.addLayout(summary)
        self.policy_label = label("", "muted", True)
        layout.addWidget(self.policy_label)

        analysis = QHBoxLayout()
        analysis.setSpacing(18)
        trend, trend_layout = panel()
        trend_title = row(label("Behavioural risk trend", "sectionTitle"))
        trend_title.addStretch()
        self.window_badge = label("ROLLING 10s WINDOW", "eyebrow")
        trend_title.addWidget(self.window_badge)
        trend_layout.addLayout(trend_title)
        self.chart_subtitle = label("60-second history · 10-second evidence window", "muted")
        trend_layout.addWidget(self.chart_subtitle)
        self.chart = RiskChart()
        self.chart.setMinimumHeight(220)
        trend_layout.addWidget(self.chart, 1)
        self.chart_legend = ChartLegend()
        trend_layout.addWidget(self.chart_legend)
        self.trend_note = label("Start monitoring or run a lab scenario to collect evidence.", "muted", True)
        trend_layout.addWidget(self.trend_note)
        analysis.addWidget(trend, 6)

        evidence, evidence_layout = panel()
        evidence_layout.addWidget(label("Why this score?", "sectionTitle"))
        self.assessment_source = label("No active assessment", "muted", True)
        evidence_layout.addWidget(self.assessment_source)
        self.signal_meters = {}
        for key, name, maximum in self.INDICATORS:
            meter = SignalMeter(name)
            meter.set_signal(0, maximum, "Waiting for observed events")
            meter.detail_requested.connect(self._show_meter_detail)
            self.signal_meters[name] = (meter, maximum)
            evidence_layout.addWidget(meter)
        # Keyboard access to the same measured evidence the hover tooltip shows (R2).
        self.meter_detail_label = label(self.METER_DETAIL_HINT, "meterDetail", True)
        self.meter_detail_label.setAccessibleName("Indicator details")
        self.meter_detail_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        evidence_layout.addWidget(self.meter_detail_label)
        evidence_layout.addWidget(label("Experimental weights · hover or press Tab on an indicator for measured evidence",
                                        "muted", True))
        analysis.addWidget(evidence, 5)
        layout.addLayout(analysis)

        # Deterministic explanation (ui/explanations.py): text only, no actions.
        explain, explain_layout = panel()
        explain_head = row(label("Understanding this assessment", "sectionTitle"))
        explain_head.addStretch()
        explain_head.addWidget(button("View evidence  →", lambda: self.navigate("file_activity"), "ghost"))
        explain_layout.addLayout(explain_head)
        self.explanation_labels: dict[str, QLabel] = {}
        self.explanation_titles: dict[str, QLabel] = {}
        for key, title in (("observed", "What was observed"), ("assessment", "Risk assessment"),
                           ("monitoring", "Monitoring status"), ("response", "Response status"),
                           ("missing", "Missing or unavailable information")):
            heading = label(title, "bodyStrong")
            text = label("", "muted", True)
            text.setAccessibleName(title)
            text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            explain_layout.addWidget(heading)
            explain_layout.addWidget(text)
            self.explanation_titles[key] = heading
            self.explanation_labels[key] = text
        self.missing_evidence_label = self.explanation_labels["missing"]
        self.response_reason_label = self.explanation_labels["response"]
        explain_layout.addWidget(label("Score ≠ infection probability · experimental, unvalidated weights", "eyebrow"))
        layout.addWidget(explain)

        context, context_layout = panel()
        context_layout.addWidget(label("Attribution and collectors", "sectionTitle"))
        self.process_context_label = label("No attributed process. Folder monitoring cannot identify the writer.", "muted", True)
        self.process_context_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        context_layout.addWidget(self.process_context_label)
        context_layout.addWidget(label("ETW collector · experimental", "bodyStrong"))
        self.etw_readiness_label = label("", "muted", True)
        self.etw_readiness_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        context_layout.addWidget(self.etw_readiness_label)
        layout.addWidget(context)

        activity, activity_layout = panel()
        activity_head = row(label("Recent stored activity", "sectionTitle"))
        activity_head.addStretch()
        activity_head.addWidget(button("View all  →", lambda: self.navigate("file_activity"), "ghost"))
        activity_layout.addLayout(activity_head)
        activity_layout.addWidget(label("Historical records from local evidence storage; not a current assessment.", "muted", True))
        self.overview_table = self._event_table(compact=True)
        activity_layout.addWidget(self.overview_table)
        self.empty_activity = label("Your event timeline will appear here. Try a controlled scenario in the Simulation lab.", "muted", True)
        activity_layout.addWidget(self.empty_activity)
        layout.addWidget(activity)

        lab_banner = QHBoxLayout()
        lab_banner.addWidget(Icon("flask", 22, MINT))
        lab_banner.addWidget(label("See the decision in action", "bodyStrong"))
        lab_banner.addWidget(label("Disposable files. Alert-only by default.", "muted"))
        lab_banner.addStretch()
        lab_banner.addWidget(button("Open simulation lab  →", lambda: self.navigate("simulation"), "ghost"))
        layout.addLayout(lab_banner)
        layout.addStretch()
        return page

    def _event_table(self, compact=False) -> QTableWidget:
        table = QTableWidget(0, 5)
        table.setHorizontalHeaderLabels(["TIME", "PROCESS / SOURCE", "FILE", "OPERATION", "RISK"])
        table.setAccessibleName("Recent activity records" if compact else "Activity records")
        table.verticalHeader().setVisible(False)
        table.setShowGrid(False)
        table.setAlternatingRowColors(False)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        # ResizeToContents scans rows after each item replacement, even while
        # painting is disabled. Give short columns stable, user-adjustable widths.
        table.setWordWrap(False)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        # M7-B.3 (L-B2-7): short columns must fit their header label as well as their
        # cells. Fonts as styled by the theme: cells 12px, header sections 10px
        # semibold, each with 9px horizontal padding; measure with the polished theme
        # font family, not the platform default.
        table.ensurePolished()
        body_font = QFont(table.font())
        body_font.setPixelSize(12)
        header_font = QFont(table.font())
        header_font.setPixelSize(10)
        header_font.setWeight(QFont.Weight.DemiBold)
        metrics, header_metrics = QFontMetrics(body_font), QFontMetrics(header_font)
        labels = ["TIME", "PROCESS / SOURCE", "FILE", "OPERATION", "RISK"]
        for column, sample in [(0, "00:00:00"), (1, "Unattributed activity"),
                               (3, "Modified"), (4, "100  Uncertain")]:
            width = max(metrics.horizontalAdvance(sample), header_metrics.horizontalAdvance(labels[column]))
            table.setColumnWidth(column, width + 2 * 9 + 10)
        table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        table.verticalHeader().setDefaultSectionSize(38)
        table.setMinimumHeight(175 if compact else 390)
        if compact:
            table.setMaximumHeight(190)
        table.cellDoubleClicked.connect(lambda r, c, t=table: self.show_event_details(t, r))
        return table

    def _events_page(self) -> QWidget:
        # Re-fits the stacked evidence panel once the event loop has applied new widths (UX7).
        self._detail_fit_timer = QTimer(self)
        self._detail_fit_timer.setSingleShot(True)
        self._detail_fit_timer.setInterval(0)
        self._detail_fit_timer.timeout.connect(self._fit_event_detail)
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(18)
        # M7-B.3: counts state their scope (whole history or the bounded latest 500).
        cards = QHBoxLayout()
        cards.setSpacing(14)
        self.activity_stored_card = StatCard("Stored events", "0", COUNT_CAPTIONS["stored_events"], "file",
                                             asset="file_activity", compact=True)
        self.activity_suspicious_card = StatCard("Suspicious assessments", "0", COUNT_CAPTIONS["suspicious"],
                                                 "activity", asset="warning", compact=True)
        self.activity_unscored_card = StatCard("Unscored", "0", COUNT_CAPTIONS["unscored"], "activity", asset="info",
                                               compact=True)
        for card_widget in (self.activity_stored_card, self.activity_suspicious_card, self.activity_unscored_card):
            cards.addWidget(card_widget, 1)
        layout.addLayout(cards)
        filters = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search file paths, processes, or operations…")
        self.search.setMinimumHeight(40)
        self.search.textChanged.connect(self.mark_tables_dirty)
        self.risk_filter = QComboBox()
        self.risk_filter.addItems(["All risk levels", "High", "Uncertain", "Low", "Unscored (late)", "Elevated (legacy)"])
        self.risk_filter.currentTextChanged.connect(self.mark_tables_dirty)
        filters.addWidget(self.search, 1)
        filters.addWidget(self.risk_filter)
        # UX3: same export as the shell's "Export evidence"; the note sits beside the button it qualifies.
        self.activity_export_button = button("Export JSON / CSV", self.export_evidence)
        self.activity_export_button.setToolTip(EXPORT_TOOLTIP)
        self.activity_export_button.setAccessibleDescription(EXPORT_TOOLTIP)
        filters.addWidget(self.activity_export_button)
        filters_block = QVBoxLayout()
        filters_block.setSpacing(6)
        filters_block.addLayout(filters)
        filters_block.addWidget(label(EXPORT_NOTE, "privacyNote", True))
        layout.addLayout(filters_block)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)
        splitter.setHandleWidth(14)
        card, inner = panel()
        self.event_count_label = label("Activity records", "sectionTitle")
        # UX4: in the stacked layout only, show what is selected and an explicit way to reach it.
        self.selected_strip = label("", "selectedStrip")
        self.selected_strip.setAccessibleName("Selected record")
        self.view_evidence_button = button(VIEW_EVIDENCE, self.view_selected_evidence)
        self.view_evidence_button.setAccessibleName("View selected evidence")
        self.view_evidence_button.setAccessibleDescription("Scrolls to the selected record's stored evidence below.")
        self.selected_strip.hide()
        self.view_evidence_button.hide()
        header = row(self.event_count_label)
        header.addStretch()
        header.addWidget(self.selected_strip)
        header.addWidget(self.view_evidence_button)
        inner.addLayout(header)
        inner.addWidget(label("Latest 500 stored events · display limit · select a row for its stored evidence; "
                              "double-click or press Enter for the full technical record", "muted", True))
        self.events_table = self._event_table()
        self.events_table.setMinimumWidth(460)
        # UX8: Tab/Shift+Tab leave the table (Qt's default moved between cells and never left it);
        # arrow keys still move between rows and cells, Enter still opens the technical record.
        self.events_table.setTabKeyNavigation(False)
        self.events_table.itemSelectionChanged.connect(self._show_selected_event)
        self.events_table.installEventFilter(self)
        inner.addWidget(self.events_table, 1)
        self.clear_filters_button = button("Clear filters", self.clear_event_filters)
        self.events_empty = EmptyState(NO_MATCH_TITLE, NO_MATCH_BODY, icon="file_activity",
                                       actions=[self.clear_filters_button])
        self.events_empty.setMinimumHeight(390)
        self.events_empty.layout().addStretch()   # keep the text and Clear filters at the top
        self.events_empty.hide()
        inner.addWidget(self.events_empty, 1)
        splitter.addWidget(card)
        splitter.addWidget(self._event_detail_panel())
        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 1)
        self.activity_splitter = splitter
        layout.addWidget(splitter, 1)
        actions, actions_layout = panel()
        actions_layout.addWidget(label("Response audit", "sectionTitle"))
        self.actions_label = label("No response actions recorded.", "muted", True)
        self.actions_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        actions_layout.addWidget(self.actions_label)
        layout.addWidget(actions)

        # Stage 5.5H.1: unverified ETW candidate evidence viewer
        etw_panel, etw_layout = panel()
        self.etw_count_label = label("ETW candidate evidence · 0 records", "sectionTitle")
        etw_layout.addWidget(self.etw_count_label)
        etw_layout.addWidget(label(
            "Read-only correlation audit. Reported PIDs are UNVERIFIED, including cases with one "
            "candidate. System PID 4 is not assigned as the originating writer. "
            "This evidence does not increase risk scores or permit containment.", "muted", True))
        self.etw_candidate_table = QTableWidget(0, 5)
        self.etw_candidate_table.setHorizontalHeaderLabels([
            "TIME", "FILE", "FOLDER EVENT", "REPORTED PIDs", "CANDIDATE STATUS"])
        self.etw_candidate_table.verticalHeader().setVisible(False)
        self.etw_candidate_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.etw_candidate_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.etw_candidate_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents)
        self.etw_candidate_table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch)
        self.etw_candidate_table.setMinimumHeight(210)
        etw_layout.addWidget(self.etw_candidate_table)
        layout.addWidget(etw_panel)
        # UX8: keyboard order follows the reading order of the refined layout.
        for first, second in ((self.search, self.risk_filter), (self.risk_filter, self.activity_export_button),
                              (self.activity_export_button, self.events_table),
                              (self.events_table, self.view_evidence_button),
                              (self.view_evidence_button, self.technical_record_button),
                              (self.technical_record_button, self.event_investigation_button)):
            QWidget.setTabOrder(first, second)
        return page

    def _event_detail_panel(self) -> QWidget:
        """Read-only side panel for the selected stored record (M7-B.3)."""
        card, inner = panel()
        card.setMinimumWidth(300)
        card.setAccessibleName("Selected evidence")
        # UX6: the established technical-record action sits in the panel header, outside the
        # scrolling body, so it is visible whenever a record is selected.
        self.technical_record_button = button("Open technical record", self.open_selected_technical_record)
        self.technical_record_button.setAccessibleDescription(
            "Opens the original stored record, shown as recorded with full paths.")
        self.technical_record_button.hide()
        heading = row(label("Selected evidence", "sectionTitle"))
        heading.addStretch()
        heading.addWidget(self.technical_record_button)
        inner.addLayout(heading)
        # M7-C.1: opens the selected stored record (by ID) in Investigation; navigation only.
        self.event_investigation_button = button("Open in Investigation", self.open_selected_event_investigation)
        self.event_investigation_button.setAccessibleDescription(
            "Opens the selected stored record in the read-only Investigation workspace.")
        self.event_investigation_button.hide()
        inner.addLayout(row(self.event_investigation_button, stretch=True))
        self.event_detail_placeholder = label(EVENT_PLACEHOLDER, "muted", True)
        inner.addWidget(self.event_detail_placeholder)
        body = QWidget()
        body_layout = QVBoxLayout(body)
        body_layout.setContentsMargins(0, 0, 6, 0)
        body_layout.setSpacing(10)
        self.event_detail_title = label("", "detailTitle", True)
        self.event_detail_title.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        # A long file name must not widen the panel; the full path row below wraps.
        self.event_detail_title.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.event_detail_pill = StatusPill("", "neutral")
        self.event_detail_happened = label("", "detailBody", True)
        # UX3: summary first (path, operation, source, writer), then what is missing, then the
        # remaining recorded measurements. Every stored row is still shown, in recorded order.
        self.event_detail_rows = KeyValueList()
        self.event_detail_rows.setAccessibleName("Key facts")
        self.event_detail_more = KeyValueList()
        self.event_detail_more.setAccessibleName(RECORDED_DETAILS)
        self.event_detail_missing = label("", "detailBody", True)
        self.event_detail_response = KeyValueList()
        self.event_detail_supplementary = KeyValueList()
        body_layout.addWidget(self.event_detail_title)
        body_layout.addLayout(row(self.event_detail_pill, stretch=True))
        body_layout.addWidget(label("What happened?", "detailHeading"))
        body_layout.addWidget(self.event_detail_happened)
        body_layout.addWidget(self.event_detail_rows)
        body_layout.addWidget(label("Missing evidence", "missingHeading"))
        body_layout.addWidget(self.event_detail_missing)
        body_layout.addWidget(label(RECORDED_DETAILS, "detailHeading"))
        body_layout.addWidget(self.event_detail_more)
        body_layout.addWidget(label("Recorded response", "detailHeading"))
        body_layout.addWidget(self.event_detail_response)
        body_layout.addWidget(label("Supplementary evidence", "detailHeading"))
        body_layout.addWidget(self.event_detail_supplementary)
        body_layout.addWidget(label(SUPPLEMENTARY_NOTE, "privacyNote", True))
        body_layout.addWidget(label(INVESTIGATION_NOTE, "privacyNote", True))
        body_layout.addStretch()
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setWidget(body)
        scroll.hide()
        self.event_detail_scroll = scroll
        self.event_detail_body = body
        inner.addWidget(scroll, 1)
        inner.addStretch()
        inner.addWidget(label(PRIVACY_NOTE, "privacyNote", True))
        self.event_detail_card = card
        return card

    # Below this window width the evidence panel sits under the activity table, so the
    # five columns keep readable widths (minimum supported size 1140 x 760).
    ACTIVITY_SIDE_BY_SIDE_WIDTH = 1300

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self._arrange_activity()

    # Stacked layout only: the table needs less reserved height, because the evidence follows it.
    ACTIVITY_TABLE_MIN = {True: 390, False: 300}

    def _arrange_activity(self) -> None:
        splitter = getattr(self, "activity_splitter", None)
        if splitter is None:
            return
        side_by_side = self.width() >= self.ACTIVITY_SIDE_BY_SIDE_WIDTH
        wanted = Qt.Orientation.Horizontal if side_by_side else Qt.Orientation.Vertical
        if splitter.orientation() != wanted:
            splitter.setOrientation(wanted)
            self.events_table.setMinimumHeight(self.ACTIVITY_TABLE_MIN[side_by_side])
            self.events_empty.setMinimumHeight(self.ACTIVITY_TABLE_MIN[side_by_side])
            self._update_selection_strip()
        self._detail_fit_timer.start()

    def _activity_stacked(self) -> bool:
        return self.activity_splitter.orientation() == Qt.Orientation.Vertical

    def _update_selection_strip(self) -> None:
        """UX4: a visible summary of the selection and an explicit "View selected evidence"
        control, in the stacked layout only. Selecting a row never scrolls the page."""
        record_shown = self._event_detail_id is not None and self.event_detail_scroll.isVisibleTo(self)
        visible = record_shown and self._activity_stacked()
        if visible:
            text = (f"{SELECTED_PREFIX} {self.event_detail_title.text()}  ·  "
                    f"{self.event_detail_pill.text_label.text()}")
            self.selected_strip.setText(self.selected_strip.fontMetrics().elidedText(
                text, Qt.TextElideMode.ElideMiddle, 420))
            self.selected_strip.setToolTip(text)
            self.selected_strip.setAccessibleDescription(text)
        self.selected_strip.setVisible(visible)
        self.view_evidence_button.setVisible(visible)

    def view_selected_evidence(self) -> None:
        """Scroll the page to the selected evidence, only on this explicit request, and move
        keyboard focus to its first action."""
        if self._selected_event_record() is None:
            return
        area = self.stack.currentWidget()
        if isinstance(area, QScrollArea) and area.widget() is not None:
            self._fit_event_detail()
            top = self.event_detail_card.mapTo(area.widget(), QPoint(0, 0)).y()
            area.verticalScrollBar().setValue(max(0, top - 8))
        self.technical_record_button.setFocus(Qt.FocusReason.OtherFocusReason)

    def _fit_event_detail(self) -> None:
        """UX7: stacked, the evidence panel grows to its content so only the page scrolls;
        side by side, it keeps its own scroll area beside the table."""
        scroll = self.event_detail_scroll
        if not self._activity_stacked() or not scroll.isVisibleTo(self):
            scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
            scroll.setMinimumHeight(0)
            scroll.setMaximumHeight(16777215)
            return
        body = self.event_detail_body
        width = scroll.viewport().width()
        height = body.heightForWidth(width) if body.hasHeightForWidth() else -1
        height = max(height, body.minimumSizeHint().height())
        scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        if scroll.height() != height or scroll.minimumHeight() != height:
            scroll.setFixedHeight(height)

    @staticmethod
    def _selected_row(table: QTableWidget) -> int | None:
        """UXR-4: the one row the user sees highlighted, or None when no row or more than one row
        is selected. Assistive-technology selection (Qt's accessibility selection interface, used by
        Windows UI Automation) changes the selection without moving Qt's current cell, so the
        highlighted row, never the current cell, decides which record is shown and acted on."""
        model = table.selectionModel()
        if model is None:
            return None
        rows = {index.row() for index in model.selectedIndexes()}
        if len(rows) != 1:
            return None
        row = rows.pop()
        return row if table.item(row, 0) is not None else None

    @staticmethod
    def _follow_selected_row(table: QTableWidget, row: int | None) -> None:
        """UXR-4: keep Qt's current cell on the highlighted row (selection unchanged), so keyboard
        navigation continues from the record the user sees."""
        if row is not None and table.currentRow() != row:
            index = table.model().index(row, max(table.currentColumn(), 0))
            table.selectionModel().setCurrentIndex(index, QItemSelectionModel.SelectionFlag.NoUpdate)

    def _selected_event_record(self) -> dict | None:
        row = self._selected_row(self.events_table)
        return self.events_table.item(row, 0).data(Qt.ItemDataRole.UserRole) if row is not None else None

    def _show_selected_event(self) -> None:
        """Show the selected record's stored evidence; no selection shows the placeholder only."""
        self._follow_selected_row(self.events_table, self._selected_row(self.events_table))
        record = self._selected_event_record()
        if record is None:
            self._event_detail_id = None
            self.event_detail_scroll.hide()
            self.technical_record_button.hide()
            self.event_investigation_button.hide()
            self.event_detail_placeholder.show()
            self._update_selection_strip()
            self._detail_fit_timer.start()
            return
        if self._event_detail_id == record["id"] and self.event_detail_scroll.isVisibleTo(self):
            return
        view = EventRecordView.from_record(record)
        self._event_detail_id = record["id"]
        self.event_detail_title.setText(view.filename)
        self.event_detail_title.setToolTip(view.path)
        self.event_detail_pill.set_status(view.pill, view.tone)
        self.event_detail_happened.setText(view.what_happened)
        self.event_detail_rows.set_rows(view.summary_rows)
        self.event_detail_missing.setText("\n".join(f"• {item}" for item in view.missing))
        self.event_detail_more.set_rows(view.detail_rows)
        self.event_detail_response.set_rows(view.response)
        self.event_detail_supplementary.set_rows(view.supplementary)
        self.event_detail_placeholder.hide()
        self.event_detail_scroll.show()
        self.technical_record_button.show()
        self.event_investigation_button.show()
        self._update_selection_strip()
        self._fit_event_detail()
        self._detail_fit_timer.start()     # once more after the new rows have their final widths

    def open_selected_technical_record(self) -> None:
        row = self._selected_row(self.events_table)                 # UXR-4: the highlighted record
        if row is not None:
            self.show_event_details(self.events_table, row)

    def clear_event_filters(self) -> None:
        self.search.clear()
        self.risk_filter.setCurrentIndex(0)
        self.mark_tables_dirty()
        self.refresh_tables()

    def eventFilter(self, watched, event) -> bool:
        # Enter / Return on the activity table opens the selected technical record.
        if (watched is getattr(self, "events_table", None) and event.type() == QEvent.Type.KeyPress
                and event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter)
                and self._selected_event_record() is not None):
            self.open_selected_technical_record()
            return True
        return super().eventFilter(watched, event)

    def _lab_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(18)
        introduction, intro = panel()
        intro.addLayout(row(Icon("flask", 26, MINT), label("A safe place to test your hypothesis.", "heroTitle")))
        intro.addWidget(label("Each run creates 60 disposable fixtures in a new lab folder. Compare a high-entropy modification burst with ordinary bulk edits or legitimate ZIP creation, then inspect the evidence behind each decision.", "subtitle", True))
        intro.addWidget(label("Only CipherSentry's verified child worker can be paused. Existing user files are never used as simulation targets.", "muted", True))
        self.lab_mode_label = label("Alert-only mode · simulations run without automatic process actions.", "bodyStrong", True)
        intro.addWidget(self.lab_mode_label)
        layout.addWidget(introduction)
        scenarios = QHBoxLayout()
        scenarios.setSpacing(18)
        suspicious, suspicious_layout = panel()
        suspicious_layout.addWidget(label("01  /  SUSPICIOUS WORKLOAD", "eyebrow"))
        suspicious_layout.addWidget(label("Rapid modification burst", "sectionTitle"))
        suspicious_layout.addWidget(label("Generated files are rewritten with deterministic high-entropy bytes and renamed across four directories. This exercises multiple signals without malware or encryption.", "muted", True))
        self.suspicious_button = button("Run suspicious scenario  →", lambda: self.controller.start_lab("suspicious"), "primary")
        suspicious_layout.addWidget(self.suspicious_button)
        scenarios.addWidget(suspicious, 1)
        benign, benign_layout = panel()
        benign_layout.addWidget(label("02  /  BENIGN WORKLOAD", "eyebrow"))
        benign_layout.addWidget(label("Ordinary bulk text edits", "sectionTitle"))
        benign_layout.addWidget(label("Generated text files are updated rapidly across the same directories. High I/O alone should remain below the default containment threshold.", "muted", True))
        self.benign_button = button("Run benign scenario  →", lambda: self.controller.start_lab("benign"))
        benign_layout.addWidget(self.benign_button)
        scenarios.addWidget(benign, 1)
        layout.addLayout(scenarios)
        self.compression_button = button("Run benign ZIP creation", lambda: self.controller.start_lab("compression"))
        zip_controls = row(self.compression_button,
                           label("Creates real ZIP archives and retains the original generated text files.", "muted", True))
        zip_controls.addStretch()
        layout.addLayout(zip_controls)

        run, run_layout = panel()
        run_heading = row(label("Current experiment", "sectionTitle"))
        run_heading.addStretch()
        self.lab_status = label("IDLE", "statusBadge")
        run_heading.addWidget(self.lab_status)
        run_layout.addLayout(run_heading)
        run_body = QHBoxLayout()
        self.lab_gauge = RiskGauge()
        self.lab_gauge.setFixedSize(150, 150)
        run_body.addWidget(self.lab_gauge)
        progress_group = QVBoxLayout()
        self.lab_description = label("Choose a scenario to begin", "bodyStrong")
        progress_group.addWidget(self.lab_description)
        self.lab_progress = QProgressBar()
        self.lab_progress.setRange(0, 60)
        self.lab_progress.setValue(0)
        self.lab_progress.setTextVisible(False)
        self.lab_progress.setFixedHeight(5)
        progress_group.addWidget(self.lab_progress)
        self.lab_progress_label = label("0 / 60 generated files changed", "muted")
        progress_group.addWidget(self.lab_progress_label)
        self.lab_path_label = label("A new disposable workspace is created for every run.", "muted", True)
        self.lab_path_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        progress_group.addWidget(self.lab_path_label)
        run_body.addLayout(progress_group, 1)
        run_layout.addLayout(run_body)
        controls = QHBoxLayout()
        self.pause_button = button("Pause worker", lambda: self.controller.pause_lab())
        self.resume_button = button("Release worker", self.controller.resume_lab, "primary")
        self.stop_button = button("Stop experiment", self.controller.stop_lab, "danger")
        controls.addWidget(self.pause_button)
        controls.addWidget(self.resume_button)
        controls.addWidget(self.stop_button)
        controls.addStretch()
        run_layout.addLayout(controls)
        self.release_note = label("Manual pause is limited to this verified worker. Simulation mode is an explicit opt-in in Settings. Release bypasses automatic pause for the rest of the run.", "muted", True)
        run_layout.addWidget(self.release_note)
        layout.addWidget(run)

        metrics = QHBoxLayout()
        metrics.setSpacing(14)
        self.latency_card = StatCard("DETECTION LATENCY", "—", "First event → first high-risk result", "activity")
        self.impact_card = StatCard("CHANGES AT PAUSE", "—", "Completed fixture changes observed", "file")
        self.peak_card = StatCard("PEAK RISK", "—", "Highest score during this experiment", "shield")
        metrics.addWidget(self.latency_card, 1)
        metrics.addWidget(self.impact_card, 1)
        metrics.addWidget(self.peak_card, 1)
        layout.addLayout(metrics)
        layout.addWidget(label("These are functional demo measurements. Detection accuracy, false-positive rates, independent file impact, and Windows performance require the evaluation protocol in docs/EVALUATION_PLAN.md.", "muted", True))
        layout.addStretch()
        return page

    def _settings_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(18)
        policy, policy_layout = panel()
        policy_layout.addWidget(label("Experimental risk rules", "sectionTitle"))
        policy_layout.addWidget(label("All weights, thresholds, and time windows are development placeholders. They have not been scientifically validated. Low means the current rules found limited risk evidence; it does not certify that an application is safe.", "muted", True))
        config = self.controller.settings.get("risk_config", {})
        form = QGridLayout()
        form.setHorizontalSpacing(25)
        form.setVerticalSpacing(12)
        self.window_seconds = QDoubleSpinBox()
        self.window_seconds.setRange(.1, 300)
        self.window_seconds.setDecimals(1)
        self.window_seconds.setValue(config.get("window_seconds", 10))
        self.window_seconds.setSuffix(" seconds")
        self.uncertain_threshold = QSpinBox()
        self.uncertain_threshold.setRange(1, 99)
        self.uncertain_threshold.setValue(config.get("uncertain_threshold", 40))
        self.threshold = QSpinBox()
        self.threshold.setRange(2, 100)
        self.threshold.setValue(self.controller.settings["threshold"])
        self.threshold.setSuffix(" / 100")
        self.threshold.setMinimumWidth(130)
        for index, (text, control) in enumerate([
                ("Sliding evidence window", self.window_seconds),
                ("Uncertain risk begins at", self.uncertain_threshold),
                ("High risk begins at", self.threshold)]):
            form.addWidget(label(text, "bodyStrong"), index, 0)
            form.addWidget(control, index, 1)
        policy_layout.addLayout(form)
        policy_layout.addWidget(label("Indicator weights and ablation", "sectionTitle"))
        policy_layout.addWidget(label("Disable an indicator to compare the same workload without it. Scores are not rescaled when an indicator is disabled. Weights must total at most 100.", "muted", True))
        weights = QGridLayout()
        weights.setHorizontalSpacing(20)
        weights.setVerticalSpacing(10)
        self.weight_controls = {}
        self.indicator_enabled = {}
        enabled = config.get("enabled_indicators", [item[0] for item in self.INDICATORS])
        for index, (key, name, default) in enumerate(self.INDICATORS):
            include = QCheckBox(name)
            include.setChecked(key in enabled)
            weight = QSpinBox()
            weight.setRange(0, 100)
            weight.setValue(config.get("weights", {}).get(key, default))
            weight.setSuffix(" points")
            weights.addWidget(include, index, 0)
            weights.addWidget(weight, index, 1)
            self.weight_controls[key] = weight
            self.indicator_enabled[key] = include
        policy_layout.addLayout(weights)
        policy_layout.addWidget(label("Process context is descriptive in this version: no validated contextual risk rule is implemented, so it adds zero points even if a weight is configured. Unknown names and unchecked signatures are not evidence of malware.", "muted", True))
        policy_layout.addWidget(label("Response safety policy", "sectionTitle"))
        self.auto_contain = QCheckBox("Simulation mode: allow automatic pause of verified lab workers")
        self.auto_contain.setChecked(self.controller.settings.get("response_mode") == "simulation")
        policy_layout.addWidget(self.auto_contain)
        policy_layout.addWidget(label("Unchecked means alert-only. A high score is evaluated separately from action safety. Simulation response requires corroborating signals, cooperative lab attribution, a registered child, and identity revalidation. Arbitrary applications cannot be suspended.", "muted", True))
        self.save_policy_button = button("Save rules and response policy", self.save_policy, "primary")
        policy_layout.addLayout(row(self.save_policy_button, stretch=True))
        layout.addWidget(policy)

        capabilities, cap = panel()
        cap.addWidget(label("Prototype capabilities", "sectionTitle"))
        for title, text in [
            ("File monitoring", "User-mode folder notifications with sampled entropy before and after changes. Baseline is bounded to 5,000 files; each entropy read samples up to 64 KiB."),
            ("Process attribution", "The lab identifies its own worker through cooperative test instrumentation. Folder events remain unattributed. A controlled collector-versus-writer probe measures that gap. An experimental ETW collector may be packaged beside the app, but CipherSentry only checks that the file exists and never starts it; ETW process IDs are unverified candidates that are not scored and cannot trigger containment."),
            ("Containment", "Alert-only is the default. Manual lab controls and opt-in simulation mode can suspend, resume, or stop the verified child. No arbitrary process actions."),
            ("Local evidence", "SQLite events, alerts, response reasons and action history, JSON / CSV export, and per-run lab results. Your data stays on this machine."),
            ("Research scope", "No ransomware decryption, file recovery, family identification, network detection, or production protection guarantees."),
        ]:
            cap.addWidget(label(title, "bodyStrong"))
            cap.addWidget(label(text, "muted", True))
        layout.addWidget(capabilities)
        data, data_layout = panel()
        data_layout.addWidget(label("Evidence location", "sectionTitle"))
        path = label(str(self.controller.data_dir), "muted", True)
        path.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        data_layout.addWidget(path)
        data_layout.addWidget(label("History and lab fixtures persist between launches. Close the app before archiving or removing this directory. Large monitoring runs need a retention policy in a future iteration.", "muted", True))
        layout.addWidget(data)
        layout.addStretch()
        return page

    def _alerts_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(18)
        cards = QHBoxLayout()
        cards.setSpacing(14)
        self.alert_open_card = StatCard("Open alerts", "0", COUNT_CAPTIONS["open_alerts"], "activity",
                                        asset="security_alerts", compact=True)
        self.alert_high_card = StatCard("High alerts", "0", COUNT_CAPTIONS["high_alerts"], "activity", asset="warning",
                                        compact=True)
        self.alert_reviewed_card = StatCard("Reviewed", "0", COUNT_CAPTIONS["reviewed"], "check", asset="check",
                                            compact=True)
        for card_widget in (self.alert_open_card, self.alert_high_card, self.alert_reviewed_card):
            cards.addWidget(card_widget, 1)
        layout.addLayout(cards)
        body = QHBoxLayout()
        body.setSpacing(16)
        card, inner = panel()
        # R2: 40 px moved from the detail panel (440 → 400) so the concise SOURCE label stays readable
        # at 1140 × 760 even when a legacy "Elevated (legacy)" row widens the RISK column. Sized from
        # native Windows captures (Segoe UI at 125 %), which measure wider than offscreen rendering.
        card.setMinimumWidth(420)
        inner.addWidget(label("Alert history", "sectionTitle"))
        self.alert_count_label = label("Latest 0 alerts shown", "muted", True)
        inner.addWidget(self.alert_count_label)
        self.alerts_table = QTableWidget(0, 4)
        self.alerts_table.setHorizontalHeaderLabels(["TIME", "RISK", "SOURCE", "STATUS"])
        self.alerts_table.setAccessibleName("Alert history")
        self.alerts_table.setTabKeyNavigation(False)                   # UX8: Tab leaves the table
        self.alerts_table.verticalHeader().setVisible(False)
        self.alerts_table.setShowGrid(False)
        self.alerts_table.setWordWrap(False)
        self.alerts_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.alerts_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.alerts_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.alerts_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.alerts_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.alerts_table.verticalHeader().setDefaultSectionSize(42)
        self.alerts_table.setMinimumHeight(280)       # UX7: was 420; rows still fill the panel
        self.alerts_table.itemSelectionChanged.connect(self.show_selected_alert)
        inner.addWidget(self.alerts_table, 1)
        self.alerts_empty_label = label(NO_ALERTS, "muted", True)
        self.alerts_empty_label.hide()
        inner.addWidget(self.alerts_empty_label)
        inner.addStretch()
        body.addWidget(card, 2)

        detail, detail_layout = panel()
        detail.setMinimumWidth(400)
        detail.setAccessibleName("Selected alert")
        detail_layout.addWidget(label("Selected alert", "sectionTitle"))
        self.alert_placeholder_title = label(ALERT_PLACEHOLDER_TITLE, "detailTitle")
        self.alert_placeholder_body = label(ALERT_PLACEHOLDER_BODY, "muted", True)
        detail_layout.addWidget(self.alert_placeholder_title)
        detail_layout.addWidget(self.alert_placeholder_body)
        self.alert_header = QWidget()
        header_layout = QVBoxLayout(self.alert_header)
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(8)
        self.alert_title = label("", "detailTitle", True)
        self.alert_score_label = label("", "alertScore")
        self.alert_score_label.setAlignment(Qt.AlignmentFlag.AlignRight)
        # UX5: what the number means, next to the number.
        self.alert_score_caption = label(SCORE_CAPTION, "scoreCaption", True)
        self.alert_score_caption.setAlignment(Qt.AlignmentFlag.AlignRight)
        self.alert_score_caption.setMaximumWidth(170)
        score = QVBoxLayout()
        score.setSpacing(2)
        score.addWidget(self.alert_score_label)
        score.addWidget(self.alert_score_caption)
        title_row = row(self.alert_title)
        title_row.addLayout(score)
        title_row.setStretch(0, 1)
        header_layout.addLayout(title_row)
        # UX5: status, source, certainty, policy and next step from the recorded fields.
        self.alert_glance = KeyValueList()
        self.alert_glance.setAccessibleName("Alert at a glance")
        header_layout.addWidget(self.alert_glance)
        self.alert_header.hide()
        detail_layout.addWidget(self.alert_header)
        # UX6: the established acknowledgement action, above the tabs; behaviour unchanged.
        self.acknowledge_button = button("Mark as reviewed", self.acknowledge_selected_alert, "primary")
        self.acknowledge_button.setEnabled(False)
        self.acknowledge_button.setAccessibleDescription(REVIEW_NOTE)
        self.alert_review_note = label(REVIEW_NOTE, "privacyNote", True)
        # M7-C.1: navigation only; it never acknowledges the alert.
        self.alert_investigation_button = button("Open in Investigation", self.open_selected_alert_investigation)
        self.alert_investigation_button.setEnabled(False)
        self.alert_investigation_button.setAccessibleDescription(
            "Opens the selected stored alert in the read-only Investigation workspace. It does not mark the alert "
            "as reviewed.")
        action_row = row(self.acknowledge_button, self.alert_review_note)
        action_row.setStretch(1, 1)
        action_row.setAlignment(self.acknowledge_button, Qt.AlignmentFlag.AlignTop)
        detail_layout.addLayout(action_row)

        self.alert_tabs = QTabWidget()
        self.alert_tabs.setAccessibleName("Alert details")
        self.alert_tabs.setMinimumHeight(320)          # UX7: was 420
        explanation = QWidget()
        self.alert_explanation_layout = QVBoxLayout(explanation)
        self.alert_explanation_layout.setContentsMargins(14, 12, 14, 12)
        self.alert_explanation_layout.setSpacing(6)
        self.alert_tabs.addTab(self._scrolling(explanation), "Explanation")
        evidence = QWidget()
        evidence_layout = QVBoxLayout(evidence)
        evidence_layout.setContentsMargins(14, 12, 14, 12)
        evidence_layout.setSpacing(10)
        self.alert_evidence_bars = QVBoxLayout()
        self.alert_evidence_bars.setSpacing(8)
        evidence_layout.addLayout(self.alert_evidence_bars)
        evidence_layout.addWidget(label("Process context is descriptive only. The score is a heuristic out of 100, "
                                        "not a probability. Values are shown as recorded; nothing is re-scored.",
                                        "privacyNote", True))
        evidence_layout.addWidget(label("Recorded evidence (full text)", "detailHeading"))
        self.alert_details = QTextEdit()
        self.alert_details.setReadOnly(True)
        # UX7: sized to its text, so the tab's scroll area is the only scroll inside the tab.
        self.alert_details.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.alert_details.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.alert_details.document().documentLayout().documentSizeChanged.connect(self._fit_alert_details)
        self._fit_alert_details()
        self.alert_details.setAccessibleName("Recorded evidence")
        self.alert_details.setPlaceholderText("Select an alert to inspect evidence and the reason for its response.")
        evidence_layout.addWidget(self.alert_details)
        self.alert_tabs.addTab(self._scrolling(evidence), "Evidence")
        response = QWidget()
        response_layout = QVBoxLayout(response)
        response_layout.setContentsMargins(14, 12, 14, 12)
        response_layout.setSpacing(10)
        response_layout.addWidget(label("Recorded response", "detailHeading"))
        self.alert_response_rows = KeyValueList()
        response_layout.addWidget(self.alert_response_rows)
        self.alert_source_note = label("", "privacyNote", True)
        response_layout.addWidget(self.alert_source_note)
        response_layout.addWidget(label("Recorded policy (audit only)", "detailHeading"))
        self.alert_policy_rows = KeyValueList()
        response_layout.addWidget(self.alert_policy_rows)
        response_layout.addWidget(label("Recorded for audit only; it is not used to permit or perform any action.",
                                        "privacyNote", True))
        response_layout.addStretch()
        self.alert_tabs.addTab(self._scrolling(response), "Response")
        self.alert_tabs.hide()
        detail_layout.addWidget(self.alert_tabs, 1)
        # M7-C.1: its own row after the tabs (follows them in tab order), so it is never clipped at minimum width.
        detail_layout.addLayout(row(self.alert_investigation_button, stretch=True))
        detail_layout.addWidget(label(INVESTIGATION_NOTE, "privacyNote", True))
        detail_layout.addWidget(label(ALERTS_PRIVACY_NOTE, "privacyNote", True))   # R1: page-specific
        body.addWidget(detail, 3)
        layout.addLayout(body, 1)
        QWidget.setTabOrder(self.alerts_table, self.acknowledge_button)            # UX8
        QWidget.setTabOrder(self.acknowledge_button, self.alert_tabs)
        QWidget.setTabOrder(self.alert_tabs, self.alert_investigation_button)
        return page

    def _fit_alert_details(self, _size=None) -> None:
        edit = self.alert_details
        height = int(edit.document().size().height()) + 2 * edit.frameWidth() + 4
        edit.setFixedHeight(max(64, height))

    @staticmethod
    def _scrolling(widget: QWidget) -> QScrollArea:
        area = QScrollArea()
        area.setWidgetResizable(True)
        area.setFrameShape(QFrame.Shape.NoFrame)
        area.setWidget(widget)
        return area

    @staticmethod
    def _clear_layout(layout) -> None:
        # Hide and detach at once: deleteLater alone leaves the old widgets painted
        # (overlapping the new ones) until the event loop runs the deferred delete.
        while layout.count():
            item = layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.hide()
                widget.setParent(None)
                widget.deleteLater()

    @property
    def current_page_key(self) -> str:
        return PAGE_BY_INDEX[self.stack.currentIndex()].key

    def _show_page(self, spec: PageSpec) -> None:
        self.stack.setCurrentIndex(spec.stack_index)
        self.breadcrumb.setText(f"WORKSPACE  /  {spec.label.upper()}")
        self.page_title.setText(spec.title)
        self.page_subtitle.setText(spec.subtitle)
        for key, nav in self.nav_by_key.items():
            nav.setChecked(key == spec.key)

    def navigate(self, target: str | int) -> None:
        """Show a page by stable key (preferred) or historical stack index.

        Unknown targets raise ValueError and leave the current page unchanged.
        Navigation is presentation only and never calls a controller action.
        """
        self._show_page(PAGE_BY_KEY[resolve_page_key(target)])
        self._tables_dirty = True
        self.refresh_tables()

    def choose_folder(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Select a folder to observe")
        if path:
            try:
                self.controller.choose_folder(path)
            except (OSError, ValueError) as exc:
                self.show_message(str(exc), error=True)

    def toggle_monitor(self) -> None:
        if self.controller.monitoring:
            self.controller.stop_monitor()
        else:
            if self.controller.folder is None:
                self.choose_folder()
            if self.controller.folder is not None:
                self.controller.start_monitor()

    def refresh(self) -> None:
        c = self.controller
        self.status_badge.setText("●  Building baseline" if c.monitor_starting else "●  Folder monitor active" if c.monitoring else "●  Folder monitor idle")
        self.monitor_button.setText("Preparing baseline…" if c.monitor_starting else "Stop monitoring" if c.monitoring else "Start monitoring")
        self.monitor_button.setEnabled(not c.monitor_starting)
        self.choose_button.setEnabled(not c.monitoring and not c.monitor_starting)
        self.folder_label.setText(str(c.folder) if c.folder else "No folder selected")
        # Controller.observed_files covers the application run (never reset per session), capped.
        self.files_card.set_value(*files_observed_text(len(c.observed_files)))
        mode = "Simulation" if c.settings.get("response_mode") == "simulation" else "Alert-only"
        self.lab_mode_label.setText("Simulation mode · automatic pause may be considered after separate safety checks." if mode == "Simulation" else "Alert-only mode · simulations run without automatic process actions.")
        self.resource_label.setText(f"APP CPU  {c.cpu_percent:.1f}%    ·    MEMORY  {c.memory_mb:.0f} MB")
        if c.monitor_starting or c.monitoring or c.folder != self._start_failure_folder:
            self._start_failure = None   # a new attempt (or a different folder) supersedes a start failure
        self._sync_chart_segment()
        self.chart_subtitle.setText(f"60-second history · {c.engine.window_seconds:g}-second evidence window")
        self._apply_overview()
        self.lab_gauge.high_threshold = c.settings["risk_config"]["high_threshold"]
        self.lab_gauge.uncertain_threshold = c.settings["risk_config"]["uncertain_threshold"]
        self.lab_gauge.update()
        self.window_badge.setText(f"ROLLING {c.engine.window_seconds:g}s WINDOW")
        self.collector_health_label.setText(self.collector_health_text(c.monitor_health))
        self.refresh_etw_readiness()
        self._tables_dirty = True

    def refresh_etw_readiness(self, _payload=None) -> None:
        self.etw_readiness_label.setText(self.etw_readiness_text(self.controller.etw_status))

    @staticmethod
    def etw_readiness_text(status: dict) -> str:
        """ETW readiness; a found file is never presented as live monitoring."""
        state = status.get("file_state")
        headline = ("Collector file found" if state == FILE_FOUND
                    else "Collector file not checked" if state == FILE_NOT_CHECKED
                    else "Collector file unavailable")
        records = status.get("candidate_records", 0)
        collection = "ETW collection not started by CipherSentry · folder monitoring does not use ETW"
        if records:
            noun = "record" if records == 1 else "records"
            collection = (f"ETW collection not started by CipherSentry · {records:,} unverified candidate "
                          f"{noun} received from an external lab pipeline")
        lines = [
            f"{headline} · {status.get('detail', '')}",
            collection,
            "ETW attribution is experimental and unverified · reported PIDs are not scored and cannot trigger containment",
        ]
        session = status.get("session")
        if isinstance(session, dict):
            lines.append(MainWindow.etw_session_text(session, status.get("stale_evidence_ignored", 0)))
        return "\n".join(lines)

    _ETW_STREAM_PHRASES = {
        "awaiting_start": "waiting for the collector start record",
        "active": "receiving records; completeness not yet known",
        "legacy_schema1_unframed": "legacy schema-1 records; completeness unknown",
        "legacy_schema1_ended_unverified": "legacy schema-1 stream ended; completeness unknown",
        "completed": "ended normally",
        "completed_with_loss": "ended with reported loss",
        "cancelled": "cancelled",
        "collector_failed": "collector reported a failure",
        "incomplete": "ended without its trailer (incomplete)",
        "no_session_started": "no collector session started",
        "rejected": "rejected after an invalid record",
        "reader_failed": "reader failed",
    }

    @staticmethod
    def etw_session_text(session: dict, stale: int = 0) -> str:
        """Lab ETW stream integrity; separate from risk and never a coverage claim."""
        phrase = MainWindow._ETW_STREAM_PHRASES.get(session.get("state"), "unknown state")
        queue = session.get("queue_dropped")
        kernel = session.get("kernel_loss_status")
        kernel_text = {"unknown_until_session_end": "unknown until the stream ends",
                       "reported_zero": "0 reported by the ETW session",
                       "reported_nonzero": f"{session.get('events_lost')} events reported lost",
                       }.get(kernel, "unavailable")
        queue_text = "unknown" if not isinstance(queue, int) else f"{queue:,}"
        return (f"Lab ETW stream: {phrase} · queue drops {queue_text} · kernel event loss {kernel_text}"
                f" · stale evidence ignored {stale:,}")

    @staticmethod
    def display_filename(path) -> str:
        """Final component of a stored path, for table display only.

        Evidence paths may be Windows-style (C:\\...) even when the GUI runs on
        Linux, where native pathlib does not split on backslashes.
        PureWindowsPath accepts both "\\" and "/" on every OS. Stored evidence,
        exports and tooltips keep the full original path.
        """
        return PureWindowsPath(str(path)).name

    @staticmethod
    def collector_health_text(health: dict) -> str:
        """Folder-collector health; zero counts are not presented as full coverage."""
        dropped = health.get("dropped_events", 0)
        late = health.get("late_observations", 0)
        text = (f"Folder collector: writer PID unavailable · {health.get('baseline_count', 0):,} baseline files · "
                f"{dropped:,} application-queue drops reported · "
                f"backlog {health.get('pending', 0):,} · max delay {health.get('max_lag_seconds', 0.0):.1f}s · "
                f"{late:,} late observations not scored")
        if dropped or late:
            return text + " · coverage incomplete"
        return text + " · zero reported drops does not prove complete coverage"

    def on_event(self, event, assessment) -> None:
        self._events_dirty = True
        self._tables_dirty = True

    def _on_controller_error(self, text: str) -> None:
        self.show_message(text, error=True)
        # D1a: only the controller's exact start-failure message establishes a failed start.
        # Other errors (coverage warnings, consumer failures, lab errors) are not treated as one.
        if is_start_failure(text) and not self.controller.monitoring:
            self._start_failure = text
            self._start_failure_folder = self.controller.folder
            self._apply_overview()

    def _sync_chart_segment(self) -> None:
        """Reset the chart at a new monitoring session or detection configuration.

        The session changes only when a monitor starts; stopping keeps the last
        segment visible (no further samples are added) until it scrolls away."""
        c = self.controller
        if c.monitoring or c.monitor_starting:
            self._chart_session = c.monitor_session
        segment = (self._chart_session, c.detection_policy["fingerprint"])
        if segment != self._chart_segment:
            self.chart.clear()
            self._chart_segment = segment
            self._segment_had_assessment = False
            self._last_chart_sample, self._last_chart_score = 0.0, _NO_SAMPLE

    def overview_snapshot(self) -> OverviewSnapshot:
        """Read-only snapshot of existing application state for the Overview."""
        c = self.controller
        policy = c.detection_policy
        assessment = self._current_assessment
        return OverviewSnapshot(
            folder_selected=c.folder is not None, monitoring=c.monitoring, monitor_starting=c.monitor_starting,
            start_failure=self._start_failure,
            assessment=AssessmentView.from_assessment(assessment) if assessment is not None else None,
            had_assessment=self._segment_had_assessment,
            response_mode=c.settings.get("response_mode", "alert_only"),
            process_action_possible=bool(policy["process_action_possible"]),
            lab_status=c.lab["status"], policy_name=policy["name"], policy_fingerprint=policy["fingerprint"],
            policy_experimental=bool(policy["experimental"]),
            coverage_incomplete=coverage_incomplete(c.monitor_health),
            window_seconds=c.engine.window_seconds)

    def _apply_overview(self) -> None:
        snapshot = self.overview_snapshot()
        view = build_view(snapshot, str(self.controller.folder) if self.controller.folder else None)
        self.overview_view = view
        self.overview_pill.set_status(view.pill_label, view.pill_tone)
        self.hero_title.setText(view.headline)
        self.hero_subtitle.setText(view.subheadline)
        self.risk_card.set_value(view.risk_value, view.risk_caption)
        self.risk_card.set_suffix(view.risk_scale)
        self.risk_card.set_detail(view.risk_source)
        self.risk_card.set_tone(view.risk_tone)
        self.response_card.set_value(*response_text(snapshot))
        self.policy_label.setText(policy_text(snapshot))
        for section in view.sections:
            self.explanation_labels[section.key].setText(section.text)
        self.review_error_button.setVisible(view.state is OverviewState.START_FAILED)

    def on_assessment(self, assessment) -> None:
        if assessment is not None and assessment.level not in ASSESSED_LEVELS:
            assessment = None   # an Unscored (late) result is never displayed as an assessment
        self._current_assessment = assessment
        c = self.controller
        self._sync_chart_segment()
        now = time.time()
        if assessment is not None:
            value = assessment.score
            config = getattr(assessment, "config", None) or {}
            self.chart.set_thresholds(recorded_threshold(config, "uncertain_threshold"),
                                      recorded_threshold(config, "high_threshold"))
            if c.monitoring:
                self._segment_had_assessment = True
        elif c.monitoring:
            value = None            # no current assessment: a gap, never a zero score
        else:
            value = _NO_SAMPLE      # nothing observed and nothing to plot
        if value is not _NO_SAMPLE and (now - self._last_chart_sample >= .8 or value != self._last_chart_score):
            self.chart.add_point(value, now)
            self._last_chart_sample, self._last_chart_score = now, value
        self._apply_overview()
        signals = {signal.name: signal for signal in assessment.signals} if assessment else {}
        for name, (meter, maximum) in self.signal_meters.items():
            signal = signals.get(name)
            meter.set_signal(signal.points if signal else 0, getattr(signal, "maximum", maximum),
                             signal.explanation if signal else "No active evidence",
                             available=getattr(signal, "available", False) if signal else False,
                             value=getattr(signal, "value", ""))
        if assessment:
            attribution = f"PID {assessment.pid}" if assessment.pid is not None else "Process unknown"
            source = assessment_source(AssessmentView.from_assessment(assessment))
            self.assessment_source.setText(f"{source} · {assessment.process_name} · {attribution}")
            self.trend_note.setText(self._trend_note_text(assessment))
            features = getattr(assessment, "features", {})
            context = features.get("process_context") or {}
            if assessment.pid is not None and assessment.attribution == "cooperative_lab":
                created = context.get("create_time", context.get("start_time"))
                try:
                    started = datetime.fromtimestamp(created).isoformat(sep=" ", timespec="seconds") if created else "Unavailable"
                except (OSError, OverflowError, ValueError, TypeError):
                    started = "Unavailable"
                self.process_context_label.setText(
                    f"Cooperative lab identity · {context.get('name') or assessment.process_name} · PID {assessment.pid}\n"
                    f"Executable: {context.get('executable') or 'Unavailable'}\n"
                    f"Parent PID: {context.get('parent_pid', 'Unavailable')} · Started: {started} · Signature: {context.get('signature_status', 'not_checked')}\n"
                    "This is the owned test worker, not independently validated Windows file-operation attribution.")
            else:
                self.process_context_label.setText("Writer process unavailable. These folder events cannot be assigned to a process or used for automatic process containment.")
            # Missing evidence and the recorded response reason are shown by the
            # explanation sections (_apply_overview), verbatim and bounded.
        else:
            self.assessment_source.setText("No active assessment")
            self.trend_note.setText(self._trend_note_text(None))
            self.process_context_label.setText("No process has activity in the current evidence window. Historical identity and decisions remain in File Activity and Security Alerts.")

    METER_DETAIL_HINT = "Press Tab to move to an indicator, or hover over it, to read its measured evidence."

    def _show_meter_detail(self, meter) -> None:
        """Show a focused meter's evidence; restore the hint once no meter has focus."""
        if meter is not None:
            self.meter_detail_label.setText(meter.detail_text())
            # Keep the shown evidence on screen for keyboard users (page scroll only).
            area = self.stack.currentWidget()
            if isinstance(area, QScrollArea) and area.isAncestorOf(self.meter_detail_label):
                # Apply the pending relayout (new text height, then the scroll content size) first.
                for _ in range(3):
                    QCoreApplication.sendPostedEvents(None, QEvent.Type.LayoutRequest)
                area.ensureWidgetVisible(self.meter_detail_label, 0, 12)
        elif not any(m.hasFocus() for m, _maximum in self.signal_meters.values()):
            self.meter_detail_label.setText(self.METER_DETAIL_HINT)

    def _trend_note_text(self, assessment) -> str:
        if assessment is not None:
            note = (f"{assessment.files_count} distinct paths · {assessment.directories_count} directories · "
                    f"{assessment.event_count} events in this window.")
            if self.chart.high_threshold is None:
                note += " The thresholds for this assessment were not recorded, so no threshold lines are drawn."
            return note
        return (f"Evidence expires after {self.controller.engine.window_seconds:g} seconds without activity. "
                "Historical decisions remain in File Activity. Shaded gaps mark time without a current "
                "assessment; they are not zero scores.")

    def refresh_lab(self) -> None:
        c = self.controller
        lab = c.lab
        active = c.lab_active
        self.suspicious_button.setEnabled(not active)
        self.benign_button.setEnabled(not active)
        self.compression_button.setEnabled(not active)
        self.pause_button.setEnabled(active and lab["status"] == "Running")
        self.resume_button.setEnabled(active and lab["status"] == "Contained")
        self.stop_button.setEnabled(active)
        self.lab_status.setText(lab["status"].upper())
        self.lab_progress.setMaximum(lab["total"])
        self.lab_progress.setValue(lab["completed"])
        progress_unit = "ZIP archives created" if lab["scenario"] == "compression" else "generated files changed"
        self.lab_progress_label.setText(f"{lab['completed']} / {lab['total']} {progress_unit}")
        scenario = {"suspicious": "Rapid modification burst", "benign": "Ordinary bulk text edits",
                    "compression": "Legitimate ZIP creation"}.get(lab["scenario"], "Controlled workload")
        self.lab_description.setText(f"{scenario} · PID {lab['pid']}" if lab["pid"] else "Choose a scenario to begin")
        self.lab_path_label.setText(lab["root"] or "A new disposable workspace is created for every run.")
        peak = lab["peak_score"]
        self.lab_gauge.set_score(peak, "PEAK RISK" if lab["scenario"] else "AWAITING RUN")
        self.peak_card.set_value(str(peak) if lab["scenario"] else "—")
        latency = None
        if lab["first_event_at"] is not None and lab["first_high_at"] is not None:
            latency = max(0, lab["first_high_at"] - lab["first_event_at"])
        self.latency_card.set_value(f"{latency:.2f}s" if latency is not None else "—")
        impact = lab["files_at_containment"]
        self.impact_card.set_value(str(impact) if impact is not None else "—")
        self._tables_dirty = True

    def mark_tables_dirty(self, *_args) -> None:
        self._filters_dirty = True

    def refresh_tables(self) -> None:
        if self.controller._closed:
            return
        page = self.current_page_key
        if page in {"overview", "file_activity"}:
            if self._events_dirty:
                # Persisted assessments are immutable. Only new evidence needs
                # another query; resource ticks and search reuse this bounded cache.
                self._event_records = self.controller.store.recent_events(500)
                self._events_dirty = False
                self._filters_dirty = True
                # Scope: the latest 500 cached records only (no whole-history unscored count exists).
                self.activity_unscored_card.set_value(
                    f"{sum(record['level'] == UNSCORED_LEVEL for record in self._event_records):,}")
            records = self._event_records
            if page == "overview":
                shown = records[:4]
                snapshot = tuple(record["id"] for record in shown)
                if self._table_snapshots.get(self.overview_table) != snapshot:
                    self._populate_table(self.overview_table, shown)
                    self._table_snapshots[self.overview_table] = snapshot
                self.empty_activity.setVisible(not records)
            else:
                query = self.search.text().casefold().strip()
                risk = self.risk_filter.currentText()
                if risk == "Elevated (legacy)":
                    risk = "Elevated"
                elif risk == "Unscored (late)":
                    risk = UNSCORED_LEVEL
                snapshot = (tuple(record["id"] for record in records), query, risk)
                if self._filters_dirty or self._table_snapshots.get(self.events_table) != snapshot:
                    # Search matches the original stored fields (unchanged) and, in addition,
                    # the displayed %USERPROFILE% form of the path (M7-B.3).
                    filtered = [record for record in records
                                if (risk == "All risk levels" or record["level"] == risk)
                                and (not query or query in search_text(record))]
                    # Different filter text may still select exactly the same rows.
                    visible_ids = tuple(record["id"] for record in filtered)
                    if getattr(self.events_table, "_event_ids", None) != visible_ids:
                        self._populate_table(self.events_table, filtered, display_path)
                    self._table_snapshots[self.events_table] = snapshot
                    self._filters_dirty = False
                    self.event_count_label.setText(f"Activity records  ·  {len(filtered)} shown")
                    if not records:
                        self.events_empty.title_label.setText(NO_EVENTS_TITLE)
                        self.events_empty.body_label.setText(NO_EVENTS_BODY)
                    else:
                        self.events_empty.title_label.setText(NO_MATCH_TITLE)
                        self.events_empty.body_label.setText(NO_MATCH_BODY)
                    self.clear_filters_button.setVisible(bool(records))
                    self.events_table.setVisible(bool(filtered))
                    self.events_empty.setVisible(not filtered)
                    self._show_selected_event()
        if not self._tables_dirty:
            return
        self._tables_dirty = False
        actions = self.controller.store.recent_actions(5)
        lines = []
        for action in actions:
            when = datetime.fromtimestamp(action["timestamp"]).strftime("%H:%M:%S")
            detail = action["detail"]
            if action["action"] == "lab_finished":
                try:
                    summary = json.loads(detail)
                    detail = f"{summary['scenario']} · {summary['status']} · {summary['completed']} files changed"
                except (ValueError, KeyError):
                    detail = "Experiment finished"
            lines.append(f"{when}  ·  {action['action'].replace('_', ' ')}  —  {display_text(detail[:200])}")
        self.actions_label.setText("\n".join(lines) if lines else "No response actions recorded.")
        self._refresh_etw_candidate_table()
        counts = self.controller.store.counts()
        self._store_counts = counts
        self.activity_stored_card.set_value(f"{counts.get('events', 0):,}")
        self.activity_suspicious_card.set_value(f"{counts.get('suspicious_events', 0):,}")
        # UX2: amber only when there is something to review; zero stays neutral (not "safe").
        self.activity_suspicious_card.set_value_tone("uncertain" if counts.get("suspicious_events", 0) > 0 else "")
        self.alerts_card.set_value(f"{counts.get('open_alerts', 0):,}", "Stored alert history")
        self.alert_summary.setText(f"{counts.get('suspicious_events', 0):,} suspicious event assessments stored · "
                                   f"{self.controller.total_events:,} evidence records stored locally")
        self.refresh_alerts()

    def _refresh_etw_candidate_table(self) -> None:
        """Display independent ETW audit actions, never scored file events."""
        records = self.controller.store.recent_etw_candidates(50)
        table = self.etw_candidate_table
        table.setUpdatesEnabled(False)
        try:
            table.setRowCount(len(records))
            for row_index, record in enumerate(records):
                pid_values = record.get("unverified_event_pids", [])
                contexts = record.get("candidate_process_context", [])
                names = {item.get("pid"): item.get("name") for item in contexts
                         if isinstance(item, dict)} if isinstance(contexts, list) else {}
                pid_text = ", ".join(f"{pid} {names[pid]}" if names.get(pid) else str(pid)
                                     for pid in pid_values) if isinstance(pid_values, list) else ""
                pid_text = pid_text or "None"
                try:
                    when = datetime.fromtimestamp(record["timestamp"]).strftime("%H:%M:%S")
                except (TypeError, ValueError, OSError, OverflowError, KeyError):
                    when = "Unknown"
                filename = self.display_filename(record.get("path", ""))
                status = str(record.get("status", "unavailable")).replace("_", " ")
                count = record.get("matched_write_count", "?")
                system = record.get("system_pid4_writes", "?")
                detail = f"{status} · {count} ETW writes · PID 4: {system}"
                if record.get("shared_write_count"):
                    detail += f" · {record['shared_write_count']} shared with another event"
                if record.get("known_gaps"):
                    detail += " · evidence degraded"
                values = [when, filename, str(record.get("operation", "unknown")),
                          pid_text + " (unverified)", detail]
                for column, value in enumerate(values):
                    item = QTableWidgetItem(value)
                    item.setToolTip(display_path(str(record.get("path", ""))) if column == 1 else value)
                    table.setItem(row_index, column, item)
        finally:
            table.setUpdatesEnabled(True)
        self.etw_count_label.setText(f"ETW candidate evidence · latest {len(records)} records")

    def refresh_alerts(self) -> None:
        selected_id = None
        selected_row = self._selected_row(self.alerts_table)            # UXR-4: the highlighted record
        if selected_row is not None:
            selected_id = self.alerts_table.item(selected_row, 0).data(Qt.ItemDataRole.UserRole)["id"]
        records = self.controller.store.recent_alerts(100)
        # Scope (M7-B.3): open and reviewed counts cover the whole stored history
        # (existing counts()); High covers only the latest 100 alerts shown.
        counts = self._store_counts
        total, open_count = counts.get("alerts", 0), counts.get("open_alerts", 0)
        self.alert_open_card.set_value(f"{open_count:,}")
        self.alert_reviewed_card.set_value(f"{max(0, total - open_count):,}")
        high_count = sum(record['level'] == 'High' for record in records)
        self.alert_high_card.set_value(f"{high_count:,}")
        self.alert_high_card.set_value_tone("high" if high_count > 0 else "")   # UX2; Open, Reviewed stay neutral
        snapshot = tuple((record["id"], record["status"]) for record in records)
        if self._alert_snapshot == snapshot:
            return
        self._alert_snapshot = snapshot
        self.alerts_table.blockSignals(True)
        self.alerts_table.setUpdatesEnabled(False)
        # UXR-4: selection follows the record, not the row position. If the selected record is no
        # longer listed, nothing stays selected (a different record never inherits the highlight).
        self.alerts_table.clearSelection()
        self.alerts_table.setCurrentCell(-1, -1)
        self.alerts_table.setRowCount(len(records))
        restored_row = None
        colours = {"High": RISK_HIGH, "Uncertain": RISK_UNCERTAIN, "Elevated": RISK_UNCERTAIN, "Low": RISK_LOW}
        for index, record in enumerate(records):
            view = AlertView.from_record(record)
            try:
                when = datetime.fromtimestamp(record["timestamp"]).strftime("%m-%d %H:%M")
            except (TypeError, ValueError, OSError, OverflowError):
                when = "Unknown"
            level = f"{record['level']} (legacy)" if record["level"] == "Elevated" else record["level"]
            # R2: the SOURCE cell shows a concise label for a recorded folder/lab source only;
            # its tooltip and accessible text keep the full recorded source.
            values = [when, f"{record['score']}  {level}", view.source_short or view.source, view.status]
            tips = [view.recorded_time, view.title, view.source, view.status]
            for column, text in enumerate(values):
                item = QTableWidgetItem(text)
                item.setToolTip(tips[column])
                if column == 2:
                    item.setData(Qt.ItemDataRole.AccessibleTextRole, view.source)
                if column == 0:
                    item.setData(Qt.ItemDataRole.UserRole, record)
                if column == 1:
                    item.setForeground(QColor(colours.get(record["level"], MUTED)))
                self.alerts_table.setItem(index, column, item)
            if record["id"] == selected_id:
                restored_row = index
        if restored_row is not None:
            self.alerts_table.selectRow(restored_row)
        self.alerts_table.setUpdatesEnabled(True)
        self.alerts_table.blockSignals(False)
        self.alerts_table.setVisible(bool(records))
        self.alerts_empty_label.setVisible(not records)
        self.alert_count_label.setText(f"Latest {len(records)} alerts shown · newest first · display limit 100")
        self.show_selected_alert()

    def show_selected_alert(self) -> None:
        row = self._selected_row(self.alerts_table)                     # UXR-4: the highlighted record
        self._follow_selected_row(self.alerts_table, row)
        item = self.alerts_table.item(row, 0) if row is not None else None
        if item is None:
            self.acknowledge_button.setEnabled(False)
            self.acknowledge_button.setText("Mark as reviewed")
            self.alert_investigation_button.setEnabled(False)
            self.alert_details.clear()
            self._alert_detail_key = None
            self.alert_header.hide()
            self.alert_tabs.hide()
            self.alert_placeholder_title.show()
            self.alert_placeholder_body.show()
            return
        record = item.data(Qt.ItemDataRole.UserRole)
        is_open = record["status"] == "open"
        self.acknowledge_button.setEnabled(is_open)
        self.acknowledge_button.setText("Mark as reviewed" if is_open else "Reviewed")
        self.alert_investigation_button.setEnabled(True)
        key = (record["id"], record["status"])
        if key == self._alert_detail_key:
            return
        self._alert_detail_key = key
        view = AlertView.from_record(record)
        self.alert_title.setText(view.title)
        self.alert_score_label.setText(f"{view.score}/100" if view.score is not None else "—")
        if self.alert_score_label.property("tone") != view.tone:
            self.alert_score_label.setProperty("tone", view.tone)
            self.alert_score_label.style().unpolish(self.alert_score_label)
            self.alert_score_label.style().polish(self.alert_score_label)
        self.alert_glance.set_rows(view.glance)
        self._clear_layout(self.alert_explanation_layout)
        for title, text in view.explanation:
            self.alert_explanation_layout.addWidget(label(title, "detailHeading"))
            body = label(text, "detailBody", True)
            body.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            self.alert_explanation_layout.addWidget(body)
            self.alert_explanation_layout.addSpacing(6)
        self.alert_explanation_layout.addStretch()
        self._clear_layout(self.alert_evidence_bars)
        for signal in view.signals:
            self.alert_evidence_bars.addWidget(EvidenceBar(signal.name, signal.status, signal.bar,
                                                           display_text(signal.explanation)))
        self.alert_details.setPlainText(view.evidence_text)
        self.alert_response_rows.set_rows(view.response)
        self.alert_source_note.setText(view.source_note)
        self.alert_source_note.setVisible(bool(view.source_note))
        self.alert_policy_rows.set_rows(view.policy)
        self.alert_placeholder_title.hide()
        self.alert_placeholder_body.hide()
        self.alert_header.show()
        self.alert_tabs.show()

    def acknowledge_selected_alert(self) -> None:
        """Acknowledge only the alert that is both highlighted and displayed, and still open.
        UXR-4: if the selection is missing, ambiguous or differs from the displayed alert, nothing
        is acknowledged; the panel is re-synchronised and the user must confirm again."""
        row = self._selected_row(self.alerts_table)
        record = self.alerts_table.item(row, 0).data(Qt.ItemDataRole.UserRole) if row is not None else None
        if record is None or self._alert_detail_key != (record["id"], record["status"]) \
                or record["status"] != "open":
            self.show_selected_alert()
            return
        self.controller.acknowledge_alert(record["id"])
        self._tables_dirty = True
        self.refresh_tables()

    @staticmethod
    def _populate_table(table: QTableWidget, records: list[dict], path_display=None) -> None:
        def event_id(row_index: int):
            item = table.item(row_index, 0)
            return item.data(Qt.ItemDataRole.UserRole)["id"] if item else None

        selected_row = MainWindow._selected_row(table)                   # UXR-4: the highlighted record
        selected_id = event_id(selected_row) if selected_row is not None else None
        top_row = table.rowAt(0)
        top_id = event_id(top_row)
        top_offset = table.rowViewportPosition(top_row) if top_row >= 0 else 0
        vertical = table.verticalScrollBar()
        follow_newest = vertical.value() == 0
        horizontal_position = table.horizontalScrollBar().value()
        updates = table.updatesEnabled()
        signals = table.blockSignals(True)
        table.setUpdatesEnabled(False)
        try:
            table.clearSelection()
            table.setCurrentCell(-1, -1)
            table.setRowCount(len(records))
            rows_by_id = {}
            for i, record in enumerate(records):
                rows_by_id[record["id"]] = i
                when = datetime.fromtimestamp(record["timestamp"]).strftime("%H:%M:%S")
                process = "Lab worker" if record["source"] == "lab" else "Unattributed activity"
                unscored = record["level"] == UNSCORED_LEVEL
                risk_text = "—  Unscored" if unscored else f"{record['score']}  {record['level']}"
                cells = [when, process, MainWindow.display_filename(record["path"]), record["operation"].capitalize(), risk_text]
                for j, text in enumerate(cells):
                    item = QTableWidgetItem(text)
                    item.setToolTip((path_display(record["path"]) if path_display else record["path"]) if j == 2 else
                                    "Late observation: arrived after its evidence window and was not scored"
                                    if j == 4 and unscored else str(text))
                    # The details dialog reads column zero. Avoid five copies of
                    # the full nested evidence/assessment dictionary per row.
                    if j == 0:
                        item.setData(Qt.ItemDataRole.UserRole, record)
                    if j == 4:
                        item.setForeground(QColor({"High": RISK_HIGH, "Uncertain": RISK_UNCERTAIN, "Elevated": RISK_UNCERTAIN, "Low": RISK_LOW}.get(record["level"], MUTED)))
                    table.setItem(i, j, item)
            table._event_ids = tuple(record["id"] for record in records)
            if selected_id in rows_by_id:
                table.selectRow(rows_by_id[selected_id])
            if not follow_newest and top_id in rows_by_id:
                table.scrollToItem(table.item(rows_by_id[top_id], 0), QAbstractItemView.ScrollHint.PositionAtTop)
                if table.verticalScrollMode() == QAbstractItemView.ScrollMode.ScrollPerPixel:
                    vertical.setValue(vertical.value() - top_offset)
            else:
                vertical.setValue(0)
            table.horizontalScrollBar().setValue(horizontal_position)
        finally:
            table.setUpdatesEnabled(updates)
            table.blockSignals(signals)

    @staticmethod
    def evidence_heading(record: dict) -> str:
        """Details-dialog heading; an unscored late observation never shows a 0/100 score."""
        if record["level"] == UNSCORED_LEVEL:
            return "Unscored · late observation, no risk score"
        return f"{record['level']} risk · {record['score']} / 100"

    def show_event_details(self, table: QTableWidget, index: int) -> None:
        item = table.item(index, 0)
        if item is None:
            return
        self.show_record_details(item.data(Qt.ItemDataRole.UserRole))

    def show_record_details(self, record: dict) -> None:
        """The original stored event record, read-only (File Activity and Investigation)."""
        dialog = QDialog(self)
        dialog.setWindowTitle("Behavioural evidence")
        dialog.resize(760, 600)
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.addWidget(label(self.evidence_heading(record), "sectionTitle"))
        layout.addWidget(label(TECHNICAL_RECORD_NOTE, "privacyNote", True))
        details = QTextEdit()
        details.setReadOnly(True)
        content = [f"File: {record['path']}", f"Source: {record['source']}",
                   f"Process: {record['process_name']} (PID {record['pid'] or 'unknown'})",
                   f"Operation: {record['operation']}",
                   f"Entropy: {record['entropy_before']} → {record['entropy_after']}", "", "EXPLANATION", ""]
        for signal in record["assessment"]["signals"]:
            content.extend([f"{signal['name']} · +{signal['points']} points", signal["explanation"], ""])
        assessment = record["assessment"]
        content.extend(["ATTRIBUTION", assessment.get("attribution", "Unavailable in this historical record"), "",
                        "MISSING / UNCERTAIN EVIDENCE", *assessment.get("missing_evidence", []), "",
                        "RESPONSE DECISION", assessment.get("response_reason", "Not recorded in this historical record"), "",
                        "MEASURED FEATURES", json.dumps(assessment.get("features", {}), indent=2, ensure_ascii=False), "",
                        "EXPERIMENTAL CONFIGURATION", json.dumps(assessment.get("config", {}), indent=2, ensure_ascii=False)])
        content.append("Risk candidate for safety review: " + str(assessment["eligible_for_containment"]))
        details.setPlainText("\n".join(content))
        layout.addWidget(details)
        layout.addWidget(button("Close", dialog.accept, "primary"))
        dialog.exec()

    def export_evidence(self) -> None:
        path, selected_filter = QFileDialog.getSaveFileName(self, "Export local evidence", "ciphersentry-evidence.json", "JSON evidence (*.json);;CSV events (*.csv)")
        if not path:
            return
        target = Path(path)
        if not target.suffix:
            target = target.with_suffix(".csv" if "CSV" in selected_filter else ".json")
        try:
            self.controller.export(target)
        except (OSError, ValueError) as exc:
            self.show_message(f"Export failed: {exc}", error=True)

    def save_policy(self) -> None:
        try:
            config = {"window_seconds": self.window_seconds.value(),
                      "uncertain_threshold": self.uncertain_threshold.value(),
                      "high_threshold": self.threshold.value(),
                      "weights": {key: widget.value() for key, widget in self.weight_controls.items()},
                      "enabled_indicators": [key for key, widget in self.indicator_enabled.items() if widget.isChecked()]}
            self.controller.save_settings(self.threshold.value(), self.auto_contain.isChecked(), risk_config=config)
        except (OSError, ValueError) as exc:
            self.show_message(f"Could not save policy: {exc}", error=True)

    def show_message(self, text: str, error: bool = False) -> None:
        self.toast.setText(text)
        self.toast.setStyleSheet(toast_style(error))
        self.toast.show()

    def closeEvent(self, event: QCloseEvent) -> None:
        self.refresh_timer.stop()
        self.controller.close()
        event.accept()
