"""Small, vector-painted desktop widgets; every plotted value is supplied by the app."""

from __future__ import annotations

from collections import deque
import time

from PySide6.QtCore import QPointF, QRectF, QSize, Qt, Signal
from PySide6.QtGui import (
    QBrush, QColor, QFont, QFontMetrics, QLinearGradient, QPainter, QPainterPath, QPen, QTextOption,
)
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from . import assets
from .theme import (
    ACCENTS, BORDER, MINT, MUTED, NAV_ITEM_HEIGHT, RISK_HIGH, RISK_LOW, RISK_UNCERTAIN, TEXT, UNSCORED,
    CYAN, VIOLET, mix,
)


def _qcolor(color: str, alpha: int = 255) -> QColor:
    result = QColor(color)
    result.setAlpha(alpha)
    return result


def _path(points: list[tuple[float, float]], close: bool = False) -> QPainterPath:
    shape = QPainterPath(QPointF(*points[0]))
    for point in points[1:]:
        shape.lineTo(QPointF(*point))
    if close:
        shape.closeSubpath()
    return shape


def draw_icon(painter: QPainter, name: str, color: str = MUTED) -> None:
    """Draw a 24 x 24 line icon using the painter's current transform."""
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(QPen(QColor(color), 1.65, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    painter.setBrush(Qt.BrushStyle.NoBrush)
    if name == "shield":
        painter.drawPath(_path([(12, 2.7), (20, 6), (19.3, 13), (17, 17.5), (12, 21), (7, 17.5), (4.7, 13), (4, 6)], True))
        painter.drawPath(_path([(8.5, 11.7), (11, 14.2), (15.8, 9.3)]))
    elif name == "grid":
        for x, y in [(4, 4), (14, 4), (4, 14), (14, 14)]:
            painter.drawRoundedRect(QRectF(x, y, 6, 6), 1, 1)
    elif name == "activity":
        painter.drawPath(_path([(2.5, 12), (6.7, 12), (9.7, 5), (13.4, 19), (16.8, 10), (19, 12), (21.5, 12)]))
    elif name == "flask":
        painter.drawLine(QPointF(9, 3), QPointF(15, 3))
        painter.drawPath(_path([(10, 3), (10, 10), (4.8, 18.5), (5.8, 21), (18.2, 21), (19.2, 18.5), (14, 10), (14, 3)]))
        painter.drawLine(QPointF(8, 15), QPointF(16, 15))
        painter.drawEllipse(QPointF(11, 18), 0.5, 0.5)
    elif name == "settings":
        painter.drawEllipse(QPointF(12, 12), 6.4, 6.4)
        painter.drawEllipse(QPointF(12, 12), 2.5, 2.5)
        for angle in range(0, 360, 45):
            painter.save()
            painter.translate(12, 12)
            painter.rotate(angle)
            painter.drawLine(QPointF(0, -8), QPointF(0, -10))
            painter.restore()
    elif name == "download":
        painter.drawPath(_path([(12, 3), (12, 15)]))
        painter.drawPath(_path([(7.5, 10.5), (12, 15), (16.5, 10.5)]))
        painter.drawPath(_path([(4, 16), (4, 20), (20, 20), (20, 16)]))
    elif name == "folder":
        painter.drawPath(_path([(3, 7), (3, 19), (21, 19), (21, 7), (12, 7), (10, 4), (3, 4), (3, 7)], True))
        painter.drawLine(QPointF(3, 9), QPointF(21, 9))
    elif name in {"arrow", "chevron"}:
        if name == "arrow":
            painter.drawLine(QPointF(4, 12), QPointF(20, 12))
            painter.drawPath(_path([(15, 7), (20, 12), (15, 17)]))
        else:
            painter.drawPath(_path([(9, 6), (15, 12), (9, 18)]))
    elif name == "play":
        painter.drawPath(_path([(8, 4), (20, 12), (8, 20)], True))
    elif name == "pause":
        painter.drawRoundedRect(QRectF(6, 4, 3.5, 16), 0.8, 0.8)
        painter.drawRoundedRect(QRectF(14.5, 4, 3.5, 16), 0.8, 0.8)
    elif name == "stop":
        painter.drawRoundedRect(QRectF(5, 5, 14, 14), 2, 2)
    elif name == "cpu":
        painter.drawRoundedRect(QRectF(6, 6, 12, 12), 2, 2)
        painter.drawRect(QRectF(9, 9, 6, 6))
        for v in (8, 12, 16):
            painter.drawLine(QPointF(v, 3), QPointF(v, 6))
            painter.drawLine(QPointF(v, 18), QPointF(v, 21))
            painter.drawLine(QPointF(3, v), QPointF(6, v))
            painter.drawLine(QPointF(18, v), QPointF(21, v))
    elif name == "file":
        painter.drawPath(_path([(6, 3), (14, 3), (19, 8), (19, 21), (6, 21)], True))
        painter.drawPath(_path([(14, 3), (14, 8), (19, 8)]))
        painter.drawLine(QPointF(9, 12), QPointF(16, 12))
        painter.drawLine(QPointF(9, 16), QPointF(14, 16))
    elif name == "check":
        painter.drawPath(_path([(5, 12), (10, 17), (19, 7)]))
    else:
        painter.drawEllipse(QPointF(12, 12), 8, 8)
        painter.drawLine(QPointF(12, 7), QPointF(12, 13))
        painter.drawPoint(QPointF(12, 17))


class Icon(QWidget):
    """A 24-unit line icon.

    ``name`` is the painted icon used historically. When ``asset`` names an
    allowlisted design SVG, that SVG is rendered (recoloured to ``color``);
    if the asset is unavailable the painted ``name`` icon is drawn instead.
    """

    def __init__(self, name: str, size: int = 22, color: str = MUTED, parent: QWidget | None = None,
                 asset: str | None = None):
        super().__init__(parent)
        self.name = name
        self.asset = asset
        self.color = color
        self._renderer = None
        self.setFixedSize(size, size)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self._load()

    def _load(self) -> None:
        self._renderer = assets.renderer(assets.icon_svg(self.asset, self.color)) if self.asset else None

    @property
    def uses_asset(self) -> bool:
        return self._renderer is not None

    def set_color(self, color: str) -> None:
        if color != self.color:
            self.color = color
            self._load()
            self.update()

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        if self._renderer is not None:
            self._renderer.render(painter, QRectF(0, 0, self.width(), self.height()))
            return
        painter.scale(self.width() / 24, self.height() / 24)
        draw_icon(painter, self.name, self.color)


class ShieldMark(QWidget):
    """The painted shield graphic (kept on the Overview hero until M7-B.2)."""

    def __init__(self, size: int = 44, parent: QWidget | None = None):
        super().__init__(parent)
        self.setFixedSize(size, size)

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(QPen(_qcolor(MINT, 90), 1))
        painter.setBrush(_qcolor(MINT, 36))
        painter.drawRoundedRect(QRectF(0.5, 0.5, self.width() - 1, self.height() - 1), 11, 11)
        painter.translate(self.width() * 0.19, self.height() * 0.19)
        painter.scale(self.width() * 0.62 / 24, self.height() * 0.62 / 24)
        draw_icon(painter, "shield", MINT)


class StatCard(QFrame):
    # ``compact`` (M7-B.3 UX1, opt-in): less padding and a smaller value for the File Activity and
    # Security Alerts count cards, with a larger caption for the scope text. The default (B.2
    # Overview) is unchanged.
    TONES = {"uncertain": RISK_UNCERTAIN, "high": RISK_HIGH}

    def __init__(self, title: str, value: str, caption: str, icon: str = "activity", parent: QWidget | None = None,
                 asset: str | None = None, compact: bool = False):
        super().__init__(parent)
        self.setProperty("card", True)
        self._value_size = 24 if compact else 28
        self.value_tone = ""
        self.setMinimumHeight(96 if compact else 116)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(*((16, 11, 16, 11) if compact else (18, 15, 18, 14)))
        layout.setSpacing(4 if compact else 7)
        top = QHBoxLayout()
        self.title_label = QLabel(title.upper())
        self.title_label.setObjectName("eyebrow")
        top.addWidget(self.title_label)
        top.addStretch()
        # ``asset`` (optional, M7-B.3) renders an allowlisted design icon; ``icon`` stays the painted fallback.
        top.addWidget(Icon(icon, 18, MUTED, asset=asset))
        layout.addLayout(top)
        value_row = QHBoxLayout()
        value_row.setSpacing(5)
        self.value_label = QLabel(value)
        self.value_label.setStyleSheet(f"font-size: {self._value_size}px; font-weight: 650; color: {TEXT};")
        value_row.addWidget(self.value_label, 0, Qt.AlignmentFlag.AlignBottom)
        # Scale beside the value (e.g. "/ 100"); hidden when empty.
        self.suffix_label = QLabel("")
        self.suffix_label.setStyleSheet(f"font-size: 13px; color: {MUTED}; padding-bottom: 5px;")
        self.suffix_label.hide()
        value_row.addWidget(self.suffix_label, 0, Qt.AlignmentFlag.AlignBottom)
        value_row.addStretch()
        layout.addLayout(value_row)
        self.caption_label = QLabel(caption)
        self.caption_label.setObjectName("muted")
        self.caption_label.setStyleSheet(f"font-size: {11 if compact else 10}px; color: {MUTED};")
        self.caption_label.setWordWrap(True)
        layout.addWidget(self.caption_label)
        # Optional emphasised detail line (the risk card's assessment source); hidden when empty.
        self.detail_label = QLabel("")
        self.detail_label.setObjectName("statDetail")
        self.detail_label.setWordWrap(True)
        self.detail_label.hide()
        layout.addWidget(self.detail_label)

    def set_value(self, value: str, caption: str | None = None) -> None:
        self.value_label.setText(value)
        if caption is not None:
            self.caption_label.setText(caption)
        self._describe()

    def set_suffix(self, text: str) -> None:
        self.suffix_label.setText(text)
        self.suffix_label.setVisible(bool(text))
        self._describe()

    def set_detail(self, text: str) -> None:
        self.detail_label.setText(text)
        self.detail_label.setVisible(bool(text))
        self._describe()

    def set_value_tone(self, tone: str = "") -> None:
        """Colour the count with an existing risk colour ("uncertain" or "high"); "" is neutral.
        Colour is secondary: the title, icon and caption carry the meaning (M7-B.3 UX2).
        Separate from ``set_tone`` (the B.2 risk card's border tone), which is unchanged."""
        tone = tone if tone in self.TONES else ""
        if tone != self.value_tone:
            self.value_tone = tone
            self.value_label.setStyleSheet(f"font-size: {self._value_size}px; font-weight: 650; "
                                           f"color: {self.TONES.get(tone, TEXT)};")

    def _describe(self) -> None:
        value = self.value_label.text()
        if self.suffix_label.text():
            value += " " + self.suffix_label.text()
        parts = [value, self.caption_label.text()] + ([self.detail_label.text()] if self.detail_label.text() else [])
        self.setAccessibleName(self.title_label.text().title())
        self.setAccessibleDescription(" · ".join(parts))

    def set_tone(self, tone: str) -> None:
        """Border tone for the risk card ("none", "low", "uncertain", "high");
        always paired with the level text, never colour alone."""
        if self.property("tone") != tone:
            self.setProperty("tone", tone)
            self.style().unpolish(self)
            self.style().polish(self)


GAP_FILL_ALPHA = 30
GAP_HATCH_ALPHA = 80


def paint_gap_fill(painter: QPainter, rect: QRectF) -> None:
    """Shaded, hatched fill marking time without a current assessment (chart and legend)."""
    painter.fillRect(rect, _qcolor(UNSCORED, GAP_FILL_ALPHA))
    painter.fillRect(rect, QBrush(_qcolor(UNSCORED, GAP_HATCH_ALPHA), Qt.BrushStyle.BDiagPattern))


class RiskChart(QWidget):
    """A bounded 60-second plot of real assessment scores.

    A ``None`` sample means "no current assessment": it is drawn as a labelled
    gap, never as zero, and no line or fill crosses it. Threshold lines are
    drawn only from thresholds recorded with an assessment; when none are known
    the chart says so instead of substituting current settings. No placeholder
    readings are generated.
    """

    WINDOW_SECONDS = 60
    EMPTY_TEXT = "Live risk scores will appear here"
    GAP_TEXT = "No current assessment"

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setMinimumHeight(180)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.points: deque[tuple[float, int | None]] = deque(maxlen=2400)
        self.uncertain_threshold: int | None = None
        self.high_threshold: int | None = None
        self.now_override: float | None = None   # fixed clock for deterministic tests/fixtures
        self.setAccessibleName("Behavioural risk trend")
        self._describe()

    def _now(self) -> float:
        return time.time() if self.now_override is None else self.now_override

    def add_point(self, score: int | None, timestamp: float | None = None) -> None:
        timestamp = self._now() if timestamp is None else timestamp
        self.points.append((timestamp, None if score is None else min(100, max(0, int(score)))))
        while self.points and self.points[0][0] < timestamp - self.WINDOW_SECONDS:
            self.points.popleft()
        self._describe()
        self.update()

    def set_thresholds(self, uncertain: int | None, high: int | None) -> None:
        if uncertain is None or high is None:
            uncertain = high = None
        if (uncertain, high) != (self.uncertain_threshold, self.high_threshold):
            self.uncertain_threshold, self.high_threshold = uncertain, high
            self._describe()
            self.update()

    def clear(self) -> None:
        self.points.clear()
        self.set_thresholds(None, None)
        self._describe()
        self.update()

    def visible_runs(self, now: float | None = None) -> list[tuple[str, float, float, list[tuple[float, int | None]]]]:
        """Consecutive visible samples grouped as ("score" | "gap", start, end, samples).

        A gap run ends where the next scored sample starts (or now)."""
        now = self._now() if now is None else now
        samples = [(ts, score) for ts, score in self.points if now - self.WINDOW_SECONDS <= ts <= now + 1]
        runs: list[tuple[str, float, float, list]] = []
        for ts, score in samples:
            kind = "gap" if score is None else "score"
            if runs and runs[-1][0] == kind:
                runs[-1][3].append((ts, score))
            else:
                runs.append((kind, ts, ts, [(ts, score)]))
        result = []
        for index, (kind, start, _end, items) in enumerate(runs):
            if kind == "gap":
                end = runs[index + 1][1] if index + 1 < len(runs) else now
            else:
                end = items[-1][0]
            result.append((kind, start, end, items))
        return result

    def _describe(self) -> None:
        runs = self.visible_runs()
        scored = [score for kind, _s, _e, items in runs if kind == "score" for _ts, score in items]
        if not scored:
            text = "No scored samples in the last 60 seconds."
        else:
            text = f"{len(scored)} scored samples in the last 60 seconds."
            text += (f" Latest sample: score {scored[-1]}." if runs[-1][0] == "score"
                     else " Latest sample: no current assessment.")
        gap_seconds = sum(end - start for kind, start, end, _items in runs if kind == "gap")
        if gap_seconds:
            text += f" {gap_seconds:.0f} seconds without an assessment, shown as a gap, not zero."
        if self.high_threshold is None:
            text += " Recorded thresholds unavailable."
        else:
            text += f" Recorded thresholds: Uncertain {self.uncertain_threshold}, High {self.high_threshold}."
        self.setAccessibleDescription(text)

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        chart = QRectF(31, 14, max(1, self.width() - 48), max(1, self.height() - 43))
        font = self.font()
        font.setPixelSize(9)
        painter.setFont(font)

        def y_for(value: float) -> float:
            return chart.bottom() - value / 100 * chart.height()

        for level in (0, 50, 100):
            painter.setPen(QPen(QColor(BORDER), 1, Qt.PenStyle.DotLine))
            painter.drawLine(QPointF(chart.left(), y_for(level)), QPointF(chart.right(), y_for(level)))
            painter.setPen(QColor(UNSCORED))
            painter.drawText(QRectF(0, y_for(level) - 7, 23, 14), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, str(level))
        if self.high_threshold is not None:
            for value, color, name in ((self.uncertain_threshold, RISK_UNCERTAIN, "Uncertain"),
                                       (self.high_threshold, RISK_HIGH, "High")):
                painter.setPen(QPen(_qcolor(color, 150), 1, Qt.PenStyle.DashLine))
                painter.drawLine(QPointF(chart.left(), y_for(value)), QPointF(chart.right(), y_for(value)))
                painter.setPen(QColor(color))
                painter.drawText(QRectF(0, y_for(value) - 7, 23, 14), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, str(value))
                painter.drawText(QRectF(chart.right() - 90, y_for(value) - 15, 88, 13),
                                 Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, f"{name} {value}")
        for fraction, label in [(0, "60s ago"), (0.25, "45s"), (0.5, "30s"), (0.75, "15s"), (1, "Now")]:
            x = chart.left() + chart.width() * fraction
            painter.setPen(QColor(UNSCORED))
            painter.drawText(QRectF(x - 24, chart.bottom() + 9, 48, 14), Qt.AlignmentFlag.AlignCenter, label)
        now = self._now()
        runs = self.visible_runs(now)
        if not any(kind == "score" for kind, *_rest in runs):
            painter.setPen(QColor(MUTED))
            font.setPixelSize(11)
            painter.setFont(font)
            painter.drawText(chart, Qt.AlignmentFlag.AlignCenter, self.EMPTY_TEXT)
            return

        def x_for(ts: float) -> float:
            return chart.left() + (ts - now + self.WINDOW_SECONDS) / self.WINDOW_SECONDS * chart.width()

        painter.save()
        painter.setClipRect(chart.adjusted(-2, -2, 2, 2))
        for kind, start, end, items in runs:
            if kind == "gap":
                band = QRectF(QPointF(x_for(start), chart.top()), QPointF(max(x_for(end), x_for(start) + 3), chart.bottom()))
                paint_gap_fill(painter, band)
                if band.width() >= 120:
                    painter.setPen(QColor(MUTED))
                    font.setPixelSize(10)
                    painter.setFont(font)
                    painter.drawText(band, Qt.AlignmentFlag.AlignCenter, self.GAP_TEXT)
                continue
            mapped = [QPointF(x_for(ts), y_for(score)) for ts, score in items]
            line = QPainterPath(mapped[0])
            for point in mapped[1:]:
                line.lineTo(point)
            fill = QPainterPath(line)
            fill.lineTo(mapped[-1].x(), chart.bottom())
            fill.lineTo(mapped[0].x(), chart.bottom())
            fill.closeSubpath()
            gradient = QLinearGradient(0, chart.top(), 0, chart.bottom())
            gradient.setColorAt(0, _qcolor(MINT, 70))
            gradient.setColorAt(1, _qcolor(MINT, 1))
            painter.fillPath(fill, gradient)
            painter.setPen(QPen(QColor(MINT), 2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawPath(line)
            if len(mapped) == 1:
                painter.setPen(Qt.PenStyle.NoPen)
                painter.setBrush(QColor(MINT))
                painter.drawEllipse(mapped[0], 2.5, 2.5)
        kind, _start, _end, items = runs[-1]
        if kind == "score":
            last = QPointF(x_for(items[-1][0]), y_for(items[-1][1]))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(_qcolor(MINT, 35))
            painter.drawEllipse(last, 7, 7)
            painter.setBrush(QColor(MINT))
            painter.drawEllipse(last, 3, 3)
        painter.restore()


class ChartLegend(QWidget):
    """Persistent legend for RiskChart; wraps onto extra rows at narrow widths.

    It explains the marks only; it carries no data and never implies that a
    threshold or sample exists."""

    ITEMS = (("score", "Observed score"), ("threshold", "Recorded thresholds"),
             ("gap", "No current assessment (gap, not zero)"))
    ROW_HEIGHT = 18
    SWATCH = 18
    TEXT_GAP = 6
    ITEM_SPACING = 18
    DESCRIPTION = ("Chart legend. Solid mint line: observed scores. Dashed lines: thresholds recorded with an "
                   "assessment, drawn only when recorded. Shaded, hatched band: time without a current assessment; "
                   "it is a gap, not a zero score.")

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        policy = QSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        policy.setHeightForWidth(True)
        self.setSizePolicy(policy)
        self.setMinimumHeight(self.ROW_HEIGHT)
        self.setAccessibleName("Chart legend")
        self.setAccessibleDescription(self.DESCRIPTION)

    def _legend_font(self) -> QFont:
        font = QFont(self.font())
        font.setPixelSize(10)
        return font

    def item_positions(self, width: int) -> tuple[list[tuple[str, str, int, int, int]], int]:
        """(kind, text, x, y, item width) per item and the total height for ``width``."""
        metrics = QFontMetrics(self._legend_font())
        x = y = 0
        placed = []
        for kind, text in self.ITEMS:
            item_width = self.SWATCH + self.TEXT_GAP + metrics.horizontalAdvance(text)
            if x > 0 and x + item_width > width:
                x, y = 0, y + self.ROW_HEIGHT
            placed.append((kind, text, x, y, item_width))
            x += item_width + self.ITEM_SPACING
        return placed, y + self.ROW_HEIGHT

    def hasHeightForWidth(self) -> bool:
        return True

    def heightForWidth(self, width: int) -> int:
        return self.item_positions(width)[1]

    def sizeHint(self) -> QSize:
        placed, _height = self.item_positions(10_000)
        return QSize(placed[-1][2] + placed[-1][4], self.ROW_HEIGHT)

    def minimumSizeHint(self) -> QSize:
        return QSize(0, self.ROW_HEIGHT)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        height = self.heightForWidth(self.width())
        if self.minimumHeight() != height:
            self.setMinimumHeight(height)

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setFont(self._legend_font())
        for kind, text, x, y, _width in self.item_positions(self.width())[0]:
            mid = y + self.ROW_HEIGHT / 2
            if kind == "score":
                painter.setPen(QPen(QColor(MINT), 2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
                painter.drawLine(QPointF(x + 1, mid), QPointF(x + self.SWATCH - 1, mid))
            elif kind == "threshold":
                half = self.SWATCH / 2
                for offset, color in ((0, RISK_UNCERTAIN), (half, RISK_HIGH)):
                    painter.setPen(QPen(QColor(color), 1.5, Qt.PenStyle.DashLine))
                    painter.drawLine(QPointF(x + offset, mid), QPointF(x + offset + half - 1, mid))
            else:
                swatch = QRectF(x, mid - 5, self.SWATCH, 10)
                paint_gap_fill(painter, swatch)
                painter.setPen(QPen(_qcolor(UNSCORED, 120), 1))
                painter.setBrush(Qt.BrushStyle.NoBrush)
                painter.drawRect(swatch)
            painter.setPen(QColor(MUTED))
            painter.drawText(QRectF(x + self.SWATCH + self.TEXT_GAP, y, 10_000, self.ROW_HEIGHT),
                             Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, text)


class RiskGauge(QWidget):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setMinimumSize(130, 130)
        self.setMaximumSize(180, 180)
        self.score = 0
        self.level = "No evidence"

    def set_score(self, score: int, level: str) -> None:
        self.score = max(0, min(100, score))
        self.level = level
        self.update()

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        size = min(self.width(), self.height()) - 20
        circle = QRectF((self.width() - size) / 2, (self.height() - size) / 2, size, size)
        painter.setPen(QPen(QColor(BORDER), 7, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        painter.drawArc(circle, 90 * 16, -360 * 16)
        color = RISK_HIGH if self.score >= getattr(self, "high_threshold", 75) else RISK_UNCERTAIN if self.score >= getattr(self, "uncertain_threshold", 40) else RISK_LOW
        painter.setPen(QPen(QColor(color), 7, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        if self.score:
            painter.drawArc(circle, 90 * 16, -int(360 * 16 * self.score / 100))
        font = self.font()
        font.setPixelSize(33)
        font.setWeight(QFont.Weight.DemiBold)
        painter.setFont(font)
        painter.setPen(QColor(TEXT))
        painter.drawText(circle.adjusted(0, -10, 0, -10), Qt.AlignmentFlag.AlignCenter, str(self.score))
        font.setPixelSize(10)
        font.setWeight(QFont.Weight.Normal)
        painter.setFont(font)
        painter.setPen(QColor(color if self.score else MUTED))
        painter.drawText(circle.adjusted(0, 42, 0, 0), Qt.AlignmentFlag.AlignCenter, self.level.upper())


class SignalMeter(QFrame):
    """One indicator meter. Keyboard focusable (Tab) with a visible focus ring;
    ``detail_requested`` carries the meter on focus-in (and on new evidence
    while focused) and ``None`` on focus-out, so the window can show the same
    measured evidence that the hover tooltip shows."""

    detail_requested = Signal(object)

    def __init__(self, name: str, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("signalMeter")
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAccessibleName(name)
        self.name = name
        self.detail = ""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 4, 6, 5)
        layout.setSpacing(6)
        top = QHBoxLayout()
        self.name_label = QLabel(name)
        self.name_label.setStyleSheet(f"font-size: 11px; color: {mix(MUTED, TEXT, 0.5)};")
        self.value_label = QLabel("0")
        self.value_label.setStyleSheet(f"font-size: 10px; color: {MUTED};")
        top.addWidget(self.name_label)
        top.addStretch()
        top.addWidget(self.value_label)
        layout.addLayout(top)
        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setValue(0)
        self.bar.setTextVisible(False)
        layout.addWidget(self.bar)

    def set_signal(self, points: int, maximum: int, detail: str, available: bool = True, value: str = "") -> None:
        self.bar.setRange(0, max(1, maximum))
        self.bar.setValue(max(0, min(points, maximum)))
        self.value_label.setText("Unavailable" if not available else "Descriptive" if maximum == 0 else f"{points} / {maximum}")
        if value:
            detail = value + "\n" + detail
        self.detail = detail
        self.setToolTip(detail)
        self.setAccessibleDescription(detail)
        if self.hasFocus():
            self.detail_requested.emit(self)

    def detail_text(self) -> str:
        """The keyboard-visible detail: indicator name, displayed value and measured evidence."""
        return f"{self.name} · {self.value_label.text()}\n{self.detail}"

    def focusInEvent(self, event) -> None:
        super().focusInEvent(event)
        self.detail_requested.emit(self)

    def focusOutEvent(self, event) -> None:
        super().focusOutEvent(event)
        self.detail_requested.emit(None)


def section_header(title: str, subtitle: str = "") -> QWidget:
    widget = QWidget()
    layout = QVBoxLayout(widget)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(5)
    title_label = QLabel(title)
    title_label.setObjectName("sectionTitle")
    layout.addWidget(title_label)
    if subtitle:
        subtitle_label = QLabel(subtitle)
        subtitle_label.setObjectName("subtitle")
        subtitle_label.setWordWrap(True)
        layout.addWidget(subtitle_label)
    return widget


# --- M7-B.1 shell components ------------------------------------------------

class BrandMark(ShieldMark):
    """The CipherSentry logo (cipher_shield.svg); falls back to the painted shield."""

    def __init__(self, size: int = 40, parent: QWidget | None = None):
        super().__init__(size, parent)
        self._renderer = assets.renderer(assets.logo_svg())
        self.setAccessibleName("CipherSentry logo")

    @property
    def uses_asset(self) -> bool:
        return self._renderer is not None

    def paintEvent(self, event) -> None:
        if self._renderer is None:
            super().paintEvent(event)
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        self._renderer.render(painter, QRectF(0, 0, self.width(), self.height()))


class NavButton(QPushButton):
    """Checkable sidebar destination. Selection is shown by tinted background,
    accent text colour, weight and a leading accent bar (never colour alone) and
    exposed as a checked state. Keyboard focus is a separate full outline."""

    def __init__(self, label: str, asset: str, fallback_icon: str, accent: str,
                 description: str = "", parent: QWidget | None = None):
        super().__init__(label, parent)
        self.setProperty("variant", "nav")
        self.setProperty("accent", accent)
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setMinimumHeight(NAV_ITEM_HEIGHT)
        self.setAccessibleName(label)
        if description:
            self.setAccessibleDescription(description)
            self.setToolTip(description)
        self._accent_color = ACCENTS.get(accent, TEXT)
        self.icon_widget = Icon(fallback_icon, 20, MUTED, parent=self, asset=asset)
        self.icon_widget.move(14, (NAV_ITEM_HEIGHT - 20) // 2)
        self.toggled.connect(self._sync_icon)

    def _sync_icon(self, checked: bool) -> None:
        self.icon_widget.set_color(self._accent_color if checked else MUTED)

    # The focus ring is shown for keyboard-originated focus only, so start-up or
    # mouse focus never looks like a second selected destination.
    _KEYBOARD_REASONS = (Qt.FocusReason.TabFocusReason, Qt.FocusReason.BacktabFocusReason,
                         Qt.FocusReason.ShortcutFocusReason)

    def _set_keyboard_focus(self, value: bool) -> None:
        if bool(self.property("keyboardFocus")) != value:
            self.setProperty("keyboardFocus", value)
            self.style().unpolish(self)
            self.style().polish(self)
            self.update()

    @property
    def keyboard_focus(self) -> bool:
        return bool(self.property("keyboardFocus"))

    def focusInEvent(self, event) -> None:
        self._set_keyboard_focus(event.reason() in self._KEYBOARD_REASONS)
        super().focusInEvent(event)

    def focusOutEvent(self, event) -> None:
        self._set_keyboard_focus(False)
        super().focusOutEvent(event)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self.icon_widget.move(14, (self.height() - self.icon_widget.height()) // 2)

    # Selected destinations also carry a short accent bar at the leading edge: a
    # shape cue that does not depend on tint contrast, and that stays distinct
    # from the full-outline keyboard focus ring.
    SELECTION_BAR_X = 5
    SELECTION_BAR_WIDTH = 3
    SELECTION_BAR_INSET = 11

    def selection_bar_rect(self) -> QRectF:
        inset = self.SELECTION_BAR_INSET
        return QRectF(self.SELECTION_BAR_X, inset, self.SELECTION_BAR_WIDTH,
                      max(0, self.height() - 2 * inset))

    def paintEvent(self, event) -> None:
        super().paintEvent(event)
        if not self.isChecked():
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(_qcolor(self._accent_color))
        painter.drawRoundedRect(self.selection_bar_rect(), 1.5, 1.5)
        painter.end()


_PILL_ICON = {"info": ("info", CYAN), "planned": ("info", VIOLET),
              "success": ("check", MINT), "warning": ("warning", RISK_UNCERTAIN),
              "neutral": ("info", UNSCORED), "danger": ("warning", RISK_HIGH)}


class StatusPill(QFrame):
    """Status shown as text + icon + colour together (never colour alone)."""

    def __init__(self, text: str, tone: str = "info", parent: QWidget | None = None):
        super().__init__(parent)
        if tone not in _PILL_ICON:
            raise ValueError(f"Unknown status tone: {tone!r}")
        self.setObjectName("statusPill")
        self.setProperty("tone", tone)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(9, 4, 11, 4)
        layout.setSpacing(6)
        asset, color = _PILL_ICON[tone]
        self.icon = Icon("info", 14, color, asset=asset)
        layout.addWidget(self.icon)
        self.text_label = QLabel(text)
        self.text_label.setObjectName("statusPillText")
        self.text_label.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.text_label)
        self.setAccessibleName(text)
        self.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)

    def set_status(self, text: str, tone: str) -> None:
        """Change text and tone together (text always accompanies the colour)."""
        if tone not in _PILL_ICON:
            raise ValueError(f"Unknown status tone: {tone!r}")
        self.text_label.setText(text)
        self.setAccessibleName(text)
        if self.property("tone") != tone:
            self.setProperty("tone", tone)
            asset, color = _PILL_ICON[tone]
            self.icon.asset = asset
            self.icon.color = color
            self.icon._load()
            self.icon.update()
            for widget in (self, self.text_label):
                widget.style().unpolish(widget)
                widget.style().polish(widget)


class EmptyState(QFrame):
    """Card for an honest empty or not-yet-implemented state. Shows only the
    supplied text; it never displays data, scores or progress."""

    def __init__(self, title: str, body: str, *, icon: str = "info", icon_color: str = MUTED,
                 pill: StatusPill | None = None, actions: list[QPushButton] | None = None,
                 parent: QWidget | None = None):
        super().__init__(parent)
        self.setProperty("card", True)
        self.setObjectName("emptyState")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(32, 30, 32, 30)
        layout.setSpacing(14)
        top = QHBoxLayout()
        top.setSpacing(12)
        top.addWidget(Icon("info", 30, icon_color, asset=icon))
        if pill is not None:
            top.addWidget(pill)
        top.addStretch()
        layout.addLayout(top)
        self.title_label = QLabel(title)
        self.title_label.setObjectName("emptyTitle")
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.title_label.setWordWrap(True)
        layout.addWidget(self.title_label)
        self.body_label = QLabel(body)
        self.body_label.setObjectName("emptyBody")
        self.body_label.setTextFormat(Qt.TextFormat.PlainText)
        self.body_label.setWordWrap(True)
        layout.addWidget(self.body_label)
        self.actions = list(actions or [])
        if self.actions:
            row = QHBoxLayout()
            row.setSpacing(12)
            for action in self.actions:
                row.addWidget(action)
            row.addStretch()
            layout.addSpacing(4)
            layout.addLayout(row)


# --- M7-B.3 read-only record presentation ---------------------------------------

class WrappingText(QTextEdit):
    """Read-only, frameless text that wraps anywhere (long paths without spaces) and
    grows to its content height. Selecting and copying gives the exact text shown."""

    def __init__(self, text: str = "", parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("kvValue")
        self.setReadOnly(True)
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setFocusPolicy(Qt.FocusPolicy.ClickFocus)
        self.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setMinimumWidth(0)
        self.document().setDocumentMargin(0)
        self.document().documentLayout().documentSizeChanged.connect(self._fit)
        self.setPlainText(text)

    def _fit(self, size=None) -> None:
        height = self.document().size().height() if size is None else size.height()
        self.setFixedHeight(max(16, int(height) + 2))

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self._fit()


class KeyValueList(QWidget):
    """Label / value rows for a stored record. Read-only: values are selectable
    text, never controls; ``set_rows`` replaces every row. A value with a long
    unbroken token (a path or fingerprint) uses ``WrappingText`` so it wraps inside
    the panel; every other value is a lightweight word-wrapped label."""

    UNBROKEN_LIMIT = 28

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self._layout = QGridLayout(self)
        self._layout.setContentsMargins(0, 0, 0, 0)
        self._layout.setHorizontalSpacing(14)
        self._layout.setVerticalSpacing(7)
        self._layout.setColumnStretch(1, 1)
        self.rows: list[tuple[str, str]] = []

    def set_rows(self, rows) -> None:
        rows = [(str(name), str(value)) for name, value in rows]
        if rows == self.rows:
            return
        while self._layout.count():
            item = self._layout.takeAt(0)
            widget = item.widget()
            if widget is not None:   # hide and detach now; deleteLater alone leaves it painted
                widget.hide()
                widget.setParent(None)
                widget.deleteLater()
        for index, (name, value) in enumerate(rows):
            key = QLabel(name)
            key.setObjectName("kvLabel")
            key.setTextFormat(Qt.TextFormat.PlainText)
            key.setWordWrap(True)
            if any(len(token) > self.UNBROKEN_LIMIT for token in value.split()):
                shown = WrappingText(value)
            else:
                shown = QLabel(value)
                shown.setObjectName("kvValue")
                shown.setTextFormat(Qt.TextFormat.PlainText)
                shown.setWordWrap(True)
                shown.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            shown.setAccessibleName(name)
            shown.setAccessibleDescription(value)
            self._layout.addWidget(key, index, 0, Qt.AlignmentFlag.AlignTop)
            self._layout.addWidget(shown, index, 1, Qt.AlignmentFlag.AlignTop)
        self.rows = rows

    def value(self, name: str) -> str | None:
        return dict(self.rows).get(name)


class EvidenceBar(QWidget):
    """One recorded indicator: name, recorded status text and, only when both the
    points and the maximum were recorded, a proportional bar. Never re-scores."""

    def __init__(self, name: str, status: str, bar: tuple[int, int] | None, detail: str = "",
                 parent: QWidget | None = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 2, 0, 2)
        layout.setSpacing(5)
        top = QHBoxLayout()
        self.name_label = QLabel(name)
        self.name_label.setTextFormat(Qt.TextFormat.PlainText)
        self.name_label.setStyleSheet(f"font-size: 12px; color: {TEXT};")
        self.status_label = QLabel(status)
        self.status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.status_label.setStyleSheet(f"font-size: 12px; color: {MUTED};")
        top.addWidget(self.name_label)
        top.addStretch()
        top.addWidget(self.status_label)
        layout.addLayout(top)
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        if bar is None:
            self.bar.hide()
        else:
            points, maximum = bar
            self.bar.setRange(0, max(1, maximum))
            self.bar.setValue(points)
        layout.addWidget(self.bar)
        self.setAccessibleName(name)
        self.setAccessibleDescription(status + (f" · {detail}" if detail else ""))
        if detail:
            self.setToolTip(detail)


# --- M7-C.1 Investigation ---------------------------------------------------------

class BlockStrip(QWidget):
    """Stored per-block comparison statuses of block-entropy-v1 evidence, one cell
    per *stored* block (at most 16 x 4 KiB). Only the statuses supplied are drawn:
    no bins, values or cells are synthesised, and an empty list draws nothing.
    Colour is a visual aid only; each cell also carries a letter, and the full
    status list is the accessible description and tooltip."""

    STATUS_STYLE = {"changed": (CYAN, "C"), "unchanged": (UNSCORED, "U"), "length_changed": (VIOLET, "L"),
                    "before_only": (MUTED, "B"), "after_only": (MINT, "A")}
    LEGEND = "C changed · U unchanged · L length changed · B before only · A after only"
    MAX_CELLS = 16

    def __init__(self, statuses, parent: QWidget | None = None):
        super().__init__(parent)
        values = statuses if isinstance(statuses, (list, tuple)) else ()
        self.statuses = tuple(str(item) for item in values[:self.MAX_CELLS])
        self.setMinimumHeight(30)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        description = "; ".join(f"block {index + 1} {status.replace('_', ' ')}"
                                for index, status in enumerate(self.statuses)) or "No stored block statuses"
        self.setAccessibleName("Stored block statuses")
        self.setAccessibleDescription(description)
        self.setToolTip(description)

    def sizeHint(self) -> QSize:
        return QSize(max(1, len(self.statuses)) * 30, 30)

    def paintEvent(self, _event) -> None:
        if not self.statuses:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        gap = 3.0
        count = len(self.statuses)
        width = min(44.0, (self.width() - gap * (count - 1)) / count)
        font = QFont(painter.font())
        font.setPixelSize(10)
        font.setBold(True)
        painter.setFont(font)
        for index, status in enumerate(self.statuses):
            color, letter = self.STATUS_STYLE.get(status, (BORDER, "?"))
            rect = QRectF(index * (width + gap), 1, width, self.height() - 2)
            painter.setPen(QPen(_qcolor(color, 230), 1))
            painter.setBrush(_qcolor(color, 70))
            painter.drawRoundedRect(rect, 4, 4)
            painter.setPen(_qcolor(TEXT))
            painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, letter)
        painter.end()
