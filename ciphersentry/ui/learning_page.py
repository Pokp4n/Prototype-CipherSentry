"""Learning Centre page (M7-C.2): six static modules, a five-question knowledge check and Sentry.

Presentation only. The page holds no controller reference and reads no records,
settings or files. Its only outward effect is ``navigate_requested``, emitted for
the allowlisted page keys in ``learning_content.LINK_TARGETS``; the window shows the
page and nothing else happens. Quiz answers live in this object's memory for the
session and are never written anywhere. Colours and fonts come from the existing
theme tokens; the violet Learn accent is applied to this page only.
"""
from __future__ import annotations

from PySide6.QtCore import QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import (
    QBoxLayout, QButtonGroup, QFrame, QGridLayout, QHBoxLayout, QLabel, QProgressBar, QPushButton, QRadioButton,
    QSizePolicy, QVBoxLayout, QWidget,
)

from . import assets
from . import learning_content as lc
from .theme import (
    BACKGROUND, BORDER, CYAN, MINT, MUTED, RADIUS_BUTTON, RADIUS_CARD, RAISED, SURFACE, TEXT, VIOLET, mix, rgba,
)
from .widgets import Icon, StatusPill

# Page-local styling: existing tokens and blends of them only, scoped by object name.
LEARNING_PAGE_STYLE = f"""
QLabel#learningEyebrow {{ color: {VIOLET}; font-size: 10px; font-weight: 600; letter-spacing: 1.4px; }}
QLabel#learningHeroTitle {{ font-size: 22px; font-weight: 600; }}
QLabel#learningHeading {{ font-size: 20px; font-weight: 600; }}
QLabel#learningCardTitle {{ font-size: 16px; font-weight: 600; }}
QLabel#learningBody {{ color: {TEXT}; font-size: 13px; }}
QLabel#learningMuted {{ color: {MUTED}; font-size: 12px; }}
QLabel#learningLevel {{ color: {VIOLET}; font-size: 11px; }}
QLabel#learningSubheading {{ font-size: 14px; font-weight: 600; }}
QLabel#learningPerspective {{ color: {MINT}; font-size: 14px; font-weight: 600; }}
QLabel#learningQuestion {{ font-size: 19px; font-weight: 600; }}
QLabel#learningSentryTitle {{ color: {VIOLET}; font-size: 16px; font-weight: 600; }}
QLabel#learningBadge {{ color: {MUTED}; font-size: 12px; background: transparent; }}
QLabel#learningBadge[active="true"] {{ color: {VIOLET}; }}
QLabel#learningMarker {{ color: {VIOLET}; font-size: 12px; font-weight: 600; }}
QLabel#learningFeedback[tone="correct"] {{ color: {MINT}; font-size: 16px; font-weight: 600; }}
QLabel#learningFeedback[tone="incorrect"] {{ color: {VIOLET}; font-size: 16px; font-weight: 600; }}
QLabel#learningPValue {{ color: {CYAN}; font-size: 26px; font-weight: 600; }}
QFrame#learningHero, QFrame#learningSentry {{ background: {rgba(VIOLET, 0.07)}; border: 1px solid {rgba(VIOLET, 0.28)};
    border-radius: {RADIUS_CARD}px; }}
QFrame#learningInset {{ background: {mix(BACKGROUND, SURFACE, 0.45)}; border: 1px solid {BORDER};
    border-radius: {RADIUS_BUTTON}px; }}
QFrame#learningTakeaway {{ background: {rgba(VIOLET, 0.08)}; border: 1px solid {rgba(VIOLET, 0.34)};
    border-radius: {RADIUS_BUTTON}px; }}
QFrame#learningExample {{ background: {SURFACE}; border: 1px solid {rgba(VIOLET, 0.60)}; border-radius: {RADIUS_CARD}px; }}
QFrame#learningStep {{ background: {mix(BACKGROUND, SURFACE, 0.45)}; border: 1px solid {mix(BORDER, MUTED, 0.30)};
    border-radius: {RADIUS_BUTTON}px; }}
QFrame#learningOption {{ background: {mix(BACKGROUND, SURFACE, 0.45)}; border: 1px solid {BORDER};
    border-radius: {RADIUS_BUTTON}px; }}
QFrame#learningOption[state="selected"] {{ border: 1px solid {VIOLET}; }}
QFrame#learningOption[state="correct"] {{ border: 1px solid {MINT}; }}
QFrame#learningOption[state="answered"] {{ border: 1px solid {VIOLET}; }}
QPushButton[learnChoice="true"] {{ text-align: left; background: {RAISED}; border: 1px solid {mix(BORDER, MUTED, 0.50)};
    padding: 8px 14px; }}
QPushButton[learnChoice="true"]:checked {{ color: {VIOLET}; background: {rgba(VIOLET, 0.14)}; border-color: {VIOLET}; }}
QPushButton[learnChoice="true"]:focus {{ border: 2px solid {MINT}; padding: 7px 13px; }}
QPushButton[learnStep="true"] {{ text-align: center; }}
QPushButton#learningExplore {{ color: {VIOLET}; }}
QRadioButton#learningRadio {{ color: {TEXT}; font-weight: 600; spacing: 8px; padding: 3px 6px;
    border: 2px solid transparent; border-radius: 6px; }}
QRadioButton#learningRadio:focus {{ border: 2px solid {MINT}; }}
QProgressBar#learningProgress {{ background: {RAISED}; border: none; border-radius: 4px; }}
QProgressBar#learningProgress::chunk {{ background: {VIOLET}; border-radius: 4px; }}
"""
# Below this page width the Sentry panel moves under the lesson and the home grid uses two columns.
SIDE_BY_SIDE_WIDTH = 1000
MASCOT_RATIO = 140 / 120         # handover viewBox 120 x 140


def _label(text: str, name: str = "learningBody", wrap: bool = True, selectable: bool = False) -> QLabel:
    result = QLabel(text)
    result.setTextFormat(Qt.TextFormat.PlainText)
    result.setWordWrap(wrap)
    if name:
        result.setObjectName(name)
    if selectable:
        result.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return result


def _heading(text: str, name: str = "learningHeading") -> QLabel:
    """A heading that can receive programmatic focus (so a view change is announced) but is
    not a Tab stop."""
    result = _label(text, name)
    result.setFocusPolicy(Qt.FocusPolicy.ClickFocus)
    result.setAccessibleName(text)
    return result


def _button(text: str, slot, variant: str = "secondary", name: str = "") -> QPushButton:
    result = QPushButton(text)
    result.setAccessibleName(text)
    result.setProperty("variant", variant)
    result.setCursor(Qt.CursorShape.PointingHandCursor)
    result.setMinimumHeight(38)
    if name:
        result.setObjectName(name)
    result.clicked.connect(slot)
    return result


def _frame(name: str = "", card: bool = False, margins=(18, 16, 18, 16), spacing: int = 10) -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    if card:
        frame.setProperty("card", True)
    if name:
        frame.setObjectName(name)
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(*margins)
    layout.setSpacing(spacing)
    return frame, layout


def _repolish(widget: QWidget) -> None:
    widget.style().unpolish(widget)
    widget.style().polish(widget)


# --- Sentry --------------------------------------------------------------------------------------

class MascotView(QWidget):
    """One approved Sentry pose, drawn from the bundled SVG at the widget's size (aspect kept).
    Decorative support for adjacent text: not focusable, no interaction; hidden if the asset is
    unavailable, while the reminder text stays."""

    def __init__(self, pose: str, width: int = 120, parent: QWidget | None = None):
        super().__init__(parent)
        self.pose = ""
        self._renderer = None
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.setAccessibleName(lc.SENTRY_NAME)
        self.set_width(width)
        self.set_pose(pose)

    def set_width(self, width: int) -> None:
        self.setFixedSize(width, round(width * MASCOT_RATIO))

    def set_pose(self, pose: str) -> None:
        if pose == self.pose:
            return
        self.pose = pose
        self._renderer = assets.renderer(assets.mascot_svg(pose))
        self.setAccessibleDescription(lc.POSE_DESCRIPTIONS.get(pose, ""))
        self.setVisible(self._renderer is not None)
        self.update()

    @property
    def uses_asset(self) -> bool:
        return self._renderer is not None

    def paintEvent(self, _event) -> None:
        if self._renderer is None:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        width = min(self.width(), self.height() / MASCOT_RATIO)
        height = width * MASCOT_RATIO
        self._renderer.render(painter, QRectF((self.width() - width) / 2, (self.height() - height) / 2, width, height))


class SentryPanel(QFrame):
    """'Sentry's reminder': a fixed reminder beside the lesson (wide) or a strip under it (compact)."""

    def __init__(self, pose: str, text: str, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("learningSentry")
        self.setAccessibleName(lc.SENTRY_TITLE)
        self.box = QBoxLayout(QBoxLayout.Direction.TopToBottom, self)
        self.box.setContentsMargins(18, 18, 18, 18)
        self.box.setSpacing(14)
        self.mascot = MascotView(pose, 120)
        self.title = _label(lc.SENTRY_TITLE, "learningSentryTitle", wrap=False)
        self.text = _label(text, "learningBody")
        text_box = QVBoxLayout()
        text_box.setSpacing(6)
        text_box.addWidget(self.title)
        text_box.addWidget(self.text)
        text_box.addStretch()
        self.box.addWidget(self.mascot, 0, Qt.AlignmentFlag.AlignHCenter)
        self.box.addLayout(text_box, 1)
        self.compact = None
        self.set_compact(False)

    def set_pose(self, pose: str) -> None:
        self.mascot.set_pose(pose)

    def set_text(self, text: str) -> None:
        self.text.setText(text)

    def set_compact(self, compact: bool) -> None:
        if compact == self.compact:
            return
        self.compact = compact
        self.box.setDirection(QBoxLayout.Direction.LeftToRight if compact else QBoxLayout.Direction.TopToBottom)
        self.mascot.set_width(64 if compact else 120)
        self.box.setAlignment(self.mascot, Qt.AlignmentFlag.AlignTop if compact else Qt.AlignmentFlag.AlignHCenter)
        if compact:
            self.setMinimumWidth(0)
            self.setMaximumWidth(16777215)
        else:
            self.setFixedWidth(300)


# --- shared pieces -------------------------------------------------------------------------------

class Disclosure(QWidget):
    """A collapsed section: a 'Show …' button and a body that appears below it."""

    def __init__(self, noun: str, body: QWidget, parent: QWidget | None = None):
        super().__init__(parent)
        self.noun = noun
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        self.toggle = _button(f"Show {noun}", self._toggle, "ghost")
        self.toggle.setAccessibleName(f"Show {noun}")
        row = QHBoxLayout()
        row.addWidget(self.toggle)
        row.addStretch()
        layout.addLayout(row)
        self.body = body
        layout.addWidget(body)
        body.setVisible(False)

    @property
    def expanded(self) -> bool:
        return not self.body.isHidden()

    def set_expanded(self, shown: bool) -> None:
        self.body.setVisible(shown)
        verb = "Hide" if shown else "Show"
        self.toggle.setText(f"{verb} {self.noun}")
        self.toggle.setAccessibleName(f"{verb} {self.noun}")

    def _toggle(self) -> None:
        self.set_expanded(not self.expanded)


class ChoiceButton(QPushButton):
    """A selectable card row (stage, indicator or topic): text plus an optional right-hand badge."""

    def __init__(self, text: str, badge: str = "", accessible: str = "", parent: QWidget | None = None):
        super().__init__(text, parent)
        self.setProperty("learnChoice", True)
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMinimumHeight(40)
        self.setAccessibleName(accessible or text)
        self.badge = None
        if badge:
            self.badge = _label(badge, "learningBadge", wrap=False)
            self.badge.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
            row = QHBoxLayout(self)
            row.setContentsMargins(14, 0, 14, 0)
            row.addStretch()
            row.addWidget(self.badge)
            self.toggled.connect(self._sync_badge)

    def _sync_badge(self, checked: bool) -> None:
        self.badge.setProperty("active", bool(checked))
        _repolish(self.badge)

    def sizeHint(self) -> QSize:
        hint = super().sizeHint()
        if self.badge is not None:
            hint.setWidth(hint.width() + self.badge.sizeHint().width() + 24)
        return hint


def _choice_group(buttons: list[QPushButton], slot) -> QButtonGroup:
    group = QButtonGroup()
    group.setExclusive(True)
    for index, button in enumerate(buttons):
        group.addButton(button, index)
    group.idClicked.connect(slot)
    return group


class StepRow(QWidget):
    """Numbered steps drawn as native cards (replaces the handover SVG illustrations, LC-OD-5)."""

    def __init__(self, steps: tuple[str, ...], name: str, parent: QWidget | None = None):
        super().__init__(parent)
        self.setAccessibleName(f"{name}: " + "; ".join(f"{i + 1} {s}" for i, s in enumerate(steps)))
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(8)
        for index, step in enumerate(steps):
            frame, layout = _frame("learningStep", margins=(8, 8, 8, 8), spacing=2)
            number = _label(f"{index + 1:02d}", "learningLevel", wrap=False)
            number.setAlignment(Qt.AlignmentFlag.AlignHCenter)
            text = _label(step, "learningBody")
            text.setAlignment(Qt.AlignmentFlag.AlignHCenter)
            layout.addWidget(number)
            layout.addWidget(text)
            row.addWidget(frame, 1)


class ExampleFrame(QFrame):
    """An educational example: violet frame, the fixed EXAMPLE label and the illustrative-values note."""

    def __init__(self, title: str, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("learningExample")
        self.setAccessibleName(f"{lc.EXAMPLE_PILL}: {title}")
        self.layout_ = QVBoxLayout(self)
        self.layout_.setContentsMargins(16, 14, 16, 14)
        self.layout_.setSpacing(10)
        top = QHBoxLayout()
        top.addWidget(StatusPill(lc.EXAMPLE_PILL, "planned"))
        top.addStretch()
        self.layout_.addLayout(top)
        self.layout_.addWidget(_label(title, "learningSubheading"))
        self.layout_.addWidget(_label(lc.EXAMPLE_NOTE, "learningMuted"))


class ExampleBlockGrid(QWidget):
    """Illustrative per-block entropy values (16 x 4 KiB, before and after). Every cell prints its
    value; display bins are a visual aid with a text legend; the full cell list is the accessible
    description. These values are fixed constants, never measurements, and carry no comparison
    statuses (LC-OD-3): statuses are stored evidence, shown for real records in Investigation only."""

    LABEL_WIDTH = 58
    MIN_CELL = 36
    ROW = 30
    GAP = 4
    ROWS = ("Before", "After")

    def __init__(self, example: lc.BlockExample, parent: QWidget | None = None):
        super().__init__(parent)
        self.example = example
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        cells = "; ".join(f"Example block {i + 1}: before {b:.2f}, after {a:.2f}"
                          for i, (b, a) in enumerate(zip(example.before, example.after)))
        self.setAccessibleName("Example block entropy values")
        self.setAccessibleDescription(cells)
        self.setToolTip("Illustrative values only")

    def _per_row(self, width: int) -> int:
        count = len(self.example.before)
        return count if (width - self.LABEL_WIDTH) / count >= self.MIN_CELL else (count + 1) // 2

    def hasHeightForWidth(self) -> bool:
        return True

    def heightForWidth(self, width: int) -> int:
        groups = -(-len(self.example.before) // self._per_row(width))
        return groups * (18 + len(self.ROWS) * (self.ROW + self.GAP)) + (groups - 1) * 10 + 4

    def sizeHint(self) -> QSize:
        return QSize(self.LABEL_WIDTH + 16 * 44, self.heightForWidth(self.LABEL_WIDTH + 16 * 44))

    def minimumSizeHint(self) -> QSize:
        width = self.LABEL_WIDTH + 8 * self.MIN_CELL
        return QSize(width, self.heightForWidth(width))

    def cell_text(self, row: int, index: int) -> str:
        """The value printed in a cell: row 0 before, row 1 after."""
        return f"{(self.example.before, self.example.after)[row][index]:.2f}"

    def _fill(self, value: float) -> tuple[QColor, QColor]:
        low, high = self.example.bins
        if value >= high:
            return QColor(VIOLET), QColor(BACKGROUND)
        if value >= low:
            return QColor(mix(SURFACE, CYAN, 0.42)), QColor(TEXT)
        return QColor(mix(SURFACE, CYAN, 0.20)), QColor(TEXT)

    def paintEvent(self, _event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        width = self.width() - 4
        per_row = self._per_row(width)
        cell = (width - self.LABEL_WIDTH) / per_row
        font = QFont(self.font())
        font.setPixelSize(11)
        painter.setFont(font)
        rows = tuple(zip(self.ROWS, (self.example.before, self.example.after)))
        y = 2.0
        total = len(self.example.before)
        for start in range(0, total, per_row):
            stop = min(total, start + per_row)
            painter.setPen(QColor(MUTED))
            for index in range(start, stop):
                x = 2 + self.LABEL_WIDTH + (index - start) * cell
                painter.drawText(QRectF(x, y, cell, 16), Qt.AlignmentFlag.AlignCenter, str(index + 1))
            y += 18
            for row, (label, values) in enumerate(rows):
                painter.setPen(QColor(MUTED))
                painter.drawText(QRectF(2, y, self.LABEL_WIDTH - 6, self.ROW),
                                 Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, label)
                for index in range(start, stop):
                    rect = QRectF(2 + self.LABEL_WIDTH + (index - start) * cell + 2, y, cell - 4, self.ROW)
                    fill, ink = self._fill(values[index])
                    text = self.cell_text(row, index)
                    painter.setPen(Qt.PenStyle.NoPen)
                    painter.setBrush(fill)
                    painter.drawRoundedRect(rect, 5, 5)
                    painter.setPen(ink)
                    painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, text)
                y += self.ROW + self.GAP
            y += 10
        if self.hasFocus():
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.setPen(QPen(QColor(MINT), 2))
            painter.drawRoundedRect(QRectF(1, 1, self.width() - 2, self.height() - 2), 6, 6)

    def focusInEvent(self, event) -> None:
        super().focusInEvent(event)
        self.update()

    def focusOutEvent(self, event) -> None:
        super().focusOutEvent(event)
        self.update()


# --- views -----------------------------------------------------------------------------------------

class LessonView(QWidget):
    """A lesson-style view: a content card plus a Sentry panel (side by side, or stacked)."""

    def __init__(self, pose: str, reminder: str, parent: QWidget | None = None):
        super().__init__(parent)
        self.body = QBoxLayout(QBoxLayout.Direction.LeftToRight, self)
        self.body.setContentsMargins(0, 0, 0, 0)
        self.body.setSpacing(16)
        self.card, self.content = _frame(card=True, margins=(22, 20, 22, 20), spacing=12)
        self.sentry = SentryPanel(pose, reminder)
        self.body.addWidget(self.card, 1)
        self.body.addWidget(self.sentry)
        self.body.setAlignment(self.sentry, Qt.AlignmentFlag.AlignTop)
        self.body.setAlignment(self.card, Qt.AlignmentFlag.AlignTop)
        self.heading: QLabel | None = None

    def set_wide(self, wide: bool) -> None:
        direction = QBoxLayout.Direction.LeftToRight if wide else QBoxLayout.Direction.TopToBottom
        if self.body.direction() != direction:
            self.body.setDirection(direction)
        self.sentry.set_compact(not wide)

    @property
    def side_by_side(self) -> bool:
        return self.body.direction() == QBoxLayout.Direction.LeftToRight


class ModuleView(LessonView):
    """One of the six modules."""

    def __init__(self, module: lc.Module, open_link, go_home, go_module, parent: QWidget | None = None):
        super().__init__(module.pose, module.sentry, parent)
        self.module = module
        self.setAccessibleName(f"{module.eyebrow}: {module.title}")
        c = self.content
        c.addWidget(_label(module.eyebrow, "learningEyebrow", wrap=False))
        self.heading = _heading(module.title)
        c.addWidget(self.heading)
        c.addWidget(_label(module.subtitle[:1].upper() + module.subtitle[1:], "learningLevel"))
        c.addWidget(_label(f"{lc.OBJECTIVE}: {module.objective}", "learningMuted"))
        for paragraph in module.paragraphs:
            c.addWidget(_label(paragraph, selectable=True))
        self.stage_buttons: list[ChoiceButton] = []
        self.indicator_buttons: list[ChoiceButton] = []
        self.topic_buttons: list[ChoiceButton] = []
        self.examples: list[ExampleFrame] = []
        self.historical: Disclosure | None = None
        if module.visual:
            self._visual(module)
        if module.stages:
            self._stages(module)
        if module.indicators:
            self._indicators(module)
        if module.topics:
            self._topics(module)
        if module.checklist:
            self._checklist(module)
        if module.loop:
            self._loop(module)
        for paragraph in module.after:
            c.addWidget(_label(paragraph, selectable=True))
        takeaway, layout = _frame("learningTakeaway", margins=(14, 12, 14, 12), spacing=4)
        takeaway.setAccessibleName(f"{lc.TAKEAWAY}: {module.takeaway}")
        layout.addWidget(_label(lc.TAKEAWAY.upper(), "learningEyebrow", wrap=False))
        layout.addWidget(_label(module.takeaway, selectable=True))
        c.addWidget(takeaway)
        self.link_buttons: list[QPushButton] = []
        for link in module.links:
            button = _button(link.text, lambda _=False, t=link.target: open_link(t))
            button.setAccessibleName(link.text)
            button.setAccessibleDescription(link.caption)
            self.link_buttons.append(button)
            row = QHBoxLayout()
            row.setSpacing(12)
            row.addWidget(button)
            row.addWidget(_label(link.caption, "learningMuted"), 1)
            c.addLayout(row)
        sources = QWidget()
        sources_layout = QVBoxLayout(sources)
        sources_layout.setContentsMargins(0, 0, 0, 0)
        sources_layout.setSpacing(4)
        for source in module.sources:
            sources_layout.addWidget(_label(f"• {source.text}", "learningMuted", selectable=True))
        sources_layout.addWidget(_label(lc.SOURCES_NOTE, "learningMuted"))
        self.sources = Disclosure("sources", sources)
        c.addWidget(self.sources)
        footer = QHBoxLayout()
        footer.setSpacing(10)
        self.back_button = _button(lc.BACK, lambda: go_home(module.number), "ghost")
        footer.addWidget(self.back_button)
        footer.addStretch()
        self.previous_button = self.next_button = None
        if module.number > 1:
            self.previous_button = _button("Previous module", lambda: go_module(module.number - 1))
            self.previous_button.setAccessibleName(f"Previous module: {lc.MODULES[module.number - 2].title}")
            footer.addWidget(self.previous_button)
        if module.number < len(lc.MODULES):
            self.next_button = _button("Next module", lambda: go_module(module.number + 1))
            self.next_button.setAccessibleName(f"Next module: {lc.MODULES[module.number].title}")
            footer.addWidget(self.next_button)
        c.addLayout(footer)

    # -- module-specific parts --
    def _visual(self, module: lc.Module) -> None:
        row = QHBoxLayout()
        row.setSpacing(24)
        for icon, caption in module.visual:
            box = QVBoxLayout()
            box.setSpacing(6)
            box.addWidget(Icon("file" if icon == "file" else "shield", 40, VIOLET, asset=icon), 0,
                          Qt.AlignmentFlag.AlignHCenter)
            box.addWidget(_label(caption, "learningMuted", wrap=False), 0, Qt.AlignmentFlag.AlignHCenter)
            row.addLayout(box)
        row.addStretch()
        self.content.addLayout(row)

    def _stages(self, module: lc.Module) -> None:
        strip = QHBoxLayout()
        strip.setSpacing(8)
        total = len(module.stages)
        for index, stage in enumerate(module.stages):
            button = ChoiceButton(f"{index + 1:02d}\n{stage.short}",
                                  accessible=f"Stage {index + 1} of {total}: {stage.title}")
            button.setProperty("learnStep", True)
            button.setMinimumHeight(58)
            button.setMinimumWidth(100)
            self.stage_buttons.append(button)
            strip.addWidget(button, 1)
        self.stage_group = _choice_group(self.stage_buttons, self.select_stage)
        self.content.addLayout(strip)
        self.stage_title = _label("", "learningHeading")
        self.stage_marker = _label(lc.OBSERVED_MARKER, "learningLevel", wrap=False)
        self.stage_text = _label("", selectable=True)
        inset, layout = _frame("learningInset", margins=(16, 14, 16, 14), spacing=6)
        layout.addWidget(_label("Defensive perspective", "learningPerspective", wrap=False))
        self.stage_perspective = _label("", selectable=True)
        layout.addWidget(self.stage_perspective)
        for widget in (self.stage_title, self.stage_marker, self.stage_text, inset):
            self.content.addWidget(widget)
        nav = QHBoxLayout()
        self.previous_stage = _button("Previous stage", lambda: self.select_stage(self.stage_index - 1))
        self.next_stage = _button("Next stage", lambda: self.select_stage(self.stage_index + 1), "primary")
        nav.addWidget(self.previous_stage)
        nav.addStretch()
        nav.addWidget(self.next_stage)
        self.content.addLayout(nav)
        self.stage_index = -1
        self.select_stage(0)

    def select_stage(self, index: int) -> None:
        stages = self.module.stages
        index = max(0, min(len(stages) - 1, index))
        self.stage_index = index
        stage = stages[index]
        self.stage_buttons[index].setChecked(True)
        self.stage_title.setText(stage.title)
        self.stage_marker.setVisible(stage.observed)
        self.stage_text.setText(stage.text)
        self.stage_perspective.setText(stage.perspective)
        self.previous_stage.setEnabled(index > 0)
        self.next_stage.setEnabled(index < len(stages) - 1)

    def _indicators(self, module: lc.Module) -> None:
        for item in module.indicators:
            button = ChoiceButton(item.name, item.badge, f"{item.name}, {item.badge.lower()}")
            self.indicator_buttons.append(button)
            self.content.addWidget(button)
        self.indicator_group = _choice_group(self.indicator_buttons, self.select_indicator)
        self.indicator_title = _label("", "learningHeading")
        self.indicator_shows = _label("", selectable=True)
        self.indicator_measures = _label("", selectable=True)
        self.indicator_limitation = _label("", selectable=True)
        # Core text and limitation always visible; "How CipherSentry measures it" is a technical note
        # behind "Show technical note" (documents 03 and 07: progressive disclosure).
        self.content.addWidget(self.indicator_title)
        for heading, value in ((lc.SHOWS_LABEL, self.indicator_shows), (lc.LIMITATION_LABEL, self.indicator_limitation)):
            self.content.addWidget(_label(heading, "learningSubheading", wrap=False))
            self.content.addWidget(value)
        measures = QWidget()
        measures_layout = QVBoxLayout(measures)
        measures_layout.setContentsMargins(0, 0, 0, 0)
        measures_layout.setSpacing(4)
        measures_layout.addWidget(_label(lc.MEASURES_LABEL, "learningSubheading", wrap=False))
        measures_layout.addWidget(self.indicator_measures)
        self.technical = Disclosure(lc.TECHNICAL_NOTE, measures)
        self.content.addWidget(self.technical)
        self.indicator_index = -1
        self.select_indicator(0)

    def select_indicator(self, index: int) -> None:
        item = self.module.indicators[index]
        self.indicator_index = index
        self.indicator_buttons[index].setChecked(True)
        self.indicator_title.setText(item.name)
        self.indicator_shows.setText(item.shows)
        self.indicator_limitation.setText(item.limitation)
        self.indicator_measures.setText(item.measures)

    def _topics(self, module: lc.Module) -> None:
        row = QHBoxLayout()
        row.setSpacing(8)
        for topic in module.topics:
            button = ChoiceButton(topic.title, accessible=f"Topic: {topic.title}")
            button.setProperty("learnStep", True)
            self.topic_buttons.append(button)
            row.addWidget(button, 1)
        self.topic_group = _choice_group(self.topic_buttons, self.select_topic)
        self.content.addLayout(row)
        self.topic_panels: list[QWidget] = []
        for topic in module.topics:
            panel = QWidget()
            layout = QVBoxLayout(panel)
            layout.setContentsMargins(0, 4, 0, 4)
            layout.setSpacing(10)
            layout.addWidget(_label(topic.title, "learningHeading"))
            for paragraph in topic.paragraphs:
                layout.addWidget(_label(paragraph, selectable=True))
            if topic.coverage:
                layout.addWidget(StepRow(topic.coverage, "Sample coverage"))
            if topic.block_example:
                layout.addWidget(self._block_example(topic.block_example))
            if topic.chi_example:
                layout.addWidget(self._chi_example(topic.chi_example))
            if topic.historical:
                layout.addWidget(self._historical(topic.historical))
            panel.hide()
            self.topic_panels.append(panel)
            self.content.addWidget(panel)
        self.topic_index = -1
        self.select_topic(0)

    def select_topic(self, index: int) -> None:
        self.topic_index = index
        self.topic_buttons[index].setChecked(True)
        for position, panel in enumerate(self.topic_panels):
            panel.setVisible(position == index)

    def _block_example(self, example: lc.BlockExample) -> ExampleFrame:
        frame = ExampleFrame("Block-level entropy comparison")
        self.block_grid = ExampleBlockGrid(example)
        frame.layout_.addWidget(self.block_grid)
        frame.layout_.addWidget(_label(example.bin_note, "learningMuted"))
        for text in example.text:
            frame.layout_.addWidget(_label(text, selectable=True))
        self.examples.append(frame)
        return frame

    def _chi_example(self, example: lc.ChiExample) -> ExampleFrame:
        frame = ExampleFrame("Pearson chi-square transition")
        frame.layout_.addWidget(_label(f"Upper-tail p-value · {lc.DEGREES_OF_FREEDOM} degrees of freedom",
                                       "learningMuted"))
        cards = QHBoxLayout()
        cards.setSpacing(12)
        for side, value in (("Before", example.before_p), ("After", example.after_p)):
            card, layout = _frame("learningInset", margins=(14, 12, 14, 12), spacing=4)
            decision = lc.uniformity_text(value)
            card.setAccessibleName(f"Example {side.lower()}: p = {value:g}, {decision}")
            layout.addWidget(_label(side, "learningMuted", wrap=False))
            layout.addWidget(_label(f"p = {value:g}", "learningPValue", wrap=False))
            layout.addWidget(_label(decision, "learningBody"))
            cards.addWidget(card, 1)
        frame.layout_.addLayout(cards)
        frame.layout_.addWidget(_label(lc.CHI_CRITERION, "learningSubheading"))
        for text in example.text:
            frame.layout_.addWidget(_label(text, selectable=True))
        self.examples.append(frame)
        return frame

    def _historical(self, history: lc.Historical) -> QFrame:
        frame, layout = _frame("learningInset", margins=(16, 14, 16, 14), spacing=8)
        frame.setAccessibleName(lc.HISTORY_PILL)
        top = QHBoxLayout()
        top.addWidget(StatusPill(lc.HISTORY_PILL, "neutral"))
        top.addStretch()
        layout.addLayout(top)
        layout.addWidget(_label(history.title, "learningSubheading"))
        for text in history.visible:
            layout.addWidget(_label(text, "learningBody"))
        details = QWidget()
        details_layout = QVBoxLayout(details)
        details_layout.setContentsMargins(0, 0, 0, 0)
        details_layout.setSpacing(8)
        details_layout.addWidget(_label(history.provenance, selectable=True))
        table = QGridLayout()
        table.setHorizontalSpacing(16)
        table.setVerticalSpacing(6)
        for column, header in enumerate(lc.HISTORY_HEADERS):
            table.addWidget(_label(header, "learningSubheading"), 0, column)
        for row, item in enumerate(history.rows, start=1):
            table.addWidget(_label(item.condition, selectable=True), row, 0)
            table.addWidget(_label(f"{item.affected} of {item.affected_total}", wrap=False, selectable=True), row, 1)
            table.addWidget(_label(f"{item.legitimate} of {item.legitimate_total}", wrap=False, selectable=True), row, 2)
        table.setColumnStretch(0, 1)
        details_layout.addLayout(table)
        for text in history.limitations:
            details_layout.addWidget(_label(f"• {text}", "learningMuted", selectable=True))
        self.historical = Disclosure("historical research details", details)
        layout.addWidget(self.historical)
        return frame

    def _checklist(self, module: lc.Module) -> None:
        for item in module.checklist:
            row = QHBoxLayout()
            row.setSpacing(10)
            row.addWidget(Icon("check", 18, MINT, asset="check"), 0, Qt.AlignmentFlag.AlignTop)
            row.addWidget(_label(item, selectable=True), 1)
            self.content.addLayout(row)
        inset, layout = _frame("learningInset", margins=(16, 14, 16, 14), spacing=6)
        inset.setAccessibleName("Limits of this prototype")
        layout.addWidget(_label("Limits of this prototype", "learningSubheading", wrap=False))
        for item in module.limits:
            layout.addWidget(_label(f"• {item}", selectable=True))
        self.content.addWidget(inset)

    def _loop(self, module: lc.Module) -> None:
        self.content.addWidget(StepRow(module.loop, "Learning loop"))
        self.content.addWidget(_label(module.loop_note, "learningMuted"))
        cards = QHBoxLayout()
        cards.setSpacing(10)
        for title, text in module.scenarios:
            card, layout = _frame("learningInset", margins=(14, 12, 14, 12), spacing=4)
            card.setAccessibleName(f"{title}: {text}")
            layout.addWidget(_label(title, "learningSubheading"))
            layout.addWidget(_label(text, "learningMuted"))
            layout.addStretch()
            cards.addWidget(card, 1)
        self.content.addLayout(cards)


class OptionRow(QFrame):
    """One answer option: radio button (letter), wrapping text and a post-check marker."""

    def __init__(self, letter: str, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("learningOption")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        row = QHBoxLayout(self)
        row.setContentsMargins(12, 10, 12, 10)
        row.setSpacing(10)
        self.radio = QRadioButton(letter)
        self.radio.setObjectName("learningRadio")
        self.text = _label("", "learningBody")
        self.marker = _label("", "learningMarker", wrap=False)
        row.addWidget(self.radio, 0, Qt.AlignmentFlag.AlignTop)
        row.addWidget(self.text, 1)
        row.addWidget(self.marker, 0, Qt.AlignmentFlag.AlignTop)
        self.letter = letter

    def set_option(self, text: str) -> None:
        self.text.setText(text)
        self.radio.setAccessibleName(f"Option {self.letter}: {text}")
        self.radio.setAccessibleDescription("")
        self.marker.setText("")
        self.set_state("")

    def set_state(self, state: str) -> None:
        if self.property("state") != state:
            self.setProperty("state", state)
            _repolish(self)

    def mousePressEvent(self, event) -> None:
        if self.radio.isEnabled() and event.button() == Qt.MouseButton.LeftButton:
            self.radio.click()
            self.radio.setFocus(Qt.FocusReason.MouseFocusReason)
        super().mousePressEvent(event)


class QuizView(LessonView):
    """The five-question knowledge check. State is session-only and never stored."""

    def __init__(self, go_home, parent: QWidget | None = None):
        super().__init__(lc.QUIZ_POSES["unchecked"], lc.GENERAL_REMINDER, parent)
        self.setAccessibleName(lc.QUIZ_TITLE)
        c = self.content
        self.heading = _heading(lc.QUIZ_TITLE)
        c.addWidget(self.heading)
        self.counter = _label("", "learningEyebrow", wrap=False)
        c.addWidget(self.counter)
        self.progress = QProgressBar()
        self.progress.setObjectName("learningProgress")
        self.progress.setRange(0, len(lc.QUESTIONS))
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(8)
        self.progress.setAccessibleName("Knowledge check position")
        c.addWidget(self.progress)
        self.question = _heading("", "learningQuestion")
        c.addWidget(self.question)
        self.options = [OptionRow(letter) for letter in "ABC"]
        self.group = QButtonGroup(self)
        for index, option in enumerate(self.options):
            self.group.addButton(option.radio, index)
            c.addWidget(option)
        self.group.idToggled.connect(self._toggled)
        self.feedback = QWidget()
        feedback = QVBoxLayout(self.feedback)
        feedback.setContentsMargins(0, 4, 0, 0)
        feedback.setSpacing(6)
        top = QHBoxLayout()
        top.setSpacing(8)
        self.correct_icon = Icon("check", 20, MINT, asset="check")
        self.incorrect_icon = Icon("file", 20, VIOLET, asset="info")
        self.feedback_heading = _heading("", "learningFeedback")
        top.addWidget(self.correct_icon)
        top.addWidget(self.incorrect_icon)
        top.addWidget(self.feedback_heading, 1)
        feedback.addLayout(top)
        self.explanation = _label("", selectable=True)
        feedback.addWidget(self.explanation)
        c.addWidget(self.feedback)
        self.result = QWidget()
        result = QVBoxLayout(self.result)
        result.setContentsMargins(0, 0, 0, 0)
        result.setSpacing(8)
        self.result_heading = _heading(lc.RESULT_TITLE)
        self.result_text = _label("", selectable=True)
        result.addWidget(self.result_heading)
        result.addWidget(self.result_text)
        self.result_rows = [_label("", "learningBody") for _ in lc.QUESTIONS]
        for row in self.result_rows:
            result.addWidget(row)
        c.addWidget(self.result)
        c.addStretch()
        buttons = QHBoxLayout()
        buttons.setSpacing(10)
        # Visual and Tab order: options, then the action, Start again, and Back.
        self.action_button = _button(lc.CHECK_ANSWER, self._action, "primary")
        self.action_button.setMinimumWidth(160)
        self.restart_button = _button(lc.START_AGAIN, self.restart)
        self.restart_button.setAccessibleName("Start again: restart the whole knowledge check")
        self.back_button = _button(lc.BACK, go_home, "ghost")
        buttons.addWidget(self.action_button)
        buttons.addWidget(self.restart_button)
        buttons.addStretch()
        buttons.addWidget(self.back_button)
        c.addLayout(buttons)
        self.restart()

    # -- state --
    def restart(self) -> None:
        self.index = 0
        self.outcomes: list[bool | None] = [None] * len(lc.QUESTIONS)
        self.finished = False
        self._show_question()

    @property
    def selected(self) -> int | None:
        value = self.group.checkedId()
        return None if value < 0 else value

    @property
    def checked(self) -> bool:
        return self.outcomes[self.index] is not None and not self.finished

    @property
    def state(self) -> str:
        if self.finished:
            return "result"
        if self.outcomes[self.index] is not None:
            return "correct" if self.outcomes[self.index] else "incorrect"
        return "selected" if self.selected is not None else "unanswered"

    def _show_question(self) -> None:
        question = lc.QUESTIONS[self.index]
        self.counter.setText(lc.question_heading(self.index))
        self.progress.setValue(sum(outcome is not None for outcome in self.outcomes))
        self.progress.setAccessibleDescription(f"{self.progress.value()} of {len(lc.QUESTIONS)} questions checked")
        self.question.setText(question.text)
        self.question.setAccessibleName(question.text)
        self.group.setExclusive(False)
        for option, text in zip(self.options, question.options):
            option.radio.setChecked(False)
            option.radio.setEnabled(True)
            option.set_option(text)
            option.show()
        self.group.setExclusive(True)
        for widget in (self.counter, self.progress, self.question):
            widget.show()
        self.feedback.hide()
        self.result.hide()
        self.action_button.setText(lc.CHECK_ANSWER)
        self._update_controls()
        self.sentry.set_pose(lc.QUIZ_POSES["unchecked"])

    def _toggled(self, index: int, checked: bool) -> None:
        if self.outcomes[self.index] is None and not self.finished:
            for position, option in enumerate(self.options):
                option.set_state("selected" if option.radio.isChecked() else "")
            self._update_controls()

    def _update_controls(self) -> None:
        state = self.state
        if state in ("unanswered", "selected"):
            self.action_button.setText(lc.CHECK_ANSWER)
            self.action_button.setEnabled(state == "selected")
            self.action_button.setAccessibleDescription("" if state == "selected" else lc.SELECT_FIRST)
        elif state == "result":
            self.action_button.setText(lc.START_AGAIN)
            self.action_button.setEnabled(True)
            self.action_button.setAccessibleDescription("")
        else:
            last = self.index == len(lc.QUESTIONS) - 1
            self.action_button.setText(lc.SEE_RESULT if last else lc.NEXT_QUESTION)
            self.action_button.setEnabled(True)
            self.action_button.setAccessibleDescription("")
        self.action_button.setAccessibleName(self.action_button.text())
        pristine = self.index == 0 and self.outcomes[0] is None and self.selected is None and not self.finished
        self.restart_button.setVisible(state != "result")
        self.restart_button.setEnabled(not pristine)

    def keyPressEvent(self, event) -> None:
        """Enter or Return on a focused option or on the action button activates the action button
        (Check answer / Next question / See result / Start again). Other keys keep their meaning."""
        focused = self.focusWidget()
        if (event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter) and self.action_button.isEnabled()
                and (focused is self.action_button or any(focused is o.radio for o in self.options))):
            self.action_button.click()
            return
        super().keyPressEvent(event)

    def _action(self) -> None:
        state = self.state
        if state == "selected":
            self.check_answer()
        elif state in ("correct", "incorrect"):
            self.next()
        elif state == "result":
            self.restart()
            self.question.setFocus(Qt.FocusReason.OtherFocusReason)

    def check_answer(self) -> None:
        chosen = self.selected
        if chosen is None or self.outcomes[self.index] is not None:
            return
        question = lc.QUESTIONS[self.index]
        correct = chosen == question.correct
        self.outcomes[self.index] = correct
        for position, option in enumerate(self.options):
            option.radio.setEnabled(False)
            marks = []
            if position == chosen:
                marks.append(lc.YOUR_ANSWER)
            if position == question.correct:
                marks.append(lc.CORRECT_ANSWER)
            option.marker.setText(" · ".join(marks))
            option.radio.setAccessibleDescription("; ".join(marks))
            option.set_state("correct" if position == question.correct else "answered" if position == chosen else "")
        self.feedback_heading.setText(lc.CORRECT if correct else lc.incorrect_text(question))
        self.feedback_heading.setAccessibleName(self.feedback_heading.text())
        self.feedback_heading.setProperty("tone", "correct" if correct else "incorrect")
        _repolish(self.feedback_heading)
        self.correct_icon.setVisible(correct)
        self.incorrect_icon.setVisible(not correct)
        self.explanation.setText(question.explanation)
        self.feedback.show()
        self.progress.setValue(sum(outcome is not None for outcome in self.outcomes))
        self.progress.setAccessibleDescription(f"{self.progress.value()} of {len(lc.QUESTIONS)} questions checked")
        self.sentry.set_pose(lc.QUIZ_POSES["correct" if correct else "incorrect"])
        self._update_controls()
        self.feedback_heading.setFocus(Qt.FocusReason.OtherFocusReason)

    def next(self) -> None:
        if self.outcomes[self.index] is None:
            return
        if self.index < len(lc.QUESTIONS) - 1:
            self.index += 1
            self._show_question()
            self.question.setFocus(Qt.FocusReason.OtherFocusReason)
        else:
            self.show_result()

    def show_result(self) -> None:
        self.finished = True
        correct = sum(bool(outcome) for outcome in self.outcomes)
        self.result_text.setText(lc.result_text(correct))
        for number, (row, outcome) in enumerate(zip(self.result_rows, self.outcomes), start=1):
            row.setText(f"Question {number}: {'Correct' if outcome else 'Not correct'}")
        for widget in (self.counter, self.question, self.feedback, *self.options):
            widget.hide()
        self.progress.setValue(len(lc.QUESTIONS))
        self.result.show()
        self.sentry.set_pose(lc.QUIZ_POSES["result"])
        self._update_controls()
        self.result_heading.setFocus(Qt.FocusReason.OtherFocusReason)


class ModuleCard(QFrame):
    """A home-grid card: icon, module number, title, summary, level and an Explore button."""

    def __init__(self, module: lc.Module, explore, parent: QWidget | None = None):
        super().__init__(parent)
        self.setProperty("card", True)
        self.module = module
        self.setAccessibleName(f"{module.eyebrow}: {module.title}")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 14)
        layout.setSpacing(6)
        top = QHBoxLayout()
        self.icon = Icon(module.fallback_icon, 26, VIOLET, asset=module.icon)
        top.addWidget(self.icon)
        top.addStretch()
        top.addWidget(_label(module.eyebrow, "learningEyebrow", wrap=False))
        layout.addLayout(top)
        layout.addWidget(_label(module.title, "learningCardTitle"))
        layout.addWidget(_label(module.summary, "learningMuted"))
        layout.addStretch()
        bottom = QHBoxLayout()
        bottom.addWidget(_label(module.level, "learningLevel", wrap=False))
        bottom.addStretch()
        self.explore = _button(lc.EXPLORE, explore, "ghost", "learningExplore")
        self.explore.setAccessibleName(f"Explore {module.eyebrow.title()}: {module.title}")
        bottom.addWidget(self.explore)
        layout.addLayout(bottom)


class HomeView(QWidget):
    def __init__(self, open_module, open_quiz, parent: QWidget | None = None):
        super().__init__(parent)
        self.setAccessibleName("Learning Centre home")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(16)
        hero = QFrame()
        hero.setObjectName("learningHero")
        hero_row = QHBoxLayout(hero)
        hero_row.setContentsMargins(24, 20, 24, 20)
        hero_row.setSpacing(20)
        text = QVBoxLayout()
        text.setSpacing(8)
        text.addWidget(_label(lc.HERO_EYEBROW, "learningEyebrow", wrap=False))
        self.heading = _heading(lc.HERO_TITLE, "learningHeroTitle")
        text.addWidget(self.heading)
        text.addWidget(_label(lc.HERO_BODY, "learningBody"))
        text.addWidget(_label(lc.SENTRY_DISCLOSURE, "learningMuted"))
        hero_row.addLayout(text, 1)
        self.mascot = MascotView(lc.HOME_POSE, 120)
        hero_row.addWidget(self.mascot, 0, Qt.AlignmentFlag.AlignVCenter)
        layout.addWidget(hero)
        self.grid = QGridLayout()
        self.grid.setSpacing(14)
        self.cards = [ModuleCard(module, lambda _=False, n=module.number: open_module(n)) for module in lc.MODULES]
        self.columns = 0
        self.set_columns(3)
        layout.addLayout(self.grid)
        check, check_layout = _frame(card=True, margins=(22, 16, 22, 16))
        check.setAccessibleName(lc.CHECK_TITLE)
        row = QHBoxLayout()
        row.setSpacing(14)
        row.addWidget(Icon("check", 28, VIOLET, asset="check"))
        words = QVBoxLayout()
        words.setSpacing(2)
        words.addWidget(_label(lc.CHECK_TITLE, "learningCardTitle"))
        words.addWidget(_label(lc.CHECK_BODY, "learningMuted"))
        row.addLayout(words, 1)
        self.check_button = _button(lc.CHECK_BUTTON, open_quiz)
        self.check_button.setAccessibleName("Open the knowledge check")
        self.check_button.setMinimumWidth(180)
        row.addWidget(self.check_button)
        check_layout.addLayout(row)
        layout.addWidget(check)

    def set_columns(self, columns: int) -> None:
        if columns == self.columns:
            return
        self.columns = columns
        for card in self.cards:
            self.grid.removeWidget(card)
        for index, card in enumerate(self.cards):
            self.grid.addWidget(card, index // columns, index % columns)
        for column in range(3):
            self.grid.setColumnStretch(column, 1 if column < columns else 0)
        self.mascot.set_width(120 if columns == 3 else 96)


class LearningPage(QWidget):
    """The Learning Centre destination: home, six modules and the knowledge check."""

    navigate_requested = Signal(str)

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("learningPage")
        self.setStyleSheet(LEARNING_PAGE_STYLE)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        self.home = HomeView(self.open_module, self.open_quiz)
        self.modules = [ModuleView(module, self._open_link, self.show_home, self.open_module) for module in lc.MODULES]
        self.quiz = QuizView(lambda: self.show_home())
        self.views: list[QWidget] = [self.home, *self.modules, self.quiz]
        for view in self.views:
            layout.addWidget(view)
            view.hide()
        layout.addStretch()
        self.current: QWidget = self.home
        self.home.show()
        self._apply_width()

    # -- navigation inside the page --
    @property
    def current_view(self) -> str:
        if self.current is self.home:
            return "home"
        if self.current is self.quiz:
            return "quiz"
        return f"module{self.modules.index(self.current) + 1}"

    def _show(self, view: QWidget) -> None:
        if view is not self.current:
            self.current.hide()
            view.show()
            self.current = view
        self._scroll_to_top()
        heading = getattr(view, "heading", None)
        if heading is not None:
            heading.setFocus(Qt.FocusReason.OtherFocusReason)

    def show_home(self, from_module: int | None = None) -> None:
        """Show Home (focus on its heading). From a module's Back button, focus returns to that module's
        card instead, so keyboard users continue where they were."""
        self._show(self.home)
        if isinstance(from_module, int) and not isinstance(from_module, bool) and 1 <= from_module <= 6:
            self.home.cards[from_module - 1].explore.setFocus(Qt.FocusReason.OtherFocusReason)

    def open_module(self, number: int) -> None:
        if not isinstance(number, int) or isinstance(number, bool) or not 1 <= number <= len(self.modules):
            return
        self._show(self.modules[number - 1])

    def open_quiz(self) -> None:
        self._show(self.quiz)

    def _open_link(self, target: str) -> None:
        """Educational navigation only: emit an allowlisted page key; anything else is refused."""
        if isinstance(target, str) and target in lc.LINK_TARGETS:
            self.navigate_requested.emit(target)

    def _scroll_to_top(self) -> None:
        widget = self.parentWidget()
        while widget is not None:
            bar = getattr(widget, "verticalScrollBar", None)
            if callable(bar):
                bar().setValue(0)
                return
            widget = widget.parentWidget()

    # -- layout --
    @property
    def wide(self) -> bool:
        return self.width() >= SIDE_BY_SIDE_WIDTH

    def _apply_width(self) -> None:
        wide = self.wide
        self.home.set_columns(3 if wide else 2)
        for view in (*self.modules, self.quiz):
            view.set_wide(wide)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self._apply_width()
