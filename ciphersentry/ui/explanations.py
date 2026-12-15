"""Deterministic, presentation-only Overview state and explanation text (M7-B.2).

Everything here is a pure function of an immutable snapshot of existing
application state. The module has no Qt, I/O, clock, randomness, network or
generative component. It computes no score and makes no response decision:
the response values it describes (``process_action_possible``, the recorded
response reason) are read from the backend and only reworded for display.

Fixed sentences come from the templates below; the only dynamic content is
numbers and backend strings copied from the snapshot. Backend strings are
bounded and shown verbatim, never strengthened.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from pathlib import PureWindowsPath
import math
import re

ERROR_LIMIT = 300
REASON_LIMIT = 240
MISSING_ITEM_LIMIT = 160
MISSING_ITEMS_SHOWN = 3
FILES_OBSERVED_CAP = 10_000      # Controller.observed_files stops growing at this size
START_FAILURE_PREFIX = "Monitor could not start:"
ASSESSED_LEVELS = ("Low", "Uncertain", "High")
CONTEXT_INDICATOR = "Process context"   # descriptive only: it never contributes points

# Words a template must never use (whole words, case-insensitive). "safety" and
# "guarantee" may appear only inside the negated phrases in ALLOWED_PHRASES.
FORBIDDEN_TERMS = ("protected", "protection", "secure", "secured", "safe", "blocked", "removed",
                   "quarantined", "infected", "malware detected", "threat", "clean")
ALLOWED_PHRASES = ("not a safety guarantee", "not proof of safety", "separate safety checks")


class OverviewState(str, Enum):
    IDLE = "idle"
    FOLDER_SELECTED = "folder_selected"
    PREPARING = "preparing"
    START_FAILED = "start_failed"
    ACTIVE_NO_ASSESSMENT = "active_no_assessment"
    EXPIRED = "expired"
    LOW = "low"
    UNCERTAIN = "uncertain"
    HIGH = "high"


ASSESSED_STATES = {OverviewState.LOW, OverviewState.UNCERTAIN, OverviewState.HIGH}


@dataclass(frozen=True)
class SignalView:
    name: str
    points: int
    maximum: int
    available: bool


@dataclass(frozen=True)
class AssessmentView:
    score: int
    level: str
    signals: tuple[SignalView, ...]
    event_count: int
    files_count: int
    directories_count: int
    missing: tuple[str, ...]
    attribution: str
    uncertain_threshold: int | None
    high_threshold: int | None
    response_reason: str
    key: str = ""             # engine Assessment.key; its prefix records the evidence source

    @classmethod
    def from_assessment(cls, assessment) -> "AssessmentView":
        """Copy the display fields of an engine Assessment (read-only)."""
        config = getattr(assessment, "config", None) or {}
        signals = tuple(SignalView(str(s.name), int(s.points), int(getattr(s, "maximum", 0)),
                                   bool(getattr(s, "available", True)))
                        for s in getattr(assessment, "signals", ()))
        return cls(int(assessment.score), str(assessment.level), signals,
                   int(getattr(assessment, "event_count", 0)), int(getattr(assessment, "files_count", 0)),
                   int(getattr(assessment, "directories_count", 0)),
                   tuple(str(item) for item in getattr(assessment, "missing_evidence", ()) or ()),
                   str(getattr(assessment, "attribution", "unavailable") or "unavailable"),
                   recorded_threshold(config, "uncertain_threshold"),
                   recorded_threshold(config, "high_threshold"),
                   str(getattr(assessment, "response_reason", "") or ""),
                   str(getattr(assessment, "key", "") or ""))


@dataclass(frozen=True)
class OverviewSnapshot:
    folder_selected: bool
    monitoring: bool
    monitor_starting: bool
    start_failure: str | None
    assessment: AssessmentView | None
    had_assessment: bool                 # an assessment was shown earlier in this chart segment
    response_mode: str                   # settings["response_mode"], as configured
    process_action_possible: bool        # Controller.detection_policy (backend-computed, R-1)
    lab_status: str
    policy_name: str | None
    policy_fingerprint: str
    policy_experimental: bool
    coverage_incomplete: bool
    window_seconds: float


@dataclass(frozen=True)
class Section:
    key: str
    title: str
    text: str


@dataclass(frozen=True)
class OverviewView:
    state: OverviewState
    pill_label: str
    pill_tone: str          # StatusPill tone name
    headline: str
    subheadline: str
    risk_value: str
    risk_caption: str
    risk_tone: str          # "none", "low", "uncertain" or "high"
    sections: tuple[Section, ...]
    risk_scale: str = ""    # "/ 100" beside an assessed score; empty without one
    risk_source: str = ""   # recorded source of the current assessment; empty without one


SECTION_TITLES = (("observed", "What was observed"), ("assessment", "Risk assessment"),
                  ("monitoring", "Monitoring status"), ("response", "Response status"),
                  ("missing", "Missing or unavailable information"))

_HEADLINES = {
    OverviewState.IDLE: ("Choose a folder to begin",
                         "CipherSentry observes file behaviour only in a folder you choose."),
    OverviewState.FOLDER_SELECTED: ("Your folder is ready",
                                    "Start monitoring to collect a baseline and assess file behaviour in this folder."),
    OverviewState.PREPARING: ("Preparing the baseline",
                              "Collecting baseline information; no current assessment yet."),
    OverviewState.START_FAILED: ("Monitoring could not start",
                                 "The folder monitor reported a startup failure, so monitoring is not running. "
                                 "Review the recorded error before restarting monitoring."),
    OverviewState.ACTIVE_NO_ASSESSMENT: ("Monitoring is active",
                                         "No current evidence window assessment. This is not a safety guarantee."),
    OverviewState.EXPIRED: ("Monitoring is active",
                            "Previous evidence expired; no current assessment. "
                            "Absence of a current score is not proof of safety."),
    OverviewState.LOW: ("Limited risk evidence observed",
                        "The current evidence window scored in the Low range. This is not a safety guarantee."),
    OverviewState.UNCERTAIN: ("Activity needs further review",
                              "Some indicators contributed to the score. Review the evidence before drawing conclusions."),
    OverviewState.HIGH: ("Unusual file activity detected",
                         "Several indicators match ransomware-like file behaviour. Malware is not confirmed."),
}

_PILLS = {
    OverviewState.IDLE: ("IDLE", "neutral"),
    OverviewState.FOLDER_SELECTED: ("IDLE", "neutral"),
    OverviewState.PREPARING: ("PREPARING", "info"),
    OverviewState.START_FAILED: ("START FAILED", "danger"),
    OverviewState.ACTIVE_NO_ASSESSMENT: ("ACTIVE", "success"),
    OverviewState.EXPIRED: ("ACTIVE", "success"),
}

_NO_ASSESSMENT_CAPTIONS = {
    OverviewState.IDLE: "No assessment · monitoring not started",
    OverviewState.FOLDER_SELECTED: "No assessment · monitoring not started",
    OverviewState.PREPARING: "No assessment yet · baseline in progress",
    OverviewState.START_FAILED: "No assessment · monitoring not running",
    OverviewState.ACTIVE_NO_ASSESSMENT: "No current evidence window assessment",
    OverviewState.EXPIRED: "Previous evidence expired · no current assessment",
}


SCORE_SCALE = "/ 100"
SCORE_NOTE = "Heuristic score out of 100 · not a probability of infection"
SOURCE_FOLDER = "Source: folder monitoring"
SOURCE_LAB = "Source: Simulation Lab"
SOURCE_LAB_WORKER = "Source: Simulation Lab · CipherSentry's lab worker"
SOURCE_UNAVAILABLE = "Source: unavailable"
_SOURCE_PHRASES = {SOURCE_FOLDER: "folder monitoring", SOURCE_LAB: "the Simulation Lab",
                   SOURCE_LAB_WORKER: "the Simulation Lab (CipherSentry's lab worker)"}


def assessment_source(a: AssessmentView | None) -> str:
    """Recorded source of an assessment, read only from the engine's assessment key.

    The engine groups observations by ``FileEvent.source`` and records it as the
    key prefix ("folder:" or "lab:"). Nothing is inferred from the monitoring
    state; any other or missing key is reported as unavailable."""
    if a is None:
        return ""
    if a.key.startswith("folder:"):
        return SOURCE_FOLDER
    if a.key.startswith("lab:"):
        return SOURCE_LAB_WORKER if a.attribution == "cooperative_lab" else SOURCE_LAB
    return SOURCE_UNAVAILABLE


def recorded_threshold(config, key: str) -> int | None:
    """A threshold recorded with an assessment, or None when absent/invalid."""
    value = config.get(key) if isinstance(config, dict) else None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return None
    value = int(value)
    return value if 0 <= value <= 100 else None


def bounded(text: str, limit: int) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


_WINDOWS_PATH = re.compile(r"[A-Za-z]:(?:\\\\|\\|/)[^'\"\n]*")


def redact_error(text: str, folder: str | None = None) -> str:
    """Bound an error message and reduce absolute paths to their final component."""
    text = str(text)
    if folder:
        for form in {str(folder), str(folder).replace("\\", "\\\\")}:
            text = text.replace(form, "…\\" + PureWindowsPath(str(folder)).name)
    text = _WINDOWS_PATH.sub(lambda m: "…\\" + PureWindowsPath(m.group(0).replace("\\\\", "\\")).name, text)
    return bounded(text, ERROR_LIMIT)


def is_start_failure(text: str) -> bool:
    """True only for the controller's exact monitor start-failure message."""
    return isinstance(text, str) and text.startswith(START_FAILURE_PREFIX)


def coverage_incomplete(health: dict) -> bool:
    """Same rule as MainWindow.collector_health_text: drops or late observations."""
    return bool(health.get("dropped_events", 0) or health.get("late_observations", 0))


def derive_state(snapshot: OverviewSnapshot) -> OverviewState:
    """Overview state by fixed precedence; Unscored is never an assessed state."""
    assessment = snapshot.assessment
    if snapshot.start_failure and not snapshot.monitoring and not snapshot.monitor_starting:
        return OverviewState.START_FAILED
    if snapshot.monitor_starting:
        return OverviewState.PREPARING
    if assessment is not None and assessment.level in ASSESSED_LEVELS:
        return OverviewState(assessment.level.lower())
    if snapshot.monitoring:
        return OverviewState.EXPIRED if snapshot.had_assessment else OverviewState.ACTIVE_NO_ASSESSMENT
    return OverviewState.FOLDER_SELECTED if snapshot.folder_selected else OverviewState.IDLE


def current_assessment(snapshot: OverviewSnapshot) -> AssessmentView | None:
    """The current assessment when it has an assessed level (never Unscored).

    The risk card and evidence sections follow this, independently of the
    monitoring state: a Simulation Lab assessment can be current while folder
    monitoring is preparing or failed to start."""
    a = snapshot.assessment
    return a if a is not None and a.level in ASSESSED_LEVELS else None


def files_observed_text(count: int) -> tuple[str, str]:
    """Value and caption for Controller.observed_files (application run, capped)."""
    if count >= FILES_OBSERVED_CAP:
        return f"{FILES_OBSERVED_CAP:,}+", "Since application start · display limit reached"
    return f"{count:,}", "Since application start"


def response_text(snapshot: OverviewSnapshot) -> tuple[str, str]:
    """Response card value and caption from configured mode + backend availability."""
    configured = "Simulation mode configured" if snapshot.response_mode == "simulation" else "Alert-only configured"
    if snapshot.lab_status == "Contained":
        return "Lab worker paused", f"{configured} · CipherSentry's own lab worker is paused"
    if snapshot.process_action_possible:
        return "Simulation", "Automatic pause limited to the verified lab worker, after separate checks"
    if snapshot.response_mode == "simulation":
        return "Alert-only", "Simulation mode configured · no automatic process action under the active policy"
    return "Alert-only", "No automatic process action"


def policy_text(snapshot: OverviewSnapshot) -> str:
    fingerprint = (snapshot.policy_fingerprint or "")[:12]
    if snapshot.policy_name is None:
        return f"Active detection configuration: custom (not a registered policy) · fingerprint {fingerprint}…"
    experimental = " · experimental" if snapshot.policy_experimental else ""
    return f"Active detection policy: {snapshot.policy_name}{experimental} · fingerprint {fingerprint}…"


def _observed(snapshot: OverviewSnapshot, state: OverviewState) -> str:
    a = current_assessment(snapshot)
    if a is not None:
        counted = [s for s in a.signals if s.available and s.maximum > 0 and s.points > 0]
        text = (f"{a.event_count:,} file events across {a.files_count:,} paths in {a.directories_count:,} "
                f"directories are in the {snapshot.window_seconds:g}-second evidence window.")
        if counted:
            parts = ", ".join(f"{s.name} ({s.points} of {s.maximum} points)" for s in counted)
            return f"{text} Contributing indicators: {parts}."
        return f"{text} No indicator contributed points."
    if state in {OverviewState.IDLE, OverviewState.FOLDER_SELECTED, OverviewState.START_FAILED}:
        return "Folder monitoring is not running, so no file activity is being observed."
    if state is OverviewState.PREPARING:
        return "Baseline information is being collected. File activity is assessed after the baseline is ready."
    if state is OverviewState.EXPIRED:
        return f"No file activity is in the current {snapshot.window_seconds:g}-second evidence window."
    return f"No file activity has been assessed in the current {snapshot.window_seconds:g}-second evidence window."


def _assessment(snapshot: OverviewSnapshot, state: OverviewState) -> str:
    a = current_assessment(snapshot)
    if a is not None:
        if a.uncertain_threshold is not None and a.high_threshold is not None:
            thresholds = (f"Thresholds recorded with this assessment: Uncertain from {a.uncertain_threshold}, "
                          f"High from {a.high_threshold}.")
        else:
            thresholds = "The thresholds used for this assessment were not recorded."
        return (f"Score {a.score} of 100: {a.level}. {thresholds} The score is a heuristic summary of observed "
                "behaviour. It is not a probability of infection and does not prove ransomware activity.")
    if state is OverviewState.EXPIRED:
        return (f"Earlier evidence in this session expired from the {snapshot.window_seconds:g}-second window. "
                "Earlier scores remain on the chart as history; the gap is not a zero score.")
    return "No current assessment. A missing score is not a zero score and is not proof of safety."


def _monitoring(snapshot: OverviewSnapshot, state: OverviewState, folder: str | None) -> str:
    coverage = (" Coverage is incomplete: some notifications were dropped or arrived too late to be scored."
                if snapshot.coverage_incomplete else "")
    if state is OverviewState.START_FAILED:
        error = redact_error(snapshot.start_failure or "", folder)
        text = (f"Folder monitoring did not start. Recorded error: {error} "
                "This describes a startup failure. An interruption after a successful start is not detected "
                "by this version of the application.")
        return text + (" " + _source_sentence(snapshot) if current_assessment(snapshot) is not None else "")
    if state is OverviewState.PREPARING:
        return "Folder monitoring is starting: the baseline is being collected."
    if snapshot.monitoring:
        return "Folder monitoring reports that it is running." + coverage
    if current_assessment(snapshot) is not None:
        return "Folder monitoring is not running. " + _source_sentence(snapshot)
    if state is OverviewState.FOLDER_SELECTED:
        return "Folder monitoring is not running. A folder is selected."
    return "Folder monitoring is not running. No folder is selected."


def _source_sentence(snapshot: OverviewSnapshot) -> str:
    """States the recorded source of a current assessment shown while monitoring is not running."""
    source = assessment_source(current_assessment(snapshot))
    if source == SOURCE_UNAVAILABLE:
        return "The source of the current assessment was not recorded, so it is shown as unavailable."
    return (f"The current assessment was recorded from {_SOURCE_PHRASES[source]}; "
            "it is not evidence that folder monitoring is running.")


def _response(snapshot: OverviewSnapshot) -> str:
    if snapshot.process_action_possible:
        text = ("Simulation mode: an automatic pause is possible only for CipherSentry's verified lab worker, "
                "after separate safety checks.")
    elif snapshot.response_mode == "simulation":
        text = ("Simulation mode is configured, but the active detection configuration is alert-only, "
                "so no automatic process action is possible.")
    else:
        text = "Alert-only: no automatic process action is possible under the active configuration."
    if snapshot.lab_status == "Contained":
        text += " CipherSentry's own lab worker is currently paused."
    a = snapshot.assessment
    if a is not None and a.response_reason:
        text += f" Recorded response decision: {bounded(a.response_reason, REASON_LIMIT)}"
    return text + " The Overview displays response status only; it does not take or authorise actions."


def _missing(snapshot: OverviewSnapshot, state: OverviewState) -> str:
    a = current_assessment(snapshot)
    if a is None:
        return ("No assessment is available, so indicator evidence is unavailable. "
                "Folder notifications do not identify the process that wrote a file.")
    parts = []
    unavailable = [s.name for s in a.signals if not s.available and s.name != CONTEXT_INDICATOR]
    if unavailable:
        parts.append("Unavailable indicators: " + ", ".join(unavailable) + ".")
    if a.missing:
        items = [bounded(item, MISSING_ITEM_LIMIT) for item in a.missing[:MISSING_ITEMS_SHOWN]]
        more = len(a.missing) - MISSING_ITEMS_SHOWN
        parts.append("Recorded gaps: " + " · ".join(items) + (f" (+{more} more in File Activity)" if more > 0 else ""))
    if a.attribution != "cooperative_lab":
        parts.append("The writing process is unknown; folder notifications do not identify it.")
    parts.append("Process context is descriptive and adds no points.")
    return " ".join(parts)


def build_view(snapshot: OverviewSnapshot, folder: str | None = None) -> OverviewView:
    """The complete Overview presentation for one snapshot (pure and deterministic)."""
    state = derive_state(snapshot)
    headline, subheadline = _HEADLINES[state]
    # Pill and headline describe the monitoring state; the risk card follows the
    # current assessment whenever one exists (e.g. a lab run during a failed start).
    pill = (("ACTIVE", "success") if snapshot.monitoring else ("IDLE", "neutral")) if state in ASSESSED_STATES \
        else _PILLS[state]
    a = current_assessment(snapshot)
    if a is not None:
        risk_value, risk_caption, risk_tone = str(a.score), f"{a.level} · current evidence window", a.level.lower()
    else:
        risk_value, risk_caption, risk_tone = "—", _NO_ASSESSMENT_CAPTIONS[state], "none"
    risk_scale = SCORE_SCALE if a is not None else ""
    texts = {"observed": _observed(snapshot, state), "assessment": _assessment(snapshot, state),
             "monitoring": _monitoring(snapshot, state, folder), "response": _response(snapshot),
             "missing": _missing(snapshot, state)}
    sections = tuple(Section(key, title, texts[key]) for key, title in SECTION_TITLES)
    return OverviewView(state, pill[0], pill[1], headline, subheadline, risk_value, risk_caption, risk_tone, sections,
                        risk_scale, assessment_source(a))


def template_texts() -> list[str]:
    """Every fixed sentence fragment (for vocabulary tests)."""
    texts = [text for pair in _HEADLINES.values() for text in pair]
    texts += [label for label, _tone in _PILLS.values()] + list(_NO_ASSESSMENT_CAPTIONS.values())
    texts += [title for _key, title in SECTION_TITLES]
    texts += [SCORE_SCALE, SCORE_NOTE, SOURCE_FOLDER, SOURCE_LAB, SOURCE_LAB_WORKER, SOURCE_UNAVAILABLE]
    return texts


def forbidden_terms_in(text: str) -> list[str]:
    """Forbidden vocabulary in ``text`` after removing the allowed negated phrases."""
    lowered = text.lower()
    for phrase in ALLOWED_PHRASES:
        lowered = lowered.replace(phrase, " ")
    found = [term for term in FORBIDDEN_TERMS if re.search(rf"\b{re.escape(term)}\b", lowered)]
    found += [word for word in ("safety", "guarantee") if re.search(rf"\b{word}\b", lowered)]
    return found
