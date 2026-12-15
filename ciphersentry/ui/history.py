"""Deterministic, read-only presentation of stored history (M7-B.3).

File Activity and Security Alerts show records that were already stored by
``EventStore`` (``_event_dict`` / ``_alert_dict``). Everything here is a pure
function of such a record: no Qt, database, clock, randomness, network or
generative component. Nothing is re-scored, no response is decided, no record
is changed and no relationship between records is created. Historical
configuration and policy values are read from the record itself and are never
replaced by the current settings; absent fields are reported as not recorded.

Fixed sentences come from the templates below; the dynamic parts are numbers
and stored strings copied verbatim (bounded). ``display_path`` / ``display_text``
only change how the current user's profile folder is *shown*; stored values,
exports and the technical record keep the original text.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import math
import ntpath
from pathlib import Path, PureWindowsPath
import re

from ..engine import INDICATOR_NAMES, UNSCORED_LEVEL
from .explanations import CONTEXT_INDICATOR, assessment_source, bounded, forbidden_terms_in

NOT_RECORDED = "Not recorded"
NOT_RECORDED_OLDER = "Not recorded (older record)"
POLICY_NOT_RECORDED = "Not recorded (record predates policy auditing)"
NOT_MEASURED = "Not measured"
UNAVAILABLE = "Unavailable"
TIME_NOT_RECORDED = "Time not recorded"
LEGACY_LEVEL = "Elevated"
TEXT_LIMIT = 600
ITEM_LIMIT = 240
WINDOWS_TOKEN = "%USERPROFILE%"
POSIX_TOKEN = "$HOME"

# --- Fixed wording ------------------------------------------------------------
EVENT_PLACEHOLDER = "Select a record to see the original stored evidence."
ALERT_PLACEHOLDER_TITLE = "No alert selected"
ALERT_PLACEHOLDER_BODY = "Select an alert to see its recorded explanation, evidence and response."
NO_ALERTS = "No alerts recorded. This is not a safety guarantee."
NO_ALERTS_BODY = "When an alert is recorded, its explanation and original evidence will appear here."
NO_EVENTS_TITLE = "No file activity recorded yet"
NO_EVENTS_BODY = "Stored observations appear here after folder monitoring or a Simulation Lab run records them."
NO_MATCH_TITLE = "No matching activity"
NO_MATCH_BODY = "No record in the latest 500 matches the search and risk filter."
INVESTIGATION_NOTE = ("A detailed Investigation workspace (risk breakdown, file intelligence and response audit) "
                      "is planned for stage M7-C.1. It is not available yet.")
REVIEW_NOTE = ("Marking this alert as reviewed records your acknowledgement only. It does not resolve an incident, "
               "change the current risk assessment or trigger a protective action.")
# Page-specific privacy notices (M7-B.3 UX refinement R1). File Activity has a technical record;
# Security Alerts does not, and its original alert records are only in the JSON export.
PRIVACY_NOTE = ("Paths inside your user profile are shown as %USERPROFILE%, and text copied from this page is "
                "copied as displayed. The technical record and exports keep the full original paths, which can "
                "include personal directory names. This abbreviation is not anonymization.")
ALERTS_PRIVACY_NOTE = ("Paths inside your user profile are shown as %USERPROFILE%, and text copied from this page is "
                       "copied as displayed. Original alert records, with full paths that can include personal "
                       "directory names, are kept in the JSON export; the CSV export contains file events only. "
                       "This abbreviation is not anonymization.")
EXPORT_NOTE = "Export is not filtered: it contains every stored record with full original paths."
EXPORT_TOOLTIP = ("Same as Export evidence: every stored record with full original paths; not filtered by search "
                  "or risk level.")
RECORDED_DETAILS = "Recorded details"
SELECTED_PREFIX = "Selected:"
VIEW_EVIDENCE = "View selected evidence ↓"
SCORE_CAPTION = "Behavioural score · heuristic, not a probability of infection"
NEXT_STEP_SHORT = "Review the Evidence and Response tabs. If you are concerned, seek trusted incident-response help."
STATUS_GLANCE = {"Open": "Open · not yet reviewed", "Reviewed": "Reviewed · acknowledged, not resolved"}
TECHNICAL_RECORD_NOTE = ("Original stored record, shown as recorded. It can contain full paths and personal "
                         "directory names.")
SUPPLEMENTARY_NOTE = "Supplementary measurements are shown in detail in the planned Investigation workspace (M7-C.1)."
ENTROPY_SCOPE = {
    "folder": "Sampled from at most the first 64 KiB of the file by the folder monitor; not a whole-file measurement.",
    "lab": "Reported by the Simulation Lab worker's cooperative telemetry.",
}
ENTROPY_SCOPE_UNKNOWN = "Measurement scope not recorded."
NEXT_STEP = ("Review the Evidence and Response tabs and the affected folder. If you are concerned, seek trusted "
             "incident-response help. Mark the alert as reviewed once you have looked at it.")
NOT_CONFIRMED = "This is a behavioural score, not a confirmed malware classification."
VIEW_NO_ACTION = "Viewing or reviewing this alert performs no process action."
FOLDER_NO_AUTOMATIC = "Ordinary folder monitoring cannot authorize automatic suspension."

COUNT_CAPTIONS = {
    "stored_events": "All stored records (whole history)",
    "suspicious": "Stored records whose window assessment was Uncertain, High or legacy Elevated · whole history · not incidents",
    "unscored": "Late observations among the latest 500 records shown",
    "open_alerts": "Open alerts in the whole stored history",
    "high_alerts": "High alerts among the latest 100 alerts shown",
    "reviewed": "Acknowledged in the whole stored history · reviewed, not resolved",
}

ALERT_TITLES = {"High": "High behavioural risk assessment",
                "Uncertain": "Uncertain assessment · review recommended",
                LEGACY_LEVEL: "Elevated assessment (legacy level)"}
ALERT_TITLE_OTHER = "Recorded assessment"
ACTION_TEXT = {"alert_only": "Alert only", "suspend_lab": "Suspend the lab worker", "none": "No response decision",
               "monitor": "Monitoring only"}
OUTCOME_TEXT = {"not_attempted": "Not attempted", "suspended": "Lab worker suspended", "failed": "Attempt failed"}
STATUS_TEXT = {"open": "Open", "acknowledged": "Reviewed"}
SOURCE_SHORT = {"folder": "Folder monitoring", "lab": "Simulation Lab"}
# Alert-list cell only (R2): a recorded folder/lab key gets a concise display label; any other
# or missing source keeps its full text. The tooltip and the selected alert show the full source.
SOURCE_TABLE = {"folder": "Folder", "lab": "Lab"}
# File Activity detail (UX3): these rows form the essential summary, in their recorded order;
# every other row follows under "Recorded details". Nothing is added or dropped.
SUMMARY_ROW_LABELS = ("Full path", "Recorded operation", "Move source", "Evidence source", "Writer")
EXPLANATION_TITLES = ("What happened?", "Why did it score?", "What remains unknown?", "What was done?",
                      "What should I do next?")


# --- Small value helpers ---------------------------------------------------------
def _number(value) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return None
    return float(value)


def _int(value) -> int | None:
    number = _number(value)
    return int(number) if number is not None and number == int(number) else None


def yes_no(value) -> str:
    if value is True:
        return "Yes"
    if value is False:
        return "No"
    return NOT_RECORDED


def format_time(timestamp) -> str:
    """Full local date and time of a stored timestamp."""
    value = _number(timestamp)
    if value is None:
        return TIME_NOT_RECORDED
    try:
        return datetime.fromtimestamp(value).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return TIME_NOT_RECORDED


def filename(path) -> str:
    return PureWindowsPath(str(path or "")).name


# --- Display-only path abbreviation ---------------------------------------------
def profile_prefix(home: str | None = None) -> str | None:
    """The current user's profile directory, only when it is reliably established:
    an absolute path below a root (never a bare drive or "/")."""
    if home is None:
        try:
            home = str(Path.home())
        except (RuntimeError, OSError, KeyError):
            return None
    if not isinstance(home, str):
        return None
    home = home.rstrip("\\/")
    windows = len(home) > 2 and home[1] == ":" and home[2] in "\\/"
    if windows:
        return home if len(PureWindowsPath(home).parts) >= 2 else None
    return home if home.startswith("/") and home.count("/") >= 2 else None


def _token(home: str) -> str:
    return WINDOWS_TOKEN if ":" in home[:2] else POSIX_TOKEN


def display_path(path, home: str | None = None):
    """Show the current user's profile prefix of ``path`` as %USERPROFILE% ($HOME on POSIX).
    Only a whole prefix ending at a separator is replaced; any other value is returned unchanged."""
    prefix = profile_prefix(home)
    if not prefix or not isinstance(path, str) or not path:
        return path
    if ":" in prefix[:2]:
        normal, wanted = ntpath.normcase(path), ntpath.normcase(prefix)
        if normal == wanted or normal.startswith(wanted + "\\"):
            return _token(prefix) + path[len(prefix):]
        return path
    if path == prefix or path.startswith(prefix + "/"):
        return _token(prefix) + path[len(prefix):]
    return path


_BOUNDARY = r"(?=[\\/\s\"'),;]|$)"


def display_text(text, home: str | None = None) -> str:
    """Apply ``display_path`` to every complete occurrence of the profile prefix inside free text."""
    if not isinstance(text, str):
        return "" if text is None else str(text)
    prefix = profile_prefix(home)
    if not prefix or not text:
        return text
    if ":" in prefix[:2]:
        pattern = "".join(r"[\\/]" if char in "\\/" else re.escape(char) for char in prefix)
        return re.sub(pattern + _BOUNDARY, lambda _m: _token(prefix), text, flags=re.IGNORECASE)
    return re.sub(re.escape(prefix) + _BOUNDARY, lambda _m: _token(prefix), text)


def search_text(record: dict, home: str | None = None) -> str:
    """Original searchable fields plus the displayed path, case-folded. Original text always matches."""
    original = " ".join(str(record.get(key, "")) for key in ("path", "process_name", "operation", "source"))
    shown = display_path(record.get("path"), home)
    extra = f" {shown}" if isinstance(shown, str) and shown != record.get("path") else ""
    return (original + extra).casefold()


# --- Recorded signals ---------------------------------------------------------------
@dataclass(frozen=True)
class RecordedSignal:
    name: str
    value: str
    points: int | None
    maximum: int | None       # None: not recorded (older record)
    available: bool | None    # None: not recorded (older record)
    disabled: bool            # indicator excluded by the recorded configuration
    explanation: str

    @property
    def status(self) -> str:
        if self.available is False:
            return UNAVAILABLE
        if self.disabled:
            return "Disabled in recorded configuration"
        if self.points is None:
            return NOT_RECORDED
        if self.name == CONTEXT_INDICATOR or self.maximum == 0:
            return "Descriptive only · 0 points"
        if self.maximum is None:
            return f"{self.points} points · maximum not recorded"
        return f"{self.points} / {self.maximum}"

    @property
    def bar(self) -> tuple[int, int] | None:
        """(points, maximum) when both are recorded and meaningful; otherwise no bar is drawn."""
        if self.available is False or self.disabled or self.points is None or not self.maximum:
            return None
        return max(0, min(self.points, self.maximum)), self.maximum


def _enabled_names(config) -> set[str] | None:
    enabled = config.get("enabled_indicators") if isinstance(config, dict) else None
    if not isinstance(enabled, (list, tuple)):
        return None
    return {INDICATOR_NAMES[key] for key in enabled if key in INDICATOR_NAMES}


def recorded_signals(assessment) -> tuple[RecordedSignal, ...]:
    assessment = assessment if isinstance(assessment, dict) else {}
    enabled = _enabled_names(assessment.get("config"))
    known = set(INDICATOR_NAMES.values())
    result = []
    for item in assessment.get("signals") or ():
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "Unnamed indicator"))
        available = item.get("available") if isinstance(item.get("available"), bool) else None
        maximum = _int(item.get("maximum")) if "maximum" in item else None
        disabled = enabled is not None and name in known and name not in enabled
        result.append(RecordedSignal(name, str(item.get("value", "")), _int(item.get("points")), maximum,
                                     available, disabled, str(item.get("explanation", ""))))
    return tuple(result)


# --- Recorded configuration, response and policy -----------------------------------
def config_rows(config) -> list[tuple[str, str]]:
    if not isinstance(config, dict) or not config:
        return [("Recorded configuration", NOT_RECORDED)]
    rows = []
    for key, label in (("rules_version", "Rules version"), ("window_seconds", "Evidence window"),
                       ("uncertain_threshold", "Uncertain threshold"), ("high_threshold", "High threshold")):
        value = config.get(key)
        if value is None:
            rows.append((label, NOT_RECORDED))
        elif key == "window_seconds" and _number(value) is not None:
            rows.append((label, f"{_number(value):g} s"))
        else:
            rows.append((label, str(value)))
    weights = config.get("weights")
    if isinstance(weights, dict):
        rows.append(("Maximum points", " · ".join(f"{INDICATOR_NAMES.get(k, k)} {v}" for k, v in weights.items())))
    enabled = config.get("enabled_indicators")
    if isinstance(enabled, (list, tuple)):
        rows.append(("Enabled indicators", ", ".join(INDICATOR_NAMES.get(k, str(k)) for k in enabled) or "None"))
    experimental = config.get("experimental_rules")
    if experimental:
        rows.append(("Experimental rules", ", ".join(map(str, experimental))))
    return rows


def _source_kind(key: str, source=None) -> str:
    if isinstance(source, str) and source in SOURCE_SHORT:
        return source
    if isinstance(key, str):
        for kind in SOURCE_SHORT:
            if key.startswith(kind + ":"):
                return kind
    return ""


def response_rows(response, source_kind: str = "", home: str | None = None) -> list[tuple[str, str]]:
    """The stored response snapshot. Permission, attempt and outcome stay separate; an
    absent field is "Not recorded", never inferred from another field."""
    if not isinstance(response, dict):
        return [("Recorded response", NOT_RECORDED_OLDER)]
    action = response.get("action")
    rows = [("Recorded decision", ACTION_TEXT.get(action, str(action).replace("_", " ")) if action else NOT_RECORDED),
            ("Permission", "Permitted" if response.get("allowed") is True
             else "Not permitted" if response.get("allowed") is False else NOT_RECORDED)]
    containment = response.get("containment")
    if isinstance(containment, dict):
        rows.append(("Automatic action requested", yes_no(containment.get("requested"))))
        rows.append(("OS action attempted", yes_no(containment.get("attempted"))))
        rows.append(("Action succeeded", yes_no(containment.get("succeeded"))))
    else:
        rows.append(("OS action attempted", NOT_RECORDED))
    outcome = response.get("outcome")
    rows.append(("Actual outcome", OUTCOME_TEXT.get(outcome, str(outcome).replace("_", " ")) if outcome else NOT_RECORDED))
    if source_kind == "folder":
        rows.append(("Release", "Not applicable (no lab worker)"))
    elif isinstance(containment, dict) and isinstance(containment.get("released"), bool):
        rows.append(("Release", "Released (automatic re-suspension bypassed)" if containment["released"] else "Not released"))
    else:
        rows.append(("Release", NOT_RECORDED))
    if isinstance(containment, dict) and containment.get("detail"):
        rows.append(("Detail", bounded(display_text(str(containment["detail"]), home), ITEM_LIMIT)))
    reason = response.get("reason")
    rows.append(("Recorded reason", bounded(display_text(str(reason), home), TEXT_LIMIT) if reason else NOT_RECORDED))
    return rows


def policy_rows(response) -> list[tuple[str, str]]:
    """Recorded policy identity (audit only, R-4). Never derived from current settings."""
    policy = response.get("policy") if isinstance(response, dict) else None
    if not isinstance(policy, dict):
        return [("Recorded policy (audit only)", POLICY_NOT_RECORDED)]
    name = policy.get("name")
    rows = [("Recorded policy (audit only)", f"Policy {name}" if name else "custom (unregistered)"),
            ("Fingerprint", str(policy.get("fingerprint")) if policy.get("fingerprint") else NOT_RECORDED),
            ("Registered", yes_no(policy.get("registered"))),
            ("Experimental", yes_no(policy.get("experimental"))),
            ("Action eligible", yes_no(policy.get("action_eligible")))]
    if policy.get("note"):
        rows.append(("Note", bounded(str(policy["note"]), ITEM_LIMIT)))
    checks = response.get("checks") if isinstance(response.get("checks"), dict) else {}
    check = checks.get("registered_detection_policy")
    rows.append(("Registered-policy check", "Met" if check is True else "Not met" if check is False else NOT_RECORDED))
    return rows


def policy_short(response, config) -> str:
    policy = response.get("policy") if isinstance(response, dict) else None
    rules = config.get("rules_version") if isinstance(config, dict) else None
    suffix = f" · {rules}" if rules else ""
    if not isinstance(policy, dict):
        return "Policy not recorded" + suffix
    return (f"Policy {policy['name']}" if policy.get("name") else "Custom policy (unregistered)") + suffix


def writer_text(attribution) -> str:
    if attribution == "cooperative_lab":
        return "CipherSentry's lab worker (cooperative telemetry)"
    return "Writer not verified"


def level_tone(level: str) -> str:
    return {"High": "danger", "Uncertain": "warning", LEGACY_LEVEL: "warning", "Low": "success"}.get(level, "neutral")


def _missing(assessment, home) -> tuple[str, ...]:
    items = assessment.get("missing_evidence") if isinstance(assessment, dict) else None
    if not isinstance(items, list):
        return (NOT_RECORDED_OLDER,)
    if not items:
        return ("None listed in this record.",)
    return tuple(bounded(display_text(str(item), home), ITEM_LIMIT) for item in items)


def _plural(count: int, word: str) -> str:
    return f"{count} {word}" + ("" if count == 1 else "s")


def _window_summary(assessment) -> str:
    counts = [_int(assessment.get(key)) for key in ("event_count", "files_count", "directories_count")]
    if any(value is None for value in counts):
        return NOT_RECORDED
    return " · ".join(_plural(count, word) for count, word in zip(counts, ("event", "file", "folder")))


# --- File Activity record ---------------------------------------------------------
@dataclass(frozen=True)
class EventRecordView:
    record_id: int | None
    filename: str
    path: str                 # display form
    operation: str
    move_source: str          # display form, "" unless a move source was recorded
    level: str
    score: int | None
    unscored: bool
    legacy_level: bool
    pill: str
    tone: str
    what_happened: str
    rows: tuple[tuple[str, str], ...]
    missing: tuple[str, ...]
    response: tuple[tuple[str, str], ...]
    supplementary: tuple[tuple[str, str], ...]

    @property
    def summary_rows(self) -> tuple[tuple[str, str], ...]:
        """Essential rows first (UX3); together with ``detail_rows`` exactly ``rows``."""
        return tuple(item for item in self.rows if item[0] in SUMMARY_ROW_LABELS)

    @property
    def detail_rows(self) -> tuple[tuple[str, str], ...]:
        return tuple(item for item in self.rows if item[0] not in SUMMARY_ROW_LABELS)

    @classmethod
    def from_record(cls, record: dict, home: str | None = None) -> "EventRecordView":
        assessment = record.get("assessment") if isinstance(record.get("assessment"), dict) else {}
        level = str(record.get("level", ""))
        unscored = level == UNSCORED_LEVEL
        legacy = level == LEGACY_LEVEL
        score = None if unscored else _int(record.get("score"))
        operation = str(record.get("operation") or NOT_RECORDED)
        path = str(record.get("path") or "")
        shown = display_path(path, home) or NOT_RECORDED
        correlation = record.get("operation_correlation")
        move_source = ""
        if operation == "moved" and isinstance(correlation, dict) and isinstance(correlation.get("move_source"), str):
            move_source = display_path(correlation["move_source"], home)
        level_text = f"{level} (legacy level)" if legacy else level
        if unscored:
            pill = "UNSCORED"
            happened = (f"A “{operation}” operation was recorded after its evidence window had closed. It was "
                        "stored without a risk score or response decision.")
        else:
            pill = f"{level_text.upper()} · {score if score is not None else '—'}/100"
            happened = (f"A “{operation}” operation was recorded while its evidence window was assessed as {level_text} "
                        f"({score if score is not None else NOT_RECORDED} out of 100). The assessment describes the "
                        "activity in that window, not this file alone; it is not a file-level verdict.")
        source = record.get("source")
        kind = source if source in SOURCE_SHORT else ""
        before, after = _number(record.get("entropy_before")), _number(record.get("entropy_after"))
        if before is None and after is None:
            entropy = NOT_MEASURED
        else:
            entropy = (f"{before:.2f}" if before is not None else NOT_MEASURED) + " → " + \
                      (f"{after:.2f}" if after is not None else NOT_MEASURED) + " bits/byte"
        thresholds = assessment.get("config") if isinstance(assessment.get("config"), dict) else {}
        unc, high, window = (thresholds.get("uncertain_threshold"), thresholds.get("high_threshold"),
                             _number(thresholds.get("window_seconds")))
        recorded = (f"Uncertain ≥ {unc} · High ≥ {high} · {window:g} s window"
                    if unc is not None and high is not None and window is not None else NOT_RECORDED)
        rows = [("Full path", shown), ("Recorded operation", operation)]
        if operation == "moved":
            rows.append(("Move source", move_source or NOT_RECORDED))
        rows += [("Recorded time", format_time(record.get("timestamp"))),
                 ("Observed by collector", format_time(record["observed_at"]) if record.get("observed_at") is not None
                  else NOT_RECORDED),
                 ("Evidence source", SOURCE_SHORT.get(kind, f"{source}" if source else UNAVAILABLE)),
                 ("Writer", writer_text(record.get("attribution"))),
                 ("Sampled Shannon entropy", entropy),
                 ("Measurement scope", ENTROPY_SCOPE.get(kind, ENTROPY_SCOPE_UNKNOWN)),
                 ("Window assessment", "Not scored" if unscored else _window_summary(assessment)),
                 ("Recorded thresholds", recorded)]
        supplementary = tuple((label, "Recorded" if record.get(key) is not None else NOT_RECORDED)
                              for key, label in (("block_entropy", "Block entropy"), ("file_header", "File header"),
                                                 ("chi_square", "Chi-square"),
                                                 ("operation_correlation", "Operation correlation")))
        response = tuple(response_rows(record.get("response"), kind, home))
        return cls(_int(record.get("id")), filename(path) or NOT_RECORDED, shown, operation, move_source, level,
                   score, unscored, legacy, pill, "neutral" if unscored else level_tone(level), happened, tuple(rows),
                   _missing(assessment, home), response, supplementary)


# --- Security alert --------------------------------------------------------------
class _KeyView:
    """Duck-typed input for explanations.assessment_source (reads .key and .attribution only)."""

    def __init__(self, key, attribution):
        self.key = key if isinstance(key, str) else ""
        self.attribution = attribution


@dataclass(frozen=True)
class AlertView:
    alert_id: int | None
    level: str
    score: int | None
    status: str
    title: str
    tone: str
    recorded_time: str
    source: str
    meta: str
    explanation: tuple[tuple[str, str], ...]
    signals: tuple[RecordedSignal, ...]
    configuration: tuple[tuple[str, str], ...]
    missing: tuple[str, ...]
    response: tuple[tuple[str, str], ...]
    policy: tuple[tuple[str, str], ...]
    source_note: str
    evidence_text: str
    source_short: str = ""                            # alert-list cell only (R2)
    glance: tuple[tuple[str, str], ...] = ()          # at-a-glance rows from recorded fields (UX5)

    @classmethod
    def from_record(cls, alert: dict, home: str | None = None) -> "AlertView":
        assessment = alert.get("assessment") if isinstance(alert.get("assessment"), dict) else {}
        response = alert.get("response") if isinstance(alert.get("response"), dict) else None
        level = str(alert.get("level", ""))
        score = _int(alert.get("score"))
        key = alert.get("key") or assessment.get("key")
        attribution = assessment.get("attribution")
        source_line = assessment_source(_KeyView(key, attribution))
        phrase = source_line.removeprefix("Source: ") if source_line else UNAVAILABLE.lower()
        source = phrase[:1].upper() + phrase[1:]
        kind = _source_kind(key)
        signals = recorded_signals(assessment)
        config = assessment.get("config") if isinstance(assessment.get("config"), dict) else {}
        level_text = f"{level} (legacy level)" if level == LEGACY_LEVEL else level
        window = _window_summary(assessment)
        happened = (f"When this alert was recorded, the evidence window from {phrase} was assessed as "
                    f"{level_text} with a score of {score if score is not None else NOT_RECORDED} out of 100"
                    + (f" ({window})." if window != NOT_RECORDED else "."))
        contributing = [s for s in signals if s.points and s.points > 0]
        why = ("Contributing indicators: " + "; ".join(f"{s.name} (+{s.points})" for s in contributing) + "."
               if contributing else "No indicator contributed points in this record.")
        missing = _missing(assessment, home)
        unknown = " ".join([NOT_CONFIRMED,
                            "The activity came from CipherSentry's own lab worker." if attribution == "cooperative_lab"
                            else "The writing process is not verified."]
                           + [item for item in missing[:2] if item not in (NOT_RECORDED_OLDER,
                                                                           "None listed in this record.")])
        if response is None:
            done = "The response was not recorded in this record. " + VIEW_NO_ACTION
        else:
            action = response.get("action")
            outcome = response.get("outcome")
            done = (f"Recorded decision: {ACTION_TEXT.get(action, str(action).replace('_', ' ')) if action else NOT_RECORDED}. "
                    f"Outcome: {OUTCOME_TEXT.get(outcome, str(outcome).replace('_', ' ')) if outcome else NOT_RECORDED}. "
                    + VIEW_NO_ACTION)
        explanation = tuple(zip(EXPLANATION_TITLES, (happened, why, bounded(unknown, TEXT_LIMIT), done, NEXT_STEP)))
        response_list = tuple(response_rows(response, kind, home))
        lines = [display_text(str(alert.get("reason", "")), home), "",
                 f"Risk: {level_text} ({score if score is not None else NOT_RECORDED} / 100)",
                 f"Recorded response: {dict(response_list).get('Recorded decision', NOT_RECORDED)}", "", "EVIDENCE"]
        for signal in signals:
            lines.extend([f"{signal.name}: {signal.value} ({signal.status})", display_text(signal.explanation, home), ""])
        lines.append("RECORDED CONFIGURATION")
        lines.extend(f"{label}: {value}" for label, value in config_rows(config))
        lines.extend(["", "MISSING / UNCERTAIN EVIDENCE"])
        lines.extend(missing)
        status = STATUS_TEXT.get(alert.get("status"), str(alert.get("status")))
        recorded_time = format_time(alert.get("timestamp"))
        policy = policy_short(response, config)
        glance = (("Status", STATUS_GLANCE.get(status, status) + " · "
                   + (recorded_time if recorded_time == TIME_NOT_RECORDED else f"recorded {recorded_time}")),
                  ("Source", f"{source} · {writer_text(attribution)}"),
                  ("Certainty", NOT_CONFIRMED),
                  ("Policy", policy if policy.startswith(("Policy not recorded", "Custom policy"))
                   else f"{policy} · audit only"),
                  ("Next step", NEXT_STEP_SHORT))
        return cls(_int(alert.get("id")), level, score, status,
                   ALERT_TITLES.get(level, ALERT_TITLE_OTHER), level_tone(level), recorded_time,
                   source, f"Recorded alert · {policy} · {writer_text(attribution)}",
                   explanation, signals, tuple(config_rows(config)), missing, response_list,
                   tuple(policy_rows(response)), FOLDER_NO_AUTOMATIC if kind == "folder" else "",
                   "\n".join(lines), SOURCE_TABLE.get(kind, source), glance)


def template_texts() -> list[str]:
    """Every fixed sentence, for the forbidden-term test."""
    return [EVENT_PLACEHOLDER, ALERT_PLACEHOLDER_TITLE, ALERT_PLACEHOLDER_BODY, NO_ALERTS, NO_ALERTS_BODY,
            NO_EVENTS_TITLE, NO_EVENTS_BODY, NO_MATCH_TITLE, NO_MATCH_BODY, INVESTIGATION_NOTE, REVIEW_NOTE,
            PRIVACY_NOTE, ALERTS_PRIVACY_NOTE, EXPORT_NOTE, EXPORT_TOOLTIP, TECHNICAL_RECORD_NOTE, SUPPLEMENTARY_NOTE,
            ENTROPY_SCOPE_UNKNOWN, RECORDED_DETAILS, SELECTED_PREFIX, VIEW_EVIDENCE, SCORE_CAPTION, NEXT_STEP_SHORT,
            *STATUS_GLANCE.values(),
            NEXT_STEP, NOT_CONFIRMED, VIEW_NO_ACTION, FOLDER_NO_AUTOMATIC, *ENTROPY_SCOPE.values(),
            *COUNT_CAPTIONS.values(), *ALERT_TITLES.values(), ALERT_TITLE_OTHER, *EXPLANATION_TITLES]


__all__ = ["AlertView", "EventRecordView", "RecordedSignal", "display_path", "display_text", "forbidden_terms_in",
           "format_time", "policy_rows", "profile_prefix", "recorded_signals", "response_rows", "search_text",
           "template_texts"]
