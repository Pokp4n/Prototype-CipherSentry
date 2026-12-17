"""Simulation Lab presentation model (M7-C.3).

Pure and Qt-free. A ``LabView`` is a frozen copy of the values the controller already
records for the current lab run (``controller.lab``, ``lab_active``, ``detection_policy``
and the configured response mode). Everything below turns those recorded values into fixed
display text; nothing is measured, estimated or re-scored here, and no controller method is
called. The button rules reproduce the pre-C.3 ``MainWindow.refresh_lab`` rules exactly.

Two recorded fields have limited meaning and are presented with that meaning (M7-E review):
``elapsed`` is shown only while a run is active (after completion it may hold either a
worker-reported duration or an application-clock value), and ``files_at_containment`` is
the completed-fixture count last recorded while paused, not a fixed snapshot.
"""
from __future__ import annotations

from dataclasses import dataclass
import time
from types import MappingProxyType

from .explanations import bounded, redact_error
from .history import display_path

# --- scenarios (descriptions verified against lab_worker.py) ----------------------------------


@dataclass(frozen=True)
class Scenario:
    key: str
    name: str
    eyebrow: str
    description: str
    progress_unit: str
    icon: str            # painted fallback icon name (widgets.draw_icon)
    asset: str | None    # bundled design icon, if any


SCENARIOS = (
    Scenario("suspicious", "Rapid modification burst", "Harmless suspicious workload",
             "Rewrites each generated file with pseudorandom bytes and renames it. No encryption and no malware.",
             "Fixtures processed", "activity", "warning"),
    Scenario("benign", "Ordinary bulk text edits", "Legitimate workload",
             "Updates generated text files rapidly across four folders.",
             "Fixtures processed", "file", "file"),
    Scenario("compression", "Legitimate ZIP creation", "Legitimate workload",
             "Creates a ZIP archive of each generated file and keeps the originals.",
             "ZIP archives created", "folder", None),
)
SCENARIO_BY_KEY = MappingProxyType({scenario.key: scenario for scenario in SCENARIOS})
UNKNOWN_SCENARIO = "Controlled workload"
NO_SCENARIO = "No scenario running"

# --- fixed page text -----------------------------------------------------------------------------

BANNER_TITLE = "Controlled lab only"
BANNER_TEXT = ("Generated disposable fixtures in a new folder · No real ransomware · "
               "No user files or user-selected targets · Nothing runs until you select Run scenario")
RUN_LABEL = "Run scenario"
PAUSE_LABEL = "Pause worker"
RELEASE_LABEL = "Release worker"
STOP_LABEL = "Stop experiment"
RELEASE_NOTE = ("Manual pause is limited to this verified worker. Simulation mode is an explicit opt-in in "
                "Settings. Release bypasses automatic pause for the rest of the run.")
CONFIGURATION_NOTE = "Configuration rows show the current settings, which can change during a run."
PROVENANCE = ("Each finished run (completed, stopped or failed) is appended to lab-results.jsonl in the data "
              "folder with the settings at completion. Those settings do not show whether the configuration "
              "changed during the run.")
LIMITATION = ("Controlled demonstration with generated files. It does not measure detection accuracy or how "
              "CipherSentry performs against real ransomware.")
POLICY_D_NOTE = ("Policy D is experimental and alert-only. The lab worker does not record chi-square "
                 "measurements, so the experimental chi-square rule has no lab evidence. Nothing is substituted.")

PAUSE_TIP = "Manually pause CipherSentry's own verified lab worker."
RELEASE_TIP = "Resume the worker. Automatic pause is then bypassed for the rest of this run."
STOP_TIP = ("Stop CipherSentry's own verified lab worker. This is not a general ransomware termination "
            "feature.")
RUN_DISABLED = "Unavailable while a lab worker process is active."
PAUSE_DISABLED = "Available while the worker is running."
RELEASE_DISABLED = "Available while the worker is temporarily paused."
STOP_DISABLED = "Available while a lab worker process is active."

LATENCY_TITLE = "First High latency"
PROGRESS_PAUSED_TITLE = "Progress while paused"
PEAK_TITLE = "Peak risk"
LATENCY_DEFINITION = "First accepted lab event → first High assessment (this computer's clock)"
PAUSED_DEFINITION = ("Completed fixture changes last recorded while paused: set at the first pause and updated "
                     "by changes accepted while paused · not a fixed snapshot")
PEAK_DEFINITION = "Highest score of this run's scored lab assessments · points, not a probability"
NO_RUN_YET = "No run yet"
NO_ASSESSMENT = "No assessment yet"
NO_ASSESSMENT_RECORDED = "No assessment recorded in this run"
NO_HIGH_YET = "No High assessment yet"
NO_HIGH_RECORDED = "No High assessment recorded · latency unavailable"
NOT_PAUSED = "Not paused in this run"
UNAVAILABLE = "—"
GAUGE_LEVEL = "Peak risk"
GAUGE_NO_RECORD = "No assessment recorded"

ERROR_LIMIT = 300
STATUS_LIMIT = 40

# --- states ----------------------------------------------------------------------------------------

ACTIVE_STATES = frozenset({"Starting", "Running", "Contained"})
FINISHED_STATES = frozenset({"Completed", "Stopped", "Failed"})
KNOWN_STATES = frozenset({"Idle"}) | ACTIVE_STATES | FINISHED_STATES
_CHIPS = MappingProxyType({
    "Idle": ("Ready", "neutral"), "Starting": ("Starting", "info"), "Running": ("Running", "info"),
    "Contained": ("Temporarily paused", "warning"), "Completed": ("Completed", "success"),
    "Stopped": ("Stopped", "neutral"), "Failed": ("Failed", "danger"),
})


def _number(value, default=None):
    return value if type(value) in (int, float) else default


@dataclass(frozen=True)
class LabView:
    """Frozen copy of the recorded lab values the page may show."""
    status: str = "Idle"
    scenario: str = ""
    completed: int = 0
    total: int = 60
    pid: int | None = None
    root: str = ""
    first_event_at: float | None = None
    first_high_at: float | None = None
    contained_at: float | None = None
    files_at_containment: int | None = None
    released: bool = False
    released_at: float | None = None
    elapsed: float | None = None
    peak_score: int = 0
    error: str = ""
    suspension_attempts: int = 0
    suspension_failures: int = 0
    last_containment_error: str = ""
    active: bool = False
    policy_name: str | None = None
    policy_fingerprint: str = ""
    policy_experimental: bool = False
    process_action_possible: bool = False
    response_mode: str = "alert_only"


def lab_view(lab, active: bool, policy, response_mode) -> LabView:
    """Copy recorded values; anything missing or of an unexpected type falls back to 'not recorded'."""
    lab = lab if isinstance(lab, dict) else {}
    policy = policy if isinstance(policy, dict) else {}
    total = _number(lab.get("total"), 60)
    return LabView(
        status=str(lab.get("status") or "Idle"),
        scenario=str(lab.get("scenario") or ""),
        completed=int(_number(lab.get("completed"), 0)),
        total=int(total) if total and total > 0 else 60,
        pid=lab.get("pid") if type(lab.get("pid")) is int else None,
        root=str(lab.get("root") or ""),
        first_event_at=_number(lab.get("first_event_at")),
        first_high_at=_number(lab.get("first_high_at")),
        contained_at=_number(lab.get("contained_at")),
        files_at_containment=lab.get("files_at_containment") if type(lab.get("files_at_containment")) is int else None,
        released=lab.get("released") is True,
        released_at=_number(lab.get("released_at")),
        elapsed=_number(lab.get("elapsed")),
        peak_score=int(_number(lab.get("peak_score"), 0)),
        error=str(lab.get("error") or ""),
        suspension_attempts=int(_number(lab.get("suspension_attempts"), 0)),
        suspension_failures=int(_number(lab.get("suspension_failures"), 0)),
        last_containment_error=str(lab.get("last_containment_error") or ""),
        active=bool(active),
        policy_name=policy.get("name") if isinstance(policy.get("name"), str) else None,
        policy_fingerprint=str(policy.get("fingerprint") or ""),
        policy_experimental=policy.get("experimental") is True,
        process_action_possible=policy.get("process_action_possible") is True,
        response_mode="simulation" if response_mode == "simulation" else "alert_only",
    )


# --- chip and controls -------------------------------------------------------------------------------


def chip(view: LabView) -> tuple[str, str]:
    """Status chip text and StatusPill tone. An unknown status is shown raw and neutral, never guessed."""
    if view.status == "Running" and view.released:
        return "Released · running", "info"
    if view.status in _CHIPS:
        return _CHIPS[view.status]
    return bounded(view.status, STATUS_LIMIT), "neutral"


@dataclass(frozen=True)
class Controls:
    run: bool
    pause: bool
    release: bool
    stop: bool


def controls(view: LabView) -> Controls:
    """Exactly the pre-C.3 enable rules (window.py refresh_lab at 9f053cf)."""
    return Controls(run=not view.active,
                    pause=view.active and view.status == "Running",
                    release=view.active and view.status == "Contained",
                    stop=view.active)


def run_accessible_name(scenario: Scenario) -> str:
    return f"{RUN_LABEL}: {scenario.name}"


def run_tooltip(scenario: Scenario) -> str:
    return f"Start the {scenario.name} workload in a new disposable lab folder."


def control_descriptions(view: LabView) -> dict[str, str]:
    """Accessible description per control: what it does when enabled, why it is unavailable otherwise."""
    state = controls(view)
    return {"pause": PAUSE_TIP if state.pause else PAUSE_DISABLED,
            "release": RELEASE_TIP if state.release else RELEASE_DISABLED,
            "stop": STOP_TIP if state.stop else STOP_DISABLED,
            "run": "" if state.run else RUN_DISABLED}


# --- experiment panel ----------------------------------------------------------------------------------


def title(view: LabView) -> str:
    if not view.scenario:
        return NO_SCENARIO
    scenario = SCENARIO_BY_KEY.get(view.scenario)
    return scenario.name if scenario else UNKNOWN_SCENARIO


def progress(view: LabView) -> tuple[str, str, int, int]:
    """(unit label, "n / total", bar value, bar maximum). No percentage or estimate."""
    scenario = SCENARIO_BY_KEY.get(view.scenario)
    unit = scenario.progress_unit if scenario else "Fixtures processed"
    completed = max(0, min(view.completed, view.total))
    return unit, f"{completed} / {view.total}", completed, view.total


def worker_detail(view: LabView) -> str:
    """The verified worker's PID when recorded; otherwise the fixed placeholder."""
    if view.pid is not None:
        return f"Verified lab worker · PID {view.pid}"
    return "Lab run folder" if view.root else "A new disposable lab folder is created for every run."


def run_folder(view: LabView, home: str | None = None) -> str:
    """The recorded run folder, with the profile prefix shortened for display only ("" if none)."""
    return display_path(view.root, home) if view.root else ""


def elapsed_text(view: LabView) -> str:
    """Time since launch, only while the run is active (OD-C3-6); empty otherwise."""
    if not (view.active and view.status in ACTIVE_STATES) or view.elapsed is None or view.elapsed < 0:
        return ""
    return f"Time since launch: {view.elapsed:.0f} s (this computer's clock)"


def configuration_rows(view: LabView) -> list[tuple[str, str]]:
    fingerprint = view.policy_fingerprint[:12]
    fingerprint_text = f" · fingerprint {fingerprint}…" if fingerprint else ""
    if view.policy_name is None:
        policy = f"Custom configuration (not a registered policy){fingerprint_text}"
    else:
        experimental = " · experimental" if view.policy_experimental else ""
        policy = f"{view.policy_name}{experimental}{fingerprint_text}"
    configured = ("Simulation (explicit opt-in in Settings)" if view.response_mode == "simulation"
                  else "Alert-only")
    effective = ("Automatic pause possible for the verified lab worker only, after separate safety checks"
                 if view.process_action_possible
                 else "Alert-only: no automatic process action under the current configuration")
    rows = [("Detection policy (current)", policy), ("Configured response", configured),
            ("Effective automatic response", effective)]
    if view.policy_name == "D":
        rows.append(("Policy D", POLICY_D_NOTE))
    return rows


# --- metrics ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Metric:
    value: str
    suffix: str
    caption: str


def assessment_available(view: LabView) -> bool:
    """A lab event was accepted in this run, so ``peak_score`` is a recorded score (SL-F1)."""
    return view.first_event_at is not None


def gauge_unavailable_text(view: LabView) -> str:
    """Gauge text when no lab assessment is recorded: never a 0 score (OD-C3-2)."""
    if view.status == "Idle":
        return NO_RUN_YET
    return GAUGE_NO_RECORD if view.status in FINISHED_STATES else NO_ASSESSMENT


def latency_metric(view: LabView) -> Metric:
    if view.first_event_at is not None and view.first_high_at is not None:
        return Metric(f"{max(0.0, view.first_high_at - view.first_event_at):.2f} s", "", LATENCY_DEFINITION)
    if view.status == "Idle":
        return Metric(UNAVAILABLE, "", NO_RUN_YET)
    return Metric(UNAVAILABLE, "", NO_HIGH_RECORDED if view.status in FINISHED_STATES else NO_HIGH_YET)


def paused_metric(view: LabView) -> Metric:
    if view.files_at_containment is not None:
        return Metric(str(view.files_at_containment), f"/ {view.total}", PAUSED_DEFINITION)
    return Metric(UNAVAILABLE, "", NO_RUN_YET if view.status == "Idle" else NOT_PAUSED)


def peak_metric(view: LabView) -> Metric:
    if assessment_available(view):
        return Metric(str(view.peak_score), "/ 100", PEAK_DEFINITION)
    if view.status == "Idle":
        return Metric(UNAVAILABLE, "", NO_RUN_YET)
    return Metric(UNAVAILABLE, "", NO_ASSESSMENT_RECORDED if view.status in FINISHED_STATES else NO_ASSESSMENT)


# --- status message and pause outcome --------------------------------------------------------------------


# A POSIX-style absolute path inside a recorded error: a "/" that starts a word (at the start, or after whitespace, a
# quote or an opening bracket) and is followed by a first directory name and another "/" or "\" separator. The shared
# redact_error reduces drive-letter paths only, so on Ubuntu a lab folder such as /tmp/.../data\lab\run-1 would be
# shown in full (CI-C3-1). As in the shared rule, a path runs to the end of the line or the next quote, so a
# directory name containing spaces is never partly shown, and the reduced form keeps only the final component.
_PATH_OPENERS = "'\"([=,;<"
_PATH_ENDS = "'\"\n"


def _reduce_posix_paths(text: str) -> str:
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        if text[i] == "/" and (i == 0 or text[i - 1].isspace() or text[i - 1] in _PATH_OPENERS):
            j = i + 1
            while j < n and not (text[j].isspace() or text[j] in "/\\'\""):
                j += 1
            if j > i + 1 and j < n and text[j] in "/\\":
                end = j
                while end < n and text[end] not in _PATH_ENDS:
                    end += 1
                parts = [part for part in text[i:end].replace("\\", "/").split("/") if part]
                out.append("…\\" + parts[-1])
                i = end
                continue
        out.append(text[i])
        i += 1
    return "".join(out)


def _error(text: str) -> str:
    """A recorded error for display: absolute paths reduced to their final component, then bounded."""
    return bounded(redact_error(_reduce_posix_paths(str(text))), ERROR_LIMIT).rstrip(".")


def status_message(view: LabView) -> str:
    """One message from fixed templates; every variable part is a recorded value. First rule wins."""
    status = view.status
    if status not in KNOWN_STATES:
        return ""
    if status == "Idle":
        message = "Choose one of the three controlled workloads. Nothing runs until you select Run scenario."
    elif status == "Starting":
        message = "Preparing generated fixtures and verifying CipherSentry's own worker before it starts."
    elif status == "Failed":
        message = ("The run did not complete. "
                   + (f"Recorded error: {_error(view.error)}." if view.error else "No error detail was recorded."))
    elif status == "Contained":
        message = ("CipherSentry's own verified lab worker is temporarily paused. It stays paused until you "
                   "select Release worker or Stop experiment.")
    elif status == "Running" and view.released:
        message = "You released the worker. Automatic pause is bypassed for the rest of this run."
    elif status == "Running" and view.first_high_at is not None:
        message = "A High assessment was recorded."
        if view.suspension_attempts == 0 and view.suspension_failures == 0:
            message += (" The effective response is alert-only, so no automatic pause is attempted."
                        if not view.process_action_possible else
                        " No pause has been attempted. Automatic pause needs further separate checks; see the "
                        "response record in Security Alerts.")
    elif status == "Running":
        message = "Running. No High assessment has been recorded in this run yet."
    elif status == "Completed":
        message = f"Completed all {view.total} operations."
        if view.released:
            message += " Released during the run."
        message += " Results describe this controlled demonstration only."
    else:  # Stopped
        message = ("You stopped CipherSentry's own verified lab worker. Results up to the stop are shown."
                   if view.pid is not None else
                   "You stopped the run before the worker was verified. Results up to the stop are shown.")
    if view.suspension_failures > 0:
        # A failure is counted for a request that did not take effect, whether or not a pause action was attempted
        # (the controller also counts one when identity revalidation fails before any attempt).
        message += " A pause request did not take effect"
        message += " and no pause action was attempted." if view.suspension_attempts == 0 else "."
        if view.last_containment_error:
            message += f" Last recorded error: {_error(view.last_containment_error)}."
    return message


def message_tone(view: LabView) -> str:
    if view.status == "Failed" or view.suspension_failures > 0:
        return "danger"
    if view.status == "Contained":
        return "warning"
    return "info"


def outcome_rows(view: LabView) -> list[tuple[str, str]]:
    """Recorded pause outcomes; empty when there was no attempt, failure or release.
    Manual and automatic attempts are not told apart here (the action history records the reason)."""
    if not (view.suspension_attempts or view.suspension_failures or view.released):
        return []
    released = "No"
    if view.released:
        released = "Yes"
        if view.released_at is not None:
            released += " · " + time.strftime("%H:%M:%S", time.localtime(view.released_at))
    return [("Pause attempts (manual and automatic combined)", str(view.suspension_attempts)),
            ("Pause requests that did not take effect", str(view.suspension_failures)),
            ("Last pause error", _error(view.last_containment_error) if view.last_containment_error
             else "None recorded"),
            ("Released by you", released)]


def all_templates() -> list[str]:
    """Every fixed text this model can produce (vocabulary guard input)."""
    texts = [BANNER_TITLE, BANNER_TEXT, RUN_LABEL, PAUSE_LABEL, RELEASE_LABEL, STOP_LABEL, RELEASE_NOTE,
             CONFIGURATION_NOTE, PROVENANCE, LIMITATION, POLICY_D_NOTE, PAUSE_TIP, RELEASE_TIP, STOP_TIP,
             RUN_DISABLED, PAUSE_DISABLED, RELEASE_DISABLED, STOP_DISABLED, LATENCY_TITLE, PROGRESS_PAUSED_TITLE,
             PEAK_TITLE, LATENCY_DEFINITION, PAUSED_DEFINITION, PEAK_DEFINITION, NO_RUN_YET, NO_ASSESSMENT,
             NO_ASSESSMENT_RECORDED, NO_HIGH_YET, NO_HIGH_RECORDED, NOT_PAUSED, NO_SCENARIO, UNKNOWN_SCENARIO,
             GAUGE_LEVEL, GAUGE_NO_RECORD, "Lab run folder", "A new disposable lab folder is created for every run."]
    for scenario in SCENARIOS:
        texts += [scenario.name, scenario.eyebrow, scenario.description, scenario.progress_unit,
                  run_accessible_name(scenario), run_tooltip(scenario)]
    texts += [text for text, _tone in _CHIPS.values()] + ["Released · running"]
    return texts
