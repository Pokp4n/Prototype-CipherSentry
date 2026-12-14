"""Qt coordination boundary: worker threads emit data; the GUI owns state and SQLite."""
from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import replace
import json
import math
import os
from pathlib import Path
import sys
import threading
import time

import psutil
from PySide6.QtCore import QObject, QProcess, QTimer, Signal

from .containment import ManagedContainment
from .process_identity import OwnedProcessLaunch
from .engine import (
    DETECTION_POLICIES, RULE_CHI_SQUARE_TRANSITION, RULE_RELATED_PATHS, Assessment, FileEvent, RiskConfig,
    RiskEngine, action_eligible_policy_name, detection_policy_name, policy_fingerprint,
)
from .etw_correlation import ATTRIBUTION_STATUSES, MAX_REFS_REPORTED, FolderWriteCorrelation
from .etw_process_context import validate_context
from .etw_sidecar import CollectorReadiness, collector_readiness
from .etw_watchdog_probe import CandidateMatch
from .etw_stream import FINAL_STATES as ETW_FINAL_STATES
from .attribution import collect_process_context
from .monitor import FolderMonitor
from .response import evaluate_response
from .storage import EventStore
from .telemetry import WATCHDOG_CAPABILITIES


# Supplementary content evidence that only the folder monitor produces, from the
# bytes it sampled itself. Worker telemetry is self-reported by the lab child, so
# a non-null value is refused even when it is well formed (M3B Step 3A closed the
# block-entropy gap; chi-square is refused from the start).
_MONITOR_ONLY_EVIDENCE = (
    ("block_entropy", "block-entropy"),
    ("file_header", "file-header"),
    ("operation_correlation", "operation-correlation"),
    ("chi_square", "chi-square"),
)


# ETW candidate audit vocabulary (M5). Anything else is refused, not repaired.
_ETW_PROVENANCE = frozenset({
    "collector_reported_live", "synthetic_self_test", "historical_replay", "test_fixture",
    "legacy_schema1_unframed", "unknown", "unspecified",
})
_ETW_KERNEL_LOSS = frozenset({
    "unknown", "unknown_until_session_end", "reported_zero", "reported_nonzero", "unavailable",
    "not_applicable", "unavailable_legacy_schema",
})
_ETW_SESSION_STATES = frozenset({"awaiting_start", "active", "legacy_schema1_unframed"}) | ETW_FINAL_STATES
_ETW_STATUS_KEYS = frozenset({
    "state", "provenance", "session_id", "schema", "collector_version", "mode", "duration_seconds",
    "writes_received", "writes_in_root", "last_seq", "sequence_gaps", "queue_dropped", "events_lost",
    "events_lost_source", "kernel_loss_status", "unnamed_write_callbacks", "out_of_scope_write_callbacks",
    "name_cache_resets", "collector_status", "known_gaps", "reason",
})
_MAX_EVENT_LINKS = 4096


def _evidence_completeness(known_gaps: tuple, stream_state: str | None) -> str:
    """Completeness label at the moment a candidate is recorded (never upgraded later)."""
    if known_gaps:
        return "degraded"
    if stream_state == "completed":
        return "no_known_gaps"
    return "unknown_until_stream_end" if stream_state is not None else "unknown"


def _short_label(value, limit: int = 48) -> bool:
    return isinstance(value, str) and 0 < len(value) <= limit and value.replace("_", "").isalnum()


def _worker_event_fields(value) -> dict:
    """Check a lab worker's event object before it becomes a FileEvent.

    Worker events are reported by the cooperative lab child, not observed by the
    folder monitor, so they may not carry folder-monitor block-entropy,
    file-header, operation-correlation or chi-square evidence. A missing or null
    field is a normal worker message (dataclass serialization adds it as null).
    Raising ValueError routes a violation through the invalid-worker-response
    path. Validating an evidence object would not establish where it came from,
    so validity is not a reason to accept it.
    """
    if not isinstance(value, dict):
        raise ValueError("Worker event must be an object")
    for field_name, label in _MONITOR_ONLY_EVIDENCE:
        if value.get(field_name) is not None:
            raise ValueError(f"Worker events cannot carry folder-monitor {label} evidence")
    return value


def _policy_audit(config) -> dict:
    """Describe the detection policy an assessment used, for the audit record only (ESR-1B).

    Computed after the response decision and never read back: it is not an
    authorization input. ``name`` None means a custom or unregistered configuration;
    ``action_eligible`` repeats what the response policy derived independently.
    """
    try:
        rebuilt = RiskConfig.from_dict(dict(config))
        if rebuilt.to_dict() != config:
            raise ValueError("not a canonical configuration record")
    except Exception:
        return {"name": None, "fingerprint": None, "registered": False, "experimental": None,
                "action_eligible": False, "note": "Recorded configuration could not be verified."}
    name = detection_policy_name(rebuilt)
    return {"name": name, "fingerprint": policy_fingerprint(rebuilt), "registered": name is not None,
            "experimental": bool(rebuilt.experimental_rules),
            "action_eligible": action_eligible_policy_name(rebuilt) is not None}


def _required_collection(config: RiskConfig) -> dict[str, str]:
    """Monitor collection switches that the selected experimental rules read (M3B Step 3B).

    Default policies (m3-v1, or m3b-v2 without these rules) need none, so
    default monitoring is unchanged.
    """
    required = {}
    if config.uses_rule(RULE_CHI_SQUARE_TRANSITION):
        required["COLLECT_CHI_SQUARE"] = "chi-square"
    if config.uses_rule(RULE_RELATED_PATHS):
        required["COLLECT_OPERATION_CORRELATION"] = "operation-correlation"
    return required


class Controller(QObject):
    changed = Signal()
    event_received = Signal(object, object)
    assessment_changed = Signal(object)
    lab_changed = Signal()
    message = Signal(str)
    error = Signal(str)
    _folder_event = Signal(object)
    _monitor_ready = Signal(object)
    _monitor_error = Signal(str)
    _etw_candidate = Signal(object)
    etw_candidate_recorded = Signal(object)
    _etw_session_status = Signal(object)
    etw_session_changed = Signal(object)

    def __init__(self, data_dir: Path, parent=None, *, monitor_factory=None, etw_readiness_provider=None):
        super().__init__(parent)
        self.data_dir = data_dir.expanduser().resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._settings_warning = ""
        self.settings = self._load_settings()
        self.engine = RiskEngine(config=RiskConfig.from_dict(self.settings["risk_config"]))
        self.store = EventStore(self.data_dir / "evidence.sqlite3")
        if self._settings_warning:
            self.store.record_action("settings_migration", self._settings_warning)
        self.current_response = {"action": "monitor", "allowed": False, "reason": "Waiting for evidence", "checks": {}}
        self.monitor_factory = monitor_factory or FolderMonitor
        self.monitor_capabilities = getattr(self.monitor_factory, "capabilities", WATCHDOG_CAPABILITIES).to_dict()
        self._alert_levels: dict[str, str] = {}
        self.etw_candidate_count = 0
        self.etw_latest_candidate: dict | None = None
        # M5: ETW evidence is bound to the monitoring session that produced it.
        self.etw_session: dict | None = None
        self.etw_stale_ignored = 0
        self.etw_invalid_ignored = 0
        # Bounded link from (session, folder observation) to its stored event row.
        self._event_rows: OrderedDict[tuple, int] = OrderedDict()
        self.event_links_evicted = 0
        # Read-only file check, done once: the collector is never started here.
        self.etw_readiness: CollectorReadiness = (etw_readiness_provider or collector_readiness)()
        self._responses: dict[str, dict] = {}
        self.containment = ManagedContainment()
        self.monitor: FolderMonitor | None = None
        self.monitor_starting = False
        # Each monitoring session gets a token; queued events carrying an older
        # token (e.g. delivered after Stop, or after Stop then Start) are ignored.
        self._monitor_session = 0
        self.stale_events_ignored = 0
        self.late_observations = 0
        self.folder: Path | None = None
        self.assessment: Assessment | None = None
        self.recent = deque(maxlen=400)
        self.observed_files: set[str] = set()
        self.total_events = self.store.counts().get("events", 0)
        self.session_events = 0
        self.lab = self._empty_lab()
        self.process: QProcess | None = None
        self.cpu_percent = 0.0
        self.memory_mb = 0.0
        self._self_process = psutil.Process()
        self._self_process.cpu_percent()
        self._stdout_buffer = b""
        self._reading_lab = False
        self._lab_launch = None
        self._lab_ready = False
        self._lab_complete = False
        # Details of the most recent suspension request (see pause_lab).
        self._last_suspension = {"attempted": False, "succeeded": False, "detail": ""}
        self._lab_start_timer = QTimer(self)
        self._lab_start_timer.setSingleShot(True)
        self._lab_start_timer.timeout.connect(lambda: self._fail_lab("Worker identity handshake timed out."))
        self._closed = False
        self._closing = threading.Event()
        self._monitor_thread: threading.Thread | None = None
        self._pending_monitor: FolderMonitor | None = None
        self._folder_event.connect(self._on_folder_event)
        self._monitor_ready.connect(self._on_monitor_ready)
        self._monitor_error.connect(self._on_monitor_warning)
        self._etw_candidate.connect(self._record_etw_candidate)
        self._etw_session_status.connect(self._record_etw_session_status)
        self.error.connect(self._record_error)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._tick)
        self.timer.start(1000)

    @staticmethod
    def _empty_lab() -> dict:
        return {"status": "Idle", "scenario": "", "completed": 0, "total": 60,
                "pid": None, "launch_pid": None, "root": "", "started_at": None, "first_event_at": None,
                "first_high_at": None, "contained_at": None, "files_at_containment": None,
                "released": False, "elapsed": 0.0, "peak_score": 0, "error": "", "process_context": {},
                # M6: actual process-control outcomes, kept apart from policy permission.
                "suspension_attempts": 0, "suspension_failures": 0, "released_at": None,
                "last_containment_error": ""}

    @property
    def monitoring(self) -> bool:
        return self.monitor is not None and self.monitor.running

    @property
    def monitor_session(self) -> int:
        """Token of the current (or most recently started) monitoring session."""
        return self._monitor_session

    @property
    def lab_active(self) -> bool:
        return self.process is not None and self.process.state() != QProcess.ProcessState.NotRunning

    def _load_settings(self) -> dict:
        config = RiskConfig()
        mode = "alert_only"
        try:
            value = json.loads((self.data_dir / "settings.json").read_text(encoding="utf-8"))
            if isinstance(value, dict):
                if value.get("schema_version") == 2:
                    config = RiskConfig.from_dict(value.get("risk_config", {}))
                    if value.get("response_mode") == "simulation":
                        mode = "simulation"
                else:
                    self._settings_warning = "Legacy settings migrated to alert-only mode and updated development rules; simulation requires a new explicit opt-in."
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError) as exc:
            self._settings_warning = f"Settings could not be loaded; using alert-only defaults: {exc}"
            config = RiskConfig()
        return {"schema_version": 2, "threshold": config.high_threshold,
                "auto_contain": mode == "simulation", "response_mode": mode,
                "risk_config": config.to_dict()}

    def save_settings(self, threshold: int, auto_contain: bool, risk_config: dict | None = None) -> None:
        if type(auto_contain) is not bool:
            raise ValueError("Simulation opt-in must be a boolean.")
        values = dict(risk_config if risk_config is not None else self.settings["risk_config"])
        # The policy form has no rule-version controls. Keep the current
        # detection-rule version unless the caller sets it explicitly, so a
        # weight or threshold edit never silently changes the rule set.
        for name in ("rules_version", "experimental_rules"):
            if name not in values and name in self.settings["risk_config"]:
                values[name] = self.settings["risk_config"][name]
        values["high_threshold"] = threshold
        config = RiskConfig.from_dict(values)
        # Evidence collection is fixed for a monitoring session (M3B Step 3B). A
        # rule whose evidence the running monitor is not collecting would be scored
        # without it, so it is refused until monitoring is restarted.
        running = self.monitor if self.monitor is not None else self._pending_monitor
        if running is not None:
            lacking = [label for attribute, label in _required_collection(config).items()
                       if hasattr(running, attribute) and getattr(running, attribute) is not True]
            if lacking:
                raise ValueError(f"Stop monitoring before selecting this experimental rule: {', '.join(lacking)} "
                                 "evidence is not being collected in the current session. Save the policy, then "
                                 "start monitoring again.")
        settings = {"schema_version": 2, "threshold": config.high_threshold,
                    "auto_contain": bool(auto_contain), "response_mode": "simulation" if auto_contain else "alert_only",
                    "risk_config": config.to_dict()}
        target = self.data_dir / "settings.json"
        temporary = target.with_suffix(".tmp")
        temporary.write_text(json.dumps(settings, indent=2), encoding="utf-8")
        temporary.replace(target)
        self.settings = settings
        self.engine.configure(config)
        self.assessment = None
        self._alert_levels.clear()
        self._responses.clear()
        self.current_response = {"action": "monitor", "allowed": False, "reason": "Policy changed; awaiting new evidence", "checks": {}}
        self.store.record_action("policy_updated", json.dumps(settings))
        self.message.emit("Response policy saved.")
        self.assessment_changed.emit(None)
        self.changed.emit()

    @property
    def detection_policy(self) -> dict:
        """Name, fingerprint and status of the active detection policy (None name = custom)."""
        config = self.engine.config
        name = detection_policy_name(config)
        experimental = bool(config.experimental_rules)
        return {"name": name, "fingerprint": policy_fingerprint(config), "experimental": experimental,
                # Only a registered, non-experimental policy (ESR-1B) can ever reach the
                # separate lab-containment checks; custom configurations are alert-only.
                "process_action_possible": (action_eligible_policy_name(config) is not None
                                            and self.settings["response_mode"] == "simulation")}

    def select_detection_policy(self, name: str) -> None:
        """Select a registered detection policy by name (M6-C), keeping the response mode.

        Uses the existing settings path, so the session evidence-collection check
        applies: Policy D needs chi-square collection, which is fixed when monitoring
        starts, so it is refused while a monitor without that evidence is running.
        Selecting an experimental policy never enables a process action.
        """
        if not isinstance(name, str) or name not in DETECTION_POLICIES:
            raise ValueError(f"Unknown detection policy; choose one of: {', '.join(DETECTION_POLICIES)}")
        policy = DETECTION_POLICIES[name]
        # Explicit rule fields: save_settings otherwise keeps the current rules when they are omitted.
        values = {**policy.config.to_dict(), "rules_version": policy.config.rules_version,
                  "experimental_rules": list(policy.config.experimental_rules)}
        self.save_settings(policy.config.high_threshold, self.settings["auto_contain"], values)
        self.store.record_action("detection_policy_selected", json.dumps(
            {"name": policy.name, "fingerprint": policy.fingerprint, "experimental": policy.experimental,
             "response_mode": self.settings["response_mode"],
             "note": "Experimental policies are alert-only and cannot authorize any process action."
                     if policy.experimental else "Frozen default policy."}))

    def _record_error(self, text: str) -> None:
        if not self._closed:
            self.store.record_action("error_or_unavailable_evidence", text)

    @property
    def monitor_health(self) -> dict:
        monitor = self.monitor
        return {"running": self.monitoring,
                "baseline_count": monitor.baseline_count if monitor else 0,
                "dropped_events": monitor.dropped_events if monitor else 0,
                "pending": getattr(monitor, "pending_count", 0) if monitor else 0,
                "max_lag_seconds": getattr(monitor, "max_lag_seconds", 0.0) if monitor else 0.0,
                # Observations whose block-entropy evidence was deferred under load (evidence only).
                "block_entropy_deferred": getattr(monitor, "block_deferred_count", 0) if monitor else 0,
                # In-window operation-correlation records removed by its capacity limit (evidence only).
                "correlation_evicted": getattr(monitor, "correlation_evicted_count", 0) if monitor else 0,
                # Observations whose chi-square evidence was deferred under load (evidence only).
                "chi_square_deferred": getattr(monitor, "chi_square_deferred_count", 0) if monitor else 0,
                "late_observations": self.late_observations,
                "stale_events_ignored": self.stale_events_ignored}

    @property
    def etw_status(self) -> dict:
        """ETW readiness, independent of folder monitoring. Never scored."""
        readiness = self.etw_readiness
        return {"file_state": readiness.file_state,
                "detail": readiness.detail,
                "collection_started_by_app": readiness.collection_started,
                "attribution_verified": readiness.attribution_verified,
                "candidate_records": self.etw_candidate_count,
                "session": dict(self.etw_session) if self.etw_session else None,
                "stale_evidence_ignored": self.etw_stale_ignored,
                "invalid_evidence_ignored": self.etw_invalid_ignored}

    def acknowledge_alert(self, alert_id: int) -> None:
        if self.store.acknowledge_alert(alert_id):
            self.changed.emit()

    def choose_folder(self, path: str | Path) -> None:
        folder = Path(path).expanduser().resolve(strict=True)
        if not folder.is_dir():
            raise ValueError("Choose an existing folder.")
        if self.data_dir == folder or folder in self.data_dir.parents or self.data_dir in folder.parents:
            raise ValueError("Choose a narrower folder outside CipherSentry's evidence directory to avoid monitoring its own logs.")
        if self.monitoring or self.monitor_starting:
            raise ValueError("Stop monitoring before changing the folder.")
        self.folder = folder
        self.changed.emit()

    def start_monitor(self) -> None:
        if self.folder is None:
            self.error.emit("Choose a folder to monitor first.")
            return
        if self.monitoring or self.monitor_starting:
            return
        self.monitor_starting = True
        self.changed.emit()
        self._monitor_session += 1
        session = self._monitor_session
        emit = self._folder_event.emit
        # A new monitoring session never inherits an earlier ETW collector session.
        self.etw_session = None

        def deliver(event: FileEvent) -> None:
            emit((session, event))

        # Construct on the GUI thread so close() can cancel even during baseline.
        monitor = self.monitor_factory(self.folder, deliver, self._monitor_error.emit)
        if hasattr(monitor, "correlation_window_seconds"):
            # Operation-correlation evidence uses the engine's evidence window as its horizon.
            monitor.correlation_window_seconds = self.engine.window_seconds
        # Collect the evidence that the selected experimental rules read, for this
        # session's monitor only; the class defaults (chi-square off) are unchanged.
        enabled = []
        for attribute, label in _required_collection(self.engine.config).items():
            if hasattr(monitor, attribute) and getattr(monitor, attribute) is not True:
                setattr(monitor, attribute, True)
                enabled.append(label)
        if enabled:
            self.store.record_action(
                "experimental_evidence_collection",
                f"{', '.join(enabled)} evidence collection enabled for this monitoring session because the selected "
                f"policy uses experimental rules {', '.join(self.engine.config.experimental_rules)}.")
        self._pending_monitor = monitor

        def prepare() -> None:
            try:
                if self._closing.is_set():
                    return
                monitor.start()
                if self._closing.is_set():
                    monitor.stop()
                else:
                    self._monitor_ready.emit(monitor)
            except Exception as exc:
                monitor.stop()
                self._monitor_error.emit(f"Monitor could not start: {exc}")

        self._monitor_thread = threading.Thread(target=prepare, name="ciphersentry-baseline", daemon=True)
        self._monitor_thread.start()

    def _on_monitor_ready(self, monitor: FolderMonitor) -> None:
        self.monitor_starting = False
        self._pending_monitor = None
        if self._closed:
            monitor.stop()
            return
        self.monitor = monitor
        self.store.record_action("monitor_started", f"Folder {self.folder}; baseline {monitor.baseline_count} files")
        self.message.emit(f"Monitoring started. Baseline sampled for {monitor.baseline_count} files.")
        self.changed.emit()

    def _on_monitor_warning(self, text: str) -> None:
        if self._closed:
            return
        if text.startswith("Monitor could not start:"):
            self.monitor_starting = False
        self.error.emit(text)
        self.changed.emit()

    def stop_monitor(self) -> None:
        if self.monitor is not None:
            # Invalidate events already queued on the Qt loop by this session.
            self._monitor_session += 1
            self.monitor.stop()
            self.monitor = None
            self.store.record_action("monitor_stopped", "Folder monitoring stopped by user")
            if self.etw_session and self.etw_session.get("state") not in ETW_FINAL_STATES:
                self.etw_session = {**self.etw_session, "reason": "Monitoring stopped before the ETW stream ended"}
                self.store.record_action("etw_session_status", json.dumps(
                    {"kind": "etw_session_status", "event": "detached_by_monitor_stop", **self.etw_session},
                    ensure_ascii=False))
        self.changed.emit()

    # Stage 5.5G.2 / M5: unverified ETW evidence audit hook
    def submit_etw_candidate(self, candidate: CandidateMatch) -> None:
        """Queue candidate evidence on the controller's Qt thread (any thread may call).

        The candidate must carry the monitoring-session token it was produced
        for (``candidate.monitor_session``); evidence from a stopped or replaced
        session is counted and ignored. This method does not ingest ETW events
        into RiskEngine or control processes.
        """
        self._etw_candidate.emit(candidate)

    def submit_etw_session_status(self, monitor_session: int, status: dict) -> None:
        """Queue an ETW stream integrity snapshot (any thread may call)."""
        self._etw_session_status.emit((monitor_session, status))

    def _etw_session_bound(self, monitor_session) -> bool:
        return (not self._closed and type(monitor_session) is int
                and monitor_session == self._monitor_session and self.monitor is not None
                and self.folder is not None)

    def _record_etw_session_status(self, payload) -> None:
        """Persist ETW stream lifecycle/integrity transitions (never scored)."""
        if self._closed:
            return
        try:
            monitor_session, status = payload
        except (TypeError, ValueError):
            self.etw_invalid_ignored += 1
            return
        if not self._etw_session_bound(monitor_session):
            self.etw_stale_ignored += 1
            return
        try:
            if not isinstance(status, dict) or not set(status) <= _ETW_STATUS_KEYS:
                raise ValueError("unexpected status fields")
            if status.get("state") not in _ETW_SESSION_STATES or status.get("provenance") not in _ETW_PROVENANCE:
                raise ValueError("unknown state or provenance")
            if status.get("kernel_loss_status") not in _ETW_KERNEL_LOSS:
                raise ValueError("unknown kernel loss status")
            encoded = json.dumps(status, ensure_ascii=False, allow_nan=False)
            if len(encoded) > 4096:
                raise ValueError("status too large")
        except (TypeError, ValueError):
            self.etw_invalid_ignored += 1
            return
        previous = self.etw_session
        if previous and previous.get("session_id") and status.get("session_id") not in {None, previous["session_id"]}:
            # One collector session per monitoring session; a second one is refused.
            self.etw_stale_ignored += 1
            return
        self.etw_session = dict(status)
        if previous is None or previous.get("state") != status.get("state"):
            self.store.record_action("etw_session_status", json.dumps(
                {"kind": "etw_session_status", "event": "state_changed", "monitor_session": monitor_session,
                 **status}, ensure_ascii=False))
        self.etw_session_changed.emit(dict(status))
        self.changed.emit()

    def _record_etw_candidate(self, candidate: CandidateMatch) -> None:
        """Persist bounded, read-only correlation evidence as an audit action.

        Candidate PIDs are NEVER promoted to verified writer identity. Audit
        records are separate from scored FileEvents and containment decisions.
        """
        if self._closed:
            return
        if not isinstance(candidate, CandidateMatch) or not isinstance(candidate.evidence, FolderWriteCorrelation):
            self.etw_invalid_ignored += 1
            return
        if not self._etw_session_bound(candidate.monitor_session):
            self.etw_stale_ignored += 1
            return
        registered = self.etw_session.get("session_id") if self.etw_session else None
        if candidate.etw_session_id != registered:
            # Not produced by the collector session registered for this monitoring session.
            self.etw_stale_ignored += 1
            return
        payload = self._validated_candidate_payload(candidate)
        if payload is None:
            self.etw_invalid_ignored += 1
            return
        self.store.record_action("etw_candidate_observation", json.dumps(payload, ensure_ascii=False))
        self.etw_candidate_count += 1
        self.etw_latest_candidate = payload
        self.etw_candidate_recorded.emit(payload)
        self.changed.emit()

    def _validated_candidate_payload(self, candidate: CandidateMatch) -> dict | None:
        evidence = candidate.evidence
        if (candidate.path != evidence.path or candidate.operation != evidence.operation
                or candidate.operation not in {"created", "modified"}
                or evidence.verified_writer_pid is not None
                or evidence.containment_authorized is not False):
            return None
        try:
            path = Path(candidate.path)
            if not path.is_absolute() or not path.resolve(strict=False).is_relative_to(self.folder.resolve()):
                return None
        except (OSError, RuntimeError, ValueError):
            return None
        pids = evidence.unverified_event_pids
        count = evidence.matched_write_count
        if (type(count) is not int or not 0 <= count <= 100_000
                or type(evidence.system_pid4_writes) is not int
                or not 0 <= evidence.system_pid4_writes <= count
                or type(evidence.reader_prior_key_candidates) is not int
                or not 0 <= evidence.reader_prior_key_candidates <= count
                or type(evidence.shared_write_count) is not int
                or not 0 <= evidence.shared_write_count <= count
                or type(evidence.unknown_pid_writes) is not int
                or not 0 <= evidence.unknown_pid_writes <= count
                or not isinstance(pids, tuple) or len(pids) > 128
                or any(type(pid) is not int or not 4 < pid <= 0xFFFFFFFF for pid in pids)
                or evidence.status not in ATTRIBUTION_STATUSES
                or (evidence.status == "no_write_evidence") != (count == 0)
                or (evidence.status == "single_unverified_pid") != (len(pids) == 1)
                or (evidence.status == "multiple_unverified_pids") != (len(pids) > 1)
                or not isinstance(evidence.etw_refs, tuple) or len(evidence.etw_refs) > MAX_REFS_REPORTED
                or any(type(ref) is not int or ref < 1 for ref in evidence.etw_refs)
                or type(evidence.etw_refs_truncated) is not bool
                or not isinstance(evidence.candidate_process_context, tuple)
                or len(evidence.candidate_process_context) > len(pids)):
            return None
        if (candidate.provenance not in _ETW_PROVENANCE
                or candidate.kernel_loss_status not in _ETW_KERNEL_LOSS
                or not isinstance(candidate.known_gaps, tuple) or len(candidate.known_gaps) > 16
                or any(not _short_label(gap) for gap in candidate.known_gaps)
                or (candidate.stream_state is not None and candidate.stream_state not in _ETW_SESSION_STATES)
                or (candidate.folder_ref is not None and (type(candidate.folder_ref) is not int or candidate.folder_ref < 1))
                or (candidate.folder_timestamp is not None and (
                    isinstance(candidate.folder_timestamp, bool)
                    or not isinstance(candidate.folder_timestamp, (int, float))
                    or not math.isfinite(candidate.folder_timestamp)))):
            return None
        try:
            contexts = [validate_context(item, pids) for item in evidence.candidate_process_context]
        except ValueError:
            return None
        event_id = None
        if candidate.folder_timestamp is not None:
            event_id = self._event_rows.get((candidate.monitor_session, candidate.folder_timestamp,
                                             candidate.path, candidate.operation))
        return {
            "schema": 2,
            "kind": "etw_watchdog_candidate",
            "path": candidate.path,
            "operation": candidate.operation,
            "monitor_session": candidate.monitor_session,
            "etw_session_id": candidate.etw_session_id,
            "provenance": candidate.provenance,
            "folder_ref": candidate.folder_ref,
            # Row id of the exact stored folder observation, when still linked.
            "folder_event_id": event_id,
            "matched_write_count": count,
            "unverified_event_pids": list(pids),
            "system_pid4_writes": evidence.system_pid4_writes,
            "unknown_pid_writes": evidence.unknown_pid_writes,
            "reader_prior_key_candidates": evidence.reader_prior_key_candidates,
            "shared_write_count": evidence.shared_write_count,
            "etw_refs": list(evidence.etw_refs),
            "etw_refs_truncated": evidence.etw_refs_truncated,
            "status": evidence.status,
            # Telemetry health is reported separately from attribution status:
            # an apparently complete capture still proves no writer.
            "stream_state": candidate.stream_state,
            "known_gaps": list(candidate.known_gaps),
            # A candidate resolved before the trailer cannot claim completeness;
            # later loss or failure is recorded in the etw_session_status audit.
            "evidence_completeness": _evidence_completeness(candidate.known_gaps, candidate.stream_state),
            "kernel_loss_status": candidate.kernel_loss_status,
            "candidate_process_context": contexts,
            "verified_writer_pid": None,
            "containment_authorized": False,
            "risk_scored": False,
        }

    def _remember_event_row(self, session: int, event: FileEvent, row_id: int | None) -> None:
        if row_id is None or event.source != "folder":
            return
        self._event_rows[(session, event.timestamp, event.path, event.operation)] = row_id
        while len(self._event_rows) > _MAX_EVENT_LINKS:
            self._event_rows.popitem(last=False)
            self.event_links_evicted += 1

    def _on_folder_event(self, payload) -> None:
        if self._closed:
            return
        session, event = payload
        if (session != self._monitor_session
                or (self.monitor is None and self._pending_monitor is None)):
            # Stale delivery from a stopped or replaced monitoring session.
            self.stale_events_ignored += 1
            return
        self._remember_event_row(session, event, self._ingest(event))

    def _record_unscored(self, event: FileEvent, assessment: Assessment) -> int | None:
        """Persist a late observation without a score, response, or alert change."""
        response = {"action": "none", "allowed": False, "outcome": "not_attempted", "checks": {},
                    "reason": "Late observation: it arrived after its evidence window closed, so it was "
                              "stored without a risk score or response decision."}
        row_id = self.store.record_event(event, assessment, response=response)
        self.late_observations += 1
        if self.late_observations == 1 or self.late_observations % 100 == 0:
            self.store.record_action(
                "late_observation",
                f"{self.late_observations:,} observation(s) arrived after the {self.engine.window_seconds:g}s "
                "evidence window and were stored unscored. Coverage is incomplete.")
        self.total_events += 1
        self.session_events += 1
        if len(self.observed_files) < 10000:
            self.observed_files.add(event.path)
        self.recent.appendleft((event, assessment))
        self.event_received.emit(event, assessment)
        self.changed.emit()
        return row_id

    def _ingest(self, event: FileEvent) -> int | None:
        """Score one observation exactly once; returns its stored event row id."""
        expired_before = self.engine.expired_observations
        assessment = self.engine.ingest(event)
        if self.engine.expired_observations != expired_before:
            # Never treat an unscored late observation as a Low result: it must
            # not reset alert de-duplication, change the current response, or
            # feed lab statistics.
            return self._record_unscored(event, assessment)
        if event.source == "lab":
            self.lab["peak_score"] = max(self.lab["peak_score"], assessment.score)
            if assessment.level == "High" and self.lab["first_high_at"] is None:
                self.lab["first_high_at"] = time.time()
        valid = False
        if assessment.eligible_for_containment and assessment.pid == self.lab["pid"] and self.lab_active:
            try:
                identity = self.containment.validate(assessment.pid)
                # M6: bind the decision to the exact registered process instance. A
                # same-PID assessment of an earlier or different process is stale.
                assessed = assessment.features.get("process_context") if isinstance(assessment.features, dict) else None
                if not isinstance(assessed, dict) or assessed.get("create_time") != identity["create_time"]:
                    raise ValueError("the assessment does not describe the currently registered worker instance")
                valid = True
            except Exception as exc:
                self.error.emit(f"Containment identity check failed: {exc}")
        is_lab_worker = assessment.pid is not None and assessment.pid == self.lab["pid"]
        decision = evaluate_response(assessment, mode=self.settings["response_mode"],
                                     managed_identity_valid=valid, worker_released=self.lab["released"],
                                     worker_running=self.lab["status"] == "Running",
                                     worker_suspended=is_lab_worker and self.lab["status"] == "Contained")
        response = decision.to_dict()
        response["outcome"] = "not_attempted"
        # ESR-1B audit metadata, added after the decision; never an authorization input.
        response["policy"] = _policy_audit(getattr(assessment, "config", None))
        # M6: permission is not success. Record each stage separately.
        containment = {
            "requested": decision.checks.get("simulation_mode") is True and decision.checks.get("high_risk") is True,
            "permitted": decision.allowed, "attempted": False, "succeeded": False, "failed": False,
            "released": is_lab_worker and self.lab["released"] is True, "detail": "",
        }
        if decision.allowed and decision.action == "suspend_lab":
            succeeded = self.pause_lab(automatic=True)
            attempt = dict(self._last_suspension)
            containment.update(attempted=attempt["attempted"], succeeded=succeeded, failed=not succeeded,
                               detail=attempt["detail"])
            if succeeded:
                response["outcome"] = "suspended"
                response["reason"] += " Worker suspended."
            elif attempt["attempted"]:
                response["outcome"] = "failed"
                response["reason"] += " The suspension attempt failed; see action history."
            else:
                response["reason"] += f" Suspension was not attempted: {attempt['detail']}"
        response["containment"] = containment
        assessment = replace(assessment, response_reason=response["reason"])
        self.current_response = response
        self._responses[assessment.key] = response
        if len(self._responses) > self.engine.MAX_GROUPS:
            self._responses.pop(next(iter(self._responses)))
        row_id = self.store.record_event(event, assessment, response=response)
        previous = self._alert_levels.get(assessment.key)
        if assessment.level in {"Uncertain", "High"} and previous != assessment.level:
            self.store.record_alert(assessment, response)
            self.store.record_action("response_decision", json.dumps(response), assessment.pid)
        self._alert_levels[assessment.key] = assessment.level
        if len(self._alert_levels) > self.engine.MAX_GROUPS:
            self._alert_levels.pop(next(iter(self._alert_levels)))
        self.total_events += 1
        self.session_events += 1
        if len(self.observed_files) < 10000:
            self.observed_files.add(event.path)
        self.recent.appendleft((event, assessment))
        current = self.engine.latest()
        selected = max(current, key=lambda item: (item.score, item.last_seen), default=assessment)
        selected_response = self._responses.get(selected.key, response)
        self.assessment = replace(selected, response_reason=selected_response["reason"])
        self.current_response = selected_response
        self.event_received.emit(event, assessment)
        self.assessment_changed.emit(self.assessment)
        self.changed.emit()
        return row_id

    def start_lab(self, scenario: str) -> None:
        if scenario not in {"suspicious", "benign", "compression"}:
            raise ValueError("Unknown lab scenario.")
        if self.lab_active:
            self.error.emit("Stop or finish the current simulation before starting another.")
            return
        if self.lab["pid"] is not None:
            self.engine.forget_process(self.lab["pid"])
        self.lab = self._empty_lab()
        self.lab.update(status="Starting", scenario=scenario, started_at=time.time())
        self._stdout_buffer = b""
        self._lab_launch = None
        self._lab_ready = False
        self._lab_complete = False
        process = QProcess(self)
        self.process = process
        process.setProgram(sys.executable)
        worker_args = ["--scenario", scenario, "--workspace", str(self.data_dir / "lab"),
                       "--files", "60", "--delay", "0.10", "--managed"]
        if getattr(sys, "frozen", False):
            process.setArguments(["--lab-worker", *worker_args])
        else:
            process.setArguments(["-m", "ciphersentry.lab_worker", *worker_args])
            process.setWorkingDirectory(str(Path(__file__).resolve().parent.parent))
        process.started.connect(self._lab_started)
        process.readyReadStandardOutput.connect(self._read_lab)
        process.readyReadStandardError.connect(self._read_lab_error)
        process.errorOccurred.connect(self._lab_process_error)
        process.finished.connect(self._lab_finished)
        self._lab_start_timer.start(10000)
        process.start()
        self.lab_changed.emit()
        self.changed.emit()

    def _lab_started(self) -> None:
        if self.process is None:
            return
        pid = int(self.process.processId())
        self.lab["launch_pid"] = pid
        try:
            self._lab_launch = OwnedProcessLaunch.capture(pid, self.process.arguments())
        except Exception as exc:
            self._fail_lab(f"Could not verify the worker launch: {exc}")
        self.lab_changed.emit()

    def _fail_lab(self, message: str) -> None:
        self._lab_start_timer.stop()
        self.lab.update(status="Failed", error=message)
        self.error.emit(message)
        if self.process is not None:
            # EOF cancels a cooperative worker even behind a Windows launcher.
            self.process.closeWriteChannel()
        if self.lab["pid"] is not None and self.lab_active:
            try:
                self.containment.terminate(self.lab["pid"])
            except Exception as exc:
                self.error.emit(f"Worker control refused during cleanup: {exc}")
        self.lab_changed.emit()

    def _accept_lab_payload(self, payload: dict) -> None:
        if not isinstance(payload, dict):
            raise ValueError("Worker response must be an object")
        kind = payload.get("type")
        if kind == "ready":
            if self._lab_ready or self._lab_launch is None or self.lab["status"] != "Starting":
                raise ValueError("Unexpected worker readiness")
            if payload["scenario"] != self.lab["scenario"] or type(payload["total"]) is not int or payload["total"] != 60:
                raise ValueError("Unexpected worker scenario or fixture count")
            root = Path(payload["root"])
            if (root.resolve() != root or root.parent != (self.data_dir / "lab").resolve()
                    or not root.name.startswith("ciphersentry-run-")
                    or not (root / ".ciphersentry-lab-owned").is_file()):
                raise ValueError("Worker fixture directory is outside the owned laboratory")
            # Reported identity is only a candidate: verify against the captured
            # launch, exact interpreter/arguments and stable OS ancestry first.
            self.containment.register(payload["pid"], launch=self._lab_launch,
                                      expected_create_time=payload["create_time"])
            self.lab["pid"] = payload["pid"]
            identity = self.containment.validate(self.lab["pid"])
            context = collect_process_context(identity["pid"], expected_create_time=identity["create_time"])
            if (not context["identity_verified"] or context["parent_pid"] != identity["parent_pid"]
                    or not context["executable"]
                    or Path(context["executable"]).resolve() != Path(identity["executable"]).resolve()):
                raise ValueError("Worker process metadata is unavailable or inconsistent")
            self.lab.update(root=str(root), process_context=context, status="Running")
            self.engine.forget_process(identity["pid"])
            self._lab_ready = True
            self._lab_start_timer.stop()
            self.store.record_action("lab_started", f"Controlled {self.lab['scenario']} workload; launch PID {self.lab['launch_pid']}", identity["pid"])
            if self.process.write(b"start\n") < 0:
                raise ValueError("Could not authorize the verified worker")
            return
        if not self._lab_ready or self._lab_complete:
            raise ValueError("Worker evidence arrived outside an authorized run")
        identity = self.containment.validate(self.lab["pid"])
        if (type(payload.get("pid")) is not int or payload["pid"] != identity["pid"]
                or type(payload.get("create_time")) not in {float, int}
                or payload["create_time"] != identity["create_time"]):
            raise ValueError("Unexpected worker message identity")
        if type(payload.get("total")) is not int or payload["total"] != self.lab["total"]:
            raise ValueError("Unexpected worker fixture count")
        if kind == "event":
            event = FileEvent(**_worker_event_fields(payload["event"]))
            if type(event.pid) is not int or event.pid != identity["pid"] or event.source != "lab":
                raise ValueError("Unexpected worker event identity")
            if not Path(event.path).resolve().is_relative_to(Path(self.lab["root"])):
                raise ValueError("Worker event is outside the owned laboratory")
            if (type(payload["completed"]) is not int or payload["completed"] != self.lab["completed"] + 1
                    or payload["completed"] > self.lab["total"]):
                raise ValueError("Unexpected worker event sequence")
            event = replace(event, attribution="cooperative_lab",
                            process_context=self.lab["process_context"], observed_at=time.time())
            self.lab["completed"] = payload["completed"]
            if self.lab["first_event_at"] is None:
                self.lab["first_event_at"] = event.timestamp
            self._ingest(event)
            if self.lab["status"] == "Contained":
                self.lab["files_at_containment"] = payload["completed"]
        elif kind == "complete":
            if (type(payload["completed"]) is not int or payload["completed"] != self.lab["total"]
                    or self.lab["completed"] != self.lab["total"]
                    or payload["root"] != self.lab["root"] or payload["scenario"] != self.lab["scenario"]
                    or type(payload["elapsed"]) not in {int, float}
                    or not math.isfinite(payload["elapsed"]) or payload["elapsed"] < 0):
                raise ValueError("Worker completion does not match accepted evidence")
            self.lab.update(elapsed=payload["elapsed"], status="Completed")
            self._lab_complete = True
            self.process.write(b"finish\n")
            self.process.closeWriteChannel()
        else:
            raise ValueError("Unknown worker message type")

    def _read_lab(self) -> None:
        if self.process is None or self._reading_lab:
            return
        self._reading_lab = True
        try:
            while True:
                self._stdout_buffer += bytes(self.process.readAllStandardOutput())
                lines = self._stdout_buffer.split(b"\n")
                self._stdout_buffer = lines.pop()
                for line in lines:
                    if self.lab["status"] in {"Failed", "Stopped"}:
                        break
                    if not line.strip():
                        continue
                    try:
                        self._accept_lab_payload(json.loads(line))
                    except (ValueError, KeyError, TypeError, RuntimeError, OSError) as exc:
                        self._fail_lab(f"Invalid worker response: {exc}")
                        break
                # Windows may deliver already-written pipe data after suspend
                # returns. Drain it before reporting the final paused count.
                if self.lab["status"] != "Contained" or not self.process.waitForReadyRead(50):
                    break
        finally:
            self._reading_lab = False
        self.lab_changed.emit()

    def _read_lab_error(self) -> None:
        if self.process is not None:
            error = bytes(self.process.readAllStandardError()).decode("utf-8", "replace").strip()
            if error:
                if not self.lab["error"]:
                    self.lab["error"] = error[-2000:]
                self.error.emit(self.lab["error"])

    def _lab_process_error(self, error) -> None:
        if error == QProcess.ProcessError.FailedToStart:
            self._fail_lab("The simulation process could not start.")

    def _lab_finished(self, exit_code: int, exit_status) -> None:
        self._lab_start_timer.stop()
        self._read_lab()
        if self.lab["pid"] is not None:
            try:
                self.containment.unregister(self.lab["pid"])
            except Exception as exc:
                self.lab.update(status="Failed", error=str(exc))
                self.error.emit(f"Worker identity could not be safely released: {exc}")
        if self.lab["status"] not in {"Failed", "Stopped"} and (exit_code != 0 or not self._lab_complete):
            self._fail_lab("Worker exited without a successfully validated completion.")
        if not self._closed:
            self.store.record_action("lab_finished", json.dumps(self.lab), self.lab["pid"])
            self._save_lab_result()
        self.lab_changed.emit()
        self.changed.emit()

    def _save_lab_result(self) -> None:
        results = self.data_dir / "lab-results.jsonl"
        result = {**self.lab, "policy": self.settings.copy(), "recorded_at": time.time(),
                  "environment": sys.platform, "note": "Controlled synthetic workload; not detection accuracy."}
        with results.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(result) + "\n")

    def pause_lab(self, automatic: bool = False) -> bool:
        """Suspend only the registered lab child; True only after the OS call succeeded.

        ``_last_suspension`` records whether an OS suspend call was attempted, and
        why not or why it failed. Identity is revalidated before the attempt, and
        ``ManagedContainment.suspend`` rechecks it again immediately before acting.
        """
        self._last_suspension = {"attempted": False, "succeeded": False, "detail": ""}
        if not self.lab_active or self.lab["status"] != "Running":
            self._last_suspension["detail"] = "the managed worker is not running."
            return False
        if automatic and self.settings["response_mode"] != "simulation":
            self._last_suspension["detail"] = "simulation mode is not enabled."
            return False
        pid = self.lab["pid"]
        try:
            self.containment.validate(pid)
        except Exception as exc:
            return self._suspension_failed(pid, f"identity revalidation failed before any attempt: {exc}", False)
        self._last_suspension["attempted"] = True
        self.lab["suspension_attempts"] += 1
        try:
            self.containment.suspend(pid)
        except Exception as exc:
            return self._suspension_failed(pid, f"the suspend attempt failed: {exc}", True)
        self.lab["status"] = "Contained"
        if self.lab["contained_at"] is None:
            self.lab["contained_at"] = time.time()
            self.lab["files_at_containment"] = self.lab["completed"]
        reason = "Multi-signal threshold reached" if automatic else "Manual pause by user"
        self._last_suspension.update(succeeded=True, detail=reason)
        try:
            self.store.record_action("worker_suspended", reason, pid)
            if not self._reading_lab:
                self._read_lab()
        except Exception as exc:
            # The OS suspension succeeded; never report it as failed because bookkeeping did.
            self.error.emit(f"Worker suspended, but recording the outcome failed: {exc}")
        self.message.emit(f"Simulation worker paused. {reason}.")
        self.lab_changed.emit()
        self.changed.emit()
        return True

    def _suspension_failed(self, pid, detail: str, attempted: bool) -> bool:
        """Report a permitted or requested suspension that did not take effect."""
        self._last_suspension.update(attempted=attempted, succeeded=False, detail=detail)
        self.lab["suspension_failures"] += 1
        self.lab["last_containment_error"] = detail
        self.store.record_action("worker_suspend_failed" if attempted else "worker_suspend_not_attempted", detail, pid)
        self.error.emit(f"Containment failed: {detail}")
        self.lab_changed.emit()
        self.changed.emit()
        return False

    def resume_lab(self) -> None:
        """User-authorized release. Automatic containment stays bypassed for this run."""
        if not self.lab_active or self.lab["status"] != "Contained":
            return
        try:
            self.containment.resume(self.lab["pid"])
        except Exception as exc:
            self.lab["last_containment_error"] = f"resume failed: {exc}"
            self.store.record_action("worker_resume_failed", str(exc), self.lab["pid"])
            self.error.emit(f"Could not resume worker: {exc}")
        else:
            self.lab.update(status="Running", released=True, released_at=time.time())
            self.store.record_action("worker_resumed", "User released worker; auto-containment bypassed for this run", self.lab["pid"])
            self.message.emit("Worker released. Automatic containment is bypassed for the rest of this run.")
        self.lab_changed.emit()
        self.changed.emit()

    def stop_lab(self) -> None:
        if not self.lab_active:
            return
        if self.lab["status"] == "Failed":
            # Failure cleanup already attempted verified termination. Keep the
            # original rejection in the saved result while the pipe closes.
            self.process.closeWriteChannel()
            return
        try:
            self._lab_start_timer.stop()
            self.lab["status"] = "Stopped"
            if self.lab["pid"] is not None:
                self.containment.terminate(self.lab["pid"])
            else:
                self.process.closeWriteChannel()
            self.store.record_action("worker_stopped", "Managed simulation stopped by user", self.lab["pid"])
        except Exception as exc:
            self.lab.update(status="Failed", error=str(exc))
            self.error.emit(f"Could not stop worker: {exc}")
        self.lab_changed.emit()

    def export(self, path: Path) -> int:
        count = self.store.export_csv(path) if path.suffix.lower() == ".csv" else self.store.export_json(path)
        self.message.emit(f"Exported {count} evidence records to {path.name}.")
        return count

    def _tick(self) -> None:
        if self._closed:
            return
        self.cpu_percent = self._self_process.cpu_percent()
        self.memory_mb = self._self_process.memory_info().rss / (1024 * 1024)
        latest = self.engine.latest()
        live_keys = {item.key for item in latest}
        self._alert_levels = {key: level for key, level in self._alert_levels.items() if key in live_keys}
        self._responses = {key: value for key, value in self._responses.items() if key in live_keys}
        self.assessment = max(latest, key=lambda item: (item.score, item.last_seen), default=None)
        if self.assessment is not None:
            self.current_response = self._responses.get(self.assessment.key, {})
            self.assessment = replace(self.assessment, response_reason=self.current_response.get("reason", "No response decision recorded."))
        else:
            self.current_response = {"action": "monitor", "allowed": False, "reason": "No current evidence; historical alerts remain available.", "checks": {}}
        self.assessment_changed.emit(self.assessment)
        if self.lab_active and self.lab["started_at"] is not None:
            self.lab["elapsed"] = time.time() - self.lab["started_at"]
            self.lab_changed.emit()
        self.changed.emit()

    def close(self) -> None:
        if self._closed:
            return
        self._closing.set()
        self.timer.stop()
        self._lab_start_timer.stop()
        if self._pending_monitor is not None:
            self._pending_monitor.stop()
        self.stop_monitor()
        self.stop_lab()
        if self.process is not None and self.process.state() != QProcess.ProcessState.NotRunning:
            if not self.process.waitForFinished(2500):
                self.process.kill()
                self.process.waitForFinished(1500)
        if self._monitor_thread is not None:
            self._monitor_thread.join(timeout=2)
        self._closed = True
        self.store.close()
