"""Separate response policy from behavioural assessment and OS process control.

This policy never suspends a process itself. A caller must revalidate the exact
registered child immediately before passing the decision to ManagedContainment.
``allowed`` means permission to attempt a lab suspension, not proof it succeeded.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import math
from pathlib import PureWindowsPath

from .engine import Assessment, RiskConfig, action_eligible_policy_name


def assessment_policy_name(config) -> str | None:
    """Registered standard policy that ``config`` (an assessment's recorded configuration) equals, else None.

    ESR-1B, independent of the scoring layer's eligibility flag: the configuration is
    rebuilt and compared with the registered policies. A missing, malformed, unknown,
    custom or experimental configuration gives None, so authorization uncertainty
    fails closed. Policy names or fingerprints carried as audit metadata are never read.
    """
    if not isinstance(config, dict):
        return None
    try:
        rebuilt = RiskConfig.from_dict(dict(config))
        # The record must be the complete canonical serialization: an empty or partial
        # dictionary would otherwise be completed with defaults and look like Policy A.
        if rebuilt.to_dict() != config:
            return None
    except Exception:  # Any doubt about the recorded configuration: no authorization.
        return None
    return action_eligible_policy_name(rebuilt)


# A defence-in-depth exclusion, not a way to infer whether an application is safe.
# The managed-child allowlist remains mandatory even for every other process name.
ESSENTIAL_WINDOWS_PROCESSES = frozenset({
    "system", "registry", "secure system", "idle", "system idle process",
    "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe",
    "lsass.exe", "lsaiso.exe", "svchost.exe", "dwm.exe",
})


@dataclass(frozen=True)
class ResponseDecision:
    action: str
    allowed: bool
    reason: str
    checks: dict

    def to_dict(self) -> dict:
        return asdict(self)


def evaluate_response(
    assessment: Assessment,
    mode: str = "alert_only",
    managed_identity_valid: bool = False,
    worker_released: bool = False,
    worker_running: bool = False,
    worker_suspended: bool = False,
) -> ResponseDecision:
    """Decide a safe next step without touching the operating system.

    Ordinary folder events cannot authorize containment. Even a future external
    collector's reliable attribution cannot enter this prototype's managed-child
    response path. Only the explicit ``simulation`` mode supports automatic pause.
    Names, signatures, and familiar executable paths never grant permission.

    ``managed_identity_valid`` must mean that the registered child was revalidated
    *and* is the same process instance (PID and creation time) that the assessment
    describes. ``worker_suspended`` makes a repeated High assessment idempotent: an
    already suspended worker is never suspended again.
    """
    features = getattr(assessment, "features", {})
    context = features.get("process_context", {}) if isinstance(features, dict) else {}
    if not isinstance(context, dict):
        context = {}
    pid = assessment.pid
    created = context.get("create_time")
    executable = context.get("executable")
    stable_context = (
        type(pid) is int and pid > 4 and type(context.get("pid")) is int
        and context["pid"] == pid
        and type(created) in {int, float} and math.isfinite(created) and created > 0
        and isinstance(executable, str) and bool(executable.strip())
    )
    names = {str(context.get("name", "")).casefold(), str(assessment.process_name).casefold()}
    if isinstance(executable, str):
        names.add(PureWindowsPath(executable).name.casefold())
    config = getattr(assessment, "config", None)
    experimental = isinstance(config, dict) and bool(config.get("experimental_rules"))
    registered_policy = assessment_policy_name(config)
    checks = {
        "simulation_mode": mode == "simulation",
        "high_risk": assessment.level == "High",
        "corroborating_evidence": assessment.eligible_for_containment is True,
        "cooperative_lab_attribution": getattr(assessment, "attribution", "unavailable") == "cooperative_lab",
        "stable_process_context": stable_context,
        "essential_process_excluded": not bool(names & ESSENTIAL_WINDOWS_PROCESSES) and type(pid) is int and pid > 4,
        "managed_identity_revalidated": managed_identity_valid is True,
        "worker_running": worker_running is True,
        "worker_not_released": worker_released is False,
        "worker_not_already_suspended": worker_suspended is False,
        "standard_detection_policy": not experimental,
        # ESR-1B: the recorded configuration is exactly a registered, non-experimental policy.
        "registered_detection_policy": registered_policy is not None,
    }
    if assessment.level == "Low":
        return ResponseDecision("monitor", False, "Continue monitoring; the current evidence is below the uncertainty threshold. Missing evidence is not proof of safety.", checks)
    if assessment.level in {"Uncertain", "Elevated"}:
        return ResponseDecision("gather_evidence", False, "Gather more evidence and reassess. The current assessment does not justify process suspension.", checks)
    if assessment.level != "High":
        return ResponseDecision("alert_only", False, "Unsupported risk classification; no process action is permitted.", checks)

    if experimental:
        # M3B Step 3B / M6-C: experimental scoring rules (including Policy D) are for
        # alert-only evaluation and never authorize a process action, whatever the mode.
        return ResponseDecision("alert_only", False, "Alert-only: this assessment used experimental scoring rules; "
                                "experimental policies cannot authorize any process action.", checks)
    if registered_policy is None:
        # ESR-1B: custom, reduced, re-weighted, re-thresholded, unregistered or unreadable
        # configurations are alert-only in every mode. They still score and alert.
        return ResponseDecision("alert_only", False, "Alert-only: this assessment used a custom, unregistered or "
                                "unverifiable detection configuration; only a registered standard detection policy "
                                "can authorize a lab process action.", checks)
    if mode != "simulation":
        reason = "Alert-only policy: high-risk ransomware-like file activity was observed; automatic containment is disabled."
        if mode != "alert_only":
            reason = "Unknown response mode; falling back to alert-only with automatic containment disabled."
        return ResponseDecision("alert_only", False, reason, checks)
    if worker_suspended is True:
        # Idempotent: a repeated High assessment never re-suspends or re-counts a pause.
        return ResponseDecision("alert_only", False, "Containment was not attempted again: the verified lab worker is "
                                "already suspended. Release or stop it from the Lab controls.", checks)

    failures = [
        ("cooperative_lab_attribution", "the source is not a cooperative managed-lab worker; ordinary or external process attribution cannot authorize this prototype's response"),
        ("stable_process_context", "stable process identity or executable metadata is missing or inconsistent"),
        ("essential_process_excluded", "the process matches an essential-system exclusion"),
        ("corroborating_evidence", "the separate multi-signal candidate condition was not met"),
        ("managed_identity_revalidated", "the registered child identity could not be revalidated or does not match the assessed process instance"),
        ("worker_running", "the managed worker is not running"),
        ("worker_not_released", "the user released this worker for the remainder of the run"),
    ]
    blocked = [reason for name, reason in failures if not checks[name]]
    if blocked:
        return ResponseDecision("alert_only", False, "Containment was not attempted: " + "; ".join(blocked) + ".", checks)
    return ResponseDecision(
        "suspend_lab", True,
        "Simulation policy permits temporary suspension of this verified lab child: high risk, corroborating evidence, stable identity, and managed-worker safety checks passed. OS control must still revalidate identity and may fail.",
        checks,
    )
