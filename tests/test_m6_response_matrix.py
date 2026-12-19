"""M6: graduated response matrix, containment outcome states and Policy D registration.

Synthetic assessments are used here only to exercise the response and
process-control boundary. They are not detection results. No real process is
controlled: a fake ManagedContainment records calls, so these tests cannot
suspend anything. Real owned-worker control stays covered by test_controller.py
and test_lab.py.
"""
from __future__ import annotations

import os
import time
from types import SimpleNamespace

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtWidgets import QApplication

from ciphersentry.containment import ContainmentError
from ciphersentry.controller import Controller
from ciphersentry.engine import (
    DETECTION_POLICIES, POLICY_D, POLICY_DEFAULT, RULE_CHI_SQUARE_TRANSITION, RULES_EXPERIMENTAL, UNSCORED_LEVEL,
    Assessment, FileEvent, RiskConfig, detection_policy_name, policy_fingerprint,
)
from ciphersentry.response import evaluate_response
from scripts import eval_workloads as w

PID = 4242
CREATED = 1000.25
A_SHA = "dce51df451e15491ee075618bfe0c09c9268f8f8343686ce9102477f85d6bc97"
D_SHA = "77cb2e13bbc8c45924dfe04e321bb39bd79c30d71e97ce384aab9cac141e48a9"
POLICY_D_CONFIG = RiskConfig(rules_version=RULES_EXPERIMENTAL, experimental_rules=(RULE_CHI_SQUARE_TRANSITION,))


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


def context(pid=PID, created=CREATED):
    return {"pid": pid, "create_time": created, "executable": "C:\\Python312\\python.exe",
            "name": "python.exe", "parent_pid": 4000, "identity_verified": True}


def synthetic(level="High", *, pid=PID, created=CREATED, eligible=True, attribution="cooperative_lab",
              config=None, score=95):
    """A synthetic assessment for boundary tests only (not a detection result)."""
    now = time.time()
    return Assessment(key=f"lab:{pid}", score=score, level=level, signals=[], event_count=12, files_count=12,
                      directories_count=3, process_name="CipherSentry lab worker", pid=pid, first_seen=now,
                      last_seen=now, eligible_for_containment=eligible,
                      features={"process_context": context(pid, created)}, attribution=attribution,
                      config=(config or RiskConfig()).to_dict())


def lab_event(pid=PID):
    now = time.time()
    return FileEvent(timestamp=now, path="C:\\Lab\\ciphersentry-run-x\\dept-0\\sample-1.txt", operation="modified",
                     pid=pid, process_name="CipherSentry lab worker", entropy_before=3.0, entropy_after=7.9,
                     source="lab", attribution="cooperative_lab", process_context=context(pid), observed_at=now)


class FakeContainment:
    """Records calls; never touches a process."""

    def __init__(self, created=CREATED):
        self.created = created
        self.calls = []
        self.validate_error = None
        self.validate_errors_after = None   # fail validation from the n-th call on
        self.suspend_error = None
        self.resume_error = None

    def validate(self, pid):
        self.calls.append(("validate", pid))
        count = sum(1 for name, _ in self.calls if name == "validate")
        if self.validate_error is not None and (self.validate_errors_after is None or count >= self.validate_errors_after):
            raise self.validate_error
        return {"pid": pid, "create_time": self.created, "parent_pid": 4000,
                "executable": "C:\\Python312\\python.exe", "launch_pid": 4000}

    def suspend(self, pid):
        self.calls.append(("suspend", pid))
        if self.suspend_error is not None:
            raise self.suspend_error
        return True

    def resume(self, pid):
        self.calls.append(("resume", pid))
        if self.resume_error is not None:
            raise self.resume_error
        return True

    def terminate(self, pid):
        self.calls.append(("terminate", pid))
        return True

    def count(self, name):
        return sum(1 for call, _ in self.calls if call == name)


@pytest.fixture
def lab(app, tmp_path, monkeypatch):
    """Controller with a registered-looking running lab worker and fake process control."""
    controller = Controller(tmp_path / "data")
    fake = FakeContainment()
    controller.containment = fake
    monkeypatch.setattr(Controller, "lab_active", property(lambda self: self.lab["status"] in {"Running", "Contained"}))
    controller.lab.update(status="Running", pid=PID, scenario="suspicious")
    errors = []
    controller.error.connect(errors.append)
    yield controller, fake, errors
    controller.lab.update(status="Idle", pid=None)
    controller.close()


def feed(controller, monkeypatch, assessment):
    """Route one synthetic assessment through the real Controller._ingest response path."""
    monkeypatch.setattr(controller.engine, "ingest", lambda event: assessment)
    monkeypatch.setattr(controller.engine, "latest", lambda: [assessment])
    controller._ingest(lab_event(assessment.pid if assessment.pid is not None else PID))
    return controller.store.recent_events(1)[0]["response"]


def actions(controller):
    return [row["action"] for row in controller.store.recent_actions(200)]


# --- response policy matrix (no OS access) ---------------------------------------

@pytest.mark.parametrize("level,action", [("Low", "monitor"), ("Uncertain", "gather_evidence"),
                                          ("High", "suspend_lab"), (UNSCORED_LEVEL, "alert_only"),
                                          ("Critical", "alert_only"), ("", "alert_only")])
@pytest.mark.parametrize("mode", ["alert_only", "simulation", "automatic"])
def test_graduated_response_matrix(level, action, mode):
    decision = evaluate_response(synthetic(level), mode=mode, managed_identity_valid=True, worker_running=True)
    allowed = level == "High" and mode == "simulation"
    assert decision.allowed is allowed
    if level == "High" and not allowed:
        assert decision.action == "alert_only"
    else:
        assert decision.action == action
    if level == "Low":
        assert "not proof of safety" in decision.reason


def test_already_suspended_worker_is_never_suspended_again():
    decision = evaluate_response(synthetic(), "simulation", True, False, True, worker_suspended=True)
    assert decision.allowed is False and decision.action == "alert_only"
    assert decision.checks["worker_not_already_suspended"] is False
    assert "already suspended" in decision.reason


@pytest.mark.parametrize("mode", ["alert_only", "simulation"])
def test_policy_d_assessment_is_alert_only_in_every_mode(mode):
    decision = evaluate_response(synthetic(config=POLICY_D_CONFIG), mode, True, False, True)
    assert decision.allowed is False and decision.action == "alert_only"
    assert decision.checks["standard_detection_policy"] is False
    assert "experimental" in decision.reason
    # The same assessment under Policy A is the positive control.
    assert evaluate_response(synthetic(), "simulation", True, False, True).allowed is True


@pytest.mark.parametrize("attribution", ["unavailable", "etw_candidate", "etw", "historical_replay",
                                         "imported", "user_entered_pid", "verified"])
def test_non_lab_sources_never_authorize_control(attribution):
    decision = evaluate_response(synthetic(attribution=attribution), "simulation", True, False, True)
    assert decision.allowed is False


def test_user_entered_or_reused_pid_with_mismatched_context_fails_closed():
    evidence = synthetic()
    evidence.features["process_context"]["pid"] = PID + 1
    decision = evaluate_response(evidence, "simulation", True, False, True)
    assert decision.allowed is False and decision.checks["stable_process_context"] is False


# --- controller: outcome states on the real response path -----------------------

def test_eligible_lab_high_is_suspended_once_and_repeats_are_idempotent(lab, monkeypatch):
    controller, fake, errors = lab
    controller.save_settings(75, True)
    response = feed(controller, monkeypatch, synthetic())
    assert response["outcome"] == "suspended"
    assert response["containment"] == {"requested": True, "permitted": True, "attempted": True,
                                       "succeeded": True, "failed": False, "released": False,
                                       "detail": "Multi-signal threshold reached"}
    assert controller.lab["status"] == "Contained" and controller.lab["suspension_attempts"] == 1
    for _ in range(3):
        repeat = feed(controller, monkeypatch, synthetic())
        assert repeat["allowed"] is False and "already suspended" in repeat["reason"]
        assert repeat["containment"]["attempted"] is False
    assert fake.count("suspend") == 1
    assert actions(controller).count("worker_suspended") == 1
    assert errors == []


def test_user_release_is_recorded_and_blocks_automatic_resuspension(lab, monkeypatch):
    controller, fake, errors = lab
    controller.save_settings(75, True)
    feed(controller, monkeypatch, synthetic())
    controller.resume_lab()
    assert controller.lab["status"] == "Running" and controller.lab["released"] is True
    assert controller.lab["released_at"] is not None
    after = feed(controller, monkeypatch, synthetic())
    assert after["allowed"] is False and after["containment"]["released"] is True
    assert "released" in after["reason"]
    assert fake.count("suspend") == 1 and fake.count("resume") == 1
    assert "worker_resumed" in actions(controller)


def test_failed_resume_is_reported_and_worker_stays_contained(lab, monkeypatch):
    controller, fake, errors = lab
    controller.save_settings(75, True)
    feed(controller, monkeypatch, synthetic())
    fake.resume_error = ContainmentError("Could not resume lab process: AccessDenied.")
    controller.resume_lab()
    assert controller.lab["status"] == "Contained" and controller.lab["released"] is False
    assert "worker_resume_failed" in actions(controller)
    assert any("Could not resume" in message for message in errors)


def test_os_refusal_is_reported_as_failed_not_success(lab, monkeypatch):
    controller, fake, errors = lab
    controller.save_settings(75, True)
    fake.suspend_error = ContainmentError("Could not suspend lab process: AccessDenied.")
    response = feed(controller, monkeypatch, synthetic())
    assert response["allowed"] is True                         # permitted ...
    assert response["outcome"] == "failed"                     # ... but did not succeed
    assert response["containment"]["attempted"] is True and response["containment"]["succeeded"] is False
    assert controller.lab["status"] == "Running" and controller.lab["contained_at"] is None
    assert controller.lab["suspension_failures"] == 1
    assert "worker_suspend_failed" in actions(controller) and "worker_suspended" not in actions(controller)


def test_identity_lost_between_permission_and_attempt_is_not_attempted(lab, monkeypatch):
    controller, fake, errors = lab
    controller.save_settings(75, True)
    fake.validate_error = ContainmentError("Lab process could not be revalidated: process exited.")
    fake.validate_errors_after = 2                             # first check passes, second fails
    response = feed(controller, monkeypatch, synthetic())
    assert response["allowed"] is True and response["outcome"] == "not_attempted"
    assert response["containment"]["attempted"] is False and response["containment"]["failed"] is True
    assert fake.count("suspend") == 0
    assert "worker_suspend_not_attempted" in actions(controller)


def test_worker_exit_or_identity_failure_blocks_permission(lab, monkeypatch):
    controller, fake, errors = lab
    controller.save_settings(75, True)
    fake.validate_error = ContainmentError("This process is not registered for lab containment.")
    response = feed(controller, monkeypatch, synthetic())
    assert response["allowed"] is False and response["checks"]["managed_identity_revalidated"] is False
    assert fake.count("suspend") == 0


def test_stale_assessment_of_an_earlier_process_instance_is_refused(lab, monkeypatch):
    controller, fake, errors = lab
    controller.save_settings(75, True)
    fake.created = CREATED + 50.0                              # same PID, different (newer) process
    response = feed(controller, monkeypatch, synthetic())
    assert response["allowed"] is False and fake.count("suspend") == 0
    assert any("currently registered worker instance" in message for message in errors)


def test_alert_only_mode_never_requests_or_attempts(lab, monkeypatch):
    controller, fake, errors = lab
    assert controller.settings["response_mode"] == "alert_only"
    response = feed(controller, monkeypatch, synthetic())
    assert response["action"] == "alert_only" and response["containment"]["requested"] is False
    assert fake.count("suspend") == 0


@pytest.mark.parametrize("attribution", ["unavailable", "etw_candidate", "historical_replay", "imported"])
def test_folder_etw_historical_or_imported_evidence_never_reaches_process_control(lab, monkeypatch, attribution):
    controller, fake, errors = lab
    controller.save_settings(75, True)
    response = feed(controller, monkeypatch, synthetic(attribution=attribution))
    assert response["allowed"] is False and fake.count("suspend") == 0


def test_unregistered_or_user_entered_pid_cannot_be_controlled(lab, monkeypatch):
    controller, fake, errors = lab
    controller.save_settings(75, True)
    response = feed(controller, monkeypatch, synthetic(pid=PID + 7))   # not the registered worker
    assert response["allowed"] is False and fake.count("validate") == 0 and fake.count("suspend") == 0


def test_policy_d_on_the_controller_path_stays_alert_only_in_simulation(lab, monkeypatch):
    controller, fake, errors = lab
    controller.save_settings(75, True)
    controller.select_detection_policy(POLICY_D)
    assert controller.settings["response_mode"] == "simulation"
    assert controller.detection_policy == {"name": "D", "fingerprint": D_SHA, "experimental": True,
                                           "process_action_possible": False}
    # As the engine produces it: experimental policies are never eligible.
    response = feed(controller, monkeypatch, synthetic(config=controller.engine.config, eligible=False))
    assert response["allowed"] is False and response["checks"]["standard_detection_policy"] is False
    assert fake.count("suspend") == 0 and fake.count("validate") == 0
    # Defence in depth: even a forged eligibility flag is refused by the response policy.
    forged = feed(controller, monkeypatch, synthetic(config=controller.engine.config, eligible=True))
    assert forged["allowed"] is False and forged["checks"]["standard_detection_policy"] is False
    assert fake.count("suspend") == 0


def test_monitor_stop_does_not_resume_release_or_resuspend_the_worker(lab, monkeypatch):
    controller, fake, errors = lab
    controller.save_settings(75, True)
    feed(controller, monkeypatch, synthetic())
    controller.stop_monitor()
    assert controller.lab["status"] == "Contained" and controller.lab["released"] is False
    assert fake.count("resume") == 0 and fake.count("suspend") == 1


def test_bookkeeping_failure_after_success_is_not_reported_as_failed_suspension(lab, monkeypatch):
    controller, fake, errors = lab
    controller.save_settings(75, True)
    original = controller.store.record_action

    def failing(action, *args, **kwargs):
        if action == "worker_suspended":
            raise OSError("disk full")
        return original(action, *args, **kwargs)

    monkeypatch.setattr(controller.store, "record_action", failing)
    response = feed(controller, monkeypatch, synthetic())
    assert response["outcome"] == "suspended" and controller.lab["status"] == "Contained"
    assert any("recording the outcome failed" in message for message in errors)   # audit failure visible
    # The actual process state stays available for a safe user release.
    controller.resume_lab()
    assert fake.count("resume") == 1 and controller.lab["status"] == "Running" and controller.lab["released"] is True


def test_exited_or_finished_worker_assessment_never_reaches_process_control(lab, monkeypatch):
    controller, fake, errors = lab
    controller.save_settings(75, True)
    for status in ("Completed", "Stopped", "Failed"):
        controller.lab["status"] = status                       # worker exited / run finished
        response = feed(controller, monkeypatch, synthetic())
        assert response["allowed"] is False
        assert response["checks"]["managed_identity_revalidated"] is False
    assert fake.count("validate") == 0 and fake.count("suspend") == 0


# --- Policy D registration and selection ----------------------------------------

def test_registered_policies_match_the_frozen_fingerprints_and_evidence():
    assert set(DETECTION_POLICIES) == {"A", "D"} and POLICY_DEFAULT == "A"
    a, d = DETECTION_POLICIES["A"], DETECTION_POLICIES["D"]
    assert a.config == RiskConfig() and a.fingerprint == A_SHA and a.experimental is False
    assert d.config == POLICY_D_CONFIG and d.fingerprint == D_SHA and d.experimental is True
    assert policy_fingerprint(a.config) == w.policy_sha256(w.FROZEN_POLICY) == A_SHA
    entry = w.evaluation_policy("m3b-v2-policy-d")
    assert entry["status"] == "experimental" and entry["policy"] == d.config.to_dict() == w.STEP3C_POLICY_D
    assert w.policy_sha256(entry["policy"]) == D_SHA
    # Unchanged weights, window and thresholds; only the one experimental rule.
    assert dict(d.config.weights) == dict(a.config.weights)
    assert (d.config.window_seconds, d.config.uncertain_threshold, d.config.high_threshold) == (10.0, 40, 75)
    assert d.config.experimental_rules == (RULE_CHI_SQUARE_TRANSITION,)
    assert w.DEFAULT_POLICY_VERSION == "m3-v1"
    assert detection_policy_name(RiskConfig(rules_version=RULES_EXPERIMENTAL)) is None   # custom, not D


def test_default_remains_policy_a_and_selection_round_trips(app, tmp_path):
    controller = Controller(tmp_path / "data")
    try:
        assert controller.detection_policy["name"] == "A" and controller.detection_policy["fingerprint"] == A_SHA
        controller.select_detection_policy("D")
        assert controller.detection_policy["fingerprint"] == D_SHA
        reloaded = Controller(tmp_path / "data")                   # persisted through settings.json
        try:
            assert reloaded.detection_policy["name"] == "D" and reloaded.settings["response_mode"] == "alert_only"
        finally:
            reloaded.close()
        controller.select_detection_policy("A")
        assert controller.detection_policy["fingerprint"] == A_SHA and controller.engine.config == RiskConfig()
        assert "rules_version" not in controller.settings["risk_config"]
        assert "detection_policy_selected" in [row["action"] for row in controller.store.recent_actions()]
        with pytest.raises(ValueError):
            controller.select_detection_policy("C")
    finally:
        controller.close()


def test_gui_style_save_under_d_stays_experimental_and_only_explicit_a_clears_it(app, tmp_path):
    """The policy form omits rule fields by design (no silent rule change); it can never
    turn D into a containment-eligible policy, and only an explicit A selection clears D."""
    controller = Controller(tmp_path / "data")
    try:
        controller.select_detection_policy("D")
        controller.save_settings(75, True)                         # GUI save: no rule fields
        assert controller.engine.config.experimental_rules == (RULE_CHI_SQUARE_TRANSITION,)
        assert controller.detection_policy["experimental"] is True
        assert controller.detection_policy["process_action_possible"] is False
        controller.select_detection_policy("A")
        assert controller.engine.config == RiskConfig() and controller.detection_policy["fingerprint"] == A_SHA
        assert controller.detection_policy["process_action_possible"] is True     # simulation mode kept
        assert controller.settings["response_mode"] == "simulation"
    finally:
        controller.close()


def test_policy_d_is_refused_while_a_session_without_chi_square_collection_runs(app, tmp_path):
    controller = Controller(tmp_path / "data")
    try:
        controller.monitor = SimpleNamespace(COLLECT_CHI_SQUARE=False, running=True, stop=lambda: None)
        with pytest.raises(ValueError, match="chi-square"):
            controller.select_detection_policy("D")
        assert controller.detection_policy["name"] == "A"
    finally:
        controller.monitor = None
        controller.close()
