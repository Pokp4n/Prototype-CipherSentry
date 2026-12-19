"""ESR-1B: only a registered, non-experimental detection policy can authorize a lab process action.

Synthetic inputs only. No lab worker is launched and no process is controlled:
controller tests replace ManagedContainment with a recorder, as in
test_m6_response_matrix.py. Detection scoring is checked to be unchanged; only
action eligibility depends on policy registration.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import replace

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtWidgets import QApplication

from ciphersentry import controller as controller_module
from ciphersentry import engine as engine_module
from ciphersentry.controller import Controller
from ciphersentry.engine import (
    DETECTION_POLICIES, INDICATORS, POLICY_D, RULE_CHI_SQUARE_TRANSITION, RULES_EXPERIMENTAL, FileEvent,
    RiskConfig, RiskEngine, action_eligible_policy_name, policy_fingerprint,
)
from ciphersentry.response import assessment_policy_name, evaluate_response

PID = 4242
CREATED = 1000.25
A_SHA = "dce51df451e15491ee075618bfe0c09c9268f8f8343686ce9102477f85d6bc97"
D_SHA = "77cb2e13bbc8c45924dfe04e321bb39bd79c30d71e97ce384aab9cac141e48a9"
POLICY_A = RiskConfig()
POLICY_D_CONFIG = DETECTION_POLICIES[POLICY_D].config
CUSTOM_REASON = "custom or unregistered detection configuration"

# Every kind of configuration a user or file can produce that is not exactly Policy A.
# Each still reaches High with at least three contributing families on the fixture
# below, so ineligibility comes from registration alone.
CUSTOM_CONFIGS = {
    "edited_weight": RiskConfig(weights={**POLICY_A.weights, "frequency": 29}),
    "raised_high_threshold": RiskConfig(high_threshold=76),
    "lowered_high_threshold": RiskConfig(high_threshold=74),
    "lowered_uncertain_threshold": RiskConfig(uncertain_threshold=39),
    "changed_window": RiskConfig(window_seconds=10.5),
    "reduced_indicators": RiskConfig(enabled_indicators=("frequency", "entropy", "operations", "context")),
    "empty_rule_m3b_v2": RiskConfig(rules_version=RULES_EXPERIMENTAL),          # owner decision D-2
}


def context(pid=PID, created=CREATED):
    return {"pid": pid, "create_time": created, "executable": "C:\\Python312\\python.exe",
            "name": "python.exe", "parent_pid": 4000, "identity_verified": True}


def lab_events(count=8, start=None):
    start = time.time() if start is None else start
    return [FileEvent(start + index * .1, f"C:\\Lab\\ciphersentry-run-x\\dept-{index % 3}\\file-{index}.txt",
                      "modified", pid=PID, process_name="CipherSentry lab worker", entropy_before=3.0,
                      entropy_after=7.9, source="lab", attribution="cooperative_lab", process_context=context(),
                      observed_at=start + index * .1)
            for index in range(count)]


def assess(config, events=None):
    engine = RiskEngine(config=config)
    result = None
    for event in events or lab_events(start=1_000_000.0):
        result = engine.ingest(event)
    return result


# --- registration helper --------------------------------------------------------------

def test_only_the_exact_registered_standard_policy_is_action_eligible():
    assert action_eligible_policy_name(POLICY_A) == "A"
    assert action_eligible_policy_name(RiskConfig.from_dict(POLICY_A.to_dict())) == "A"
    assert action_eligible_policy_name(POLICY_D_CONFIG) is None
    for config in CUSTOM_CONFIGS.values():
        assert action_eligible_policy_name(config) is None
    for value in (None, {}, POLICY_A.to_dict(), "A", A_SHA):
        assert action_eligible_policy_name(value) is None   # only a RiskConfig object is accepted


def test_registered_fingerprints_are_unchanged():
    assert policy_fingerprint(DETECTION_POLICIES["A"].config) == A_SHA == DETECTION_POLICIES["A"].fingerprint
    assert policy_fingerprint(DETECTION_POLICIES["D"].config) == D_SHA == DETECTION_POLICIES["D"].fingerprint
    assert RiskConfig() == DETECTION_POLICIES["A"].config


# --- scoring layer --------------------------------------------------------------------

def test_policy_a_lab_high_remains_eligible_positive_control():
    result = assess(POLICY_A)
    assert (result.score, result.level, result.eligible_for_containment) == (92, "High", True)
    assert "separate safety review" in result.response_reason


@pytest.mark.parametrize("name", sorted(CUSTOM_CONFIGS))
def test_custom_configuration_is_scored_but_never_eligible(name):
    result = assess(CUSTOM_CONFIGS[name])
    assert result.level == "High" and result.features["contributing_families"] >= 3
    assert result.attribution == "cooperative_lab"
    assert result.eligible_for_containment is False
    assert CUSTOM_REASON in result.response_reason


@pytest.mark.parametrize("name", sorted(CUSTOM_CONFIGS) + ["policy_a", "policy_d"])
def test_registration_changes_only_eligibility_not_scoring(name, monkeypatch):
    """Scores, levels, signals, features and missing evidence do not depend on registration."""
    config = {"policy_a": POLICY_A, "policy_d": POLICY_D_CONFIG}.get(name) or CUSTOM_CONFIGS[name]
    actual = assess(config)
    monkeypatch.setattr(engine_module, "action_eligible_policy_name", lambda _config: "A")
    as_if_registered = assess(config)
    for field in ("score", "level", "signals", "features", "missing_evidence", "config", "event_count"):
        assert getattr(actual, field) == getattr(as_if_registered, field), field


def test_policy_d_reason_and_scoring_are_unchanged():
    result = assess(POLICY_D_CONFIG)
    assert (result.score, result.level, result.eligible_for_containment) == (92, "High", False)
    assert "experimental scoring rules" in result.response_reason


def test_fewer_than_three_families_reason_is_kept_for_custom_weights():
    weights = {name: 100 if name == "frequency" else 0 for name in INDICATORS}
    result = assess(RiskConfig(weights=weights), lab_events(20, start=1_000_000.0))   # enough files for full frequency
    assert result.level == "High"
    assert result.eligible_for_containment is False
    assert "fewer than three" in result.response_reason


def test_any_replacement_of_the_engine_configuration_is_rechecked():
    engine = RiskEngine(config=RiskConfig(high_threshold=76))
    for event in lab_events(start=1_000_000.0):
        result = engine.ingest(event)
    assert result.eligible_for_containment is False
    engine.containment_threshold = 75            # compatibility alias restores exactly Policy A
    assert engine.latest(now=1_000_001.0)[0].eligible_for_containment is True
    engine.config = RiskConfig(window_seconds=10.5)   # direct assignment is not trusted either
    assert engine.latest(now=1_000_001.0)[0].eligible_for_containment is False
    engine.configure(POLICY_A)
    for event in lab_events(start=1_000_100.0):
        result = engine.ingest(event)
    assert result.eligible_for_containment is True


# --- response layer (independent of the scoring flag) ---------------------------------

class Synthetic:
    """A synthetic assessment for boundary tests only (not a detection result)."""

    def __init__(self, config, **changes):
        self.level, self.score, self.pid = "High", 95, PID
        self.process_name = "CipherSentry lab worker"
        self.eligible_for_containment = True        # forged or real: the response layer re-derives policy
        self.attribution = "cooperative_lab"
        self.features = {"process_context": context()}
        self.config = config
        self.__dict__.update(changes)


ALLOWED = {"managed_identity_valid": True, "worker_running": True}


def test_registered_policy_a_is_still_permitted_in_simulation_positive_control():
    decision = evaluate_response(Synthetic(POLICY_A.to_dict()), "simulation", **ALLOWED)
    assert (decision.action, decision.allowed) == ("suspend_lab", True)
    assert decision.checks["registered_detection_policy"] is True
    assert all(decision.checks.values())


@pytest.mark.parametrize("mode", ["alert_only", "simulation", "automatic"])
@pytest.mark.parametrize("name", sorted(CUSTOM_CONFIGS))
def test_custom_configuration_with_forged_eligibility_is_refused_in_every_mode(name, mode):
    decision = evaluate_response(Synthetic(CUSTOM_CONFIGS[name].to_dict()), mode, **ALLOWED)
    assert (decision.action, decision.allowed) == ("alert_only", False)
    assert decision.checks["registered_detection_policy"] is False
    assert decision.checks["standard_detection_policy"] is True   # unchanged meaning: "not experimental"


@pytest.mark.parametrize("config", [
    None, {}, [], "A", A_SHA, 42,
    {"high_threshold": 75},                                           # partial: defaults must not fill it in
    {key: value for key, value in POLICY_A.to_dict().items() if key != "weights"},
    {**POLICY_A.to_dict(), "rules_version": "m3-v1"},                 # non-canonical extra field
    {**POLICY_A.to_dict(), "policy_name": "A"},                       # unknown field
    {**POLICY_A.to_dict(), "fingerprint": A_SHA},                     # audit-style metadata is not accepted
    {**POLICY_A.to_dict(), "high_threshold": "75"},                   # wrong type
    {**POLICY_A.to_dict(), "weights": {"frequency": 30}},             # incomplete weights
    {**POLICY_A.to_dict(), "weights": {**POLICY_A.weights, "context": 50}},   # sum over 100
    {**POLICY_A.to_dict(), "rules_version": "unknown-v9"},
    {**POLICY_A.to_dict(), "window_seconds": float("nan")},
])
def test_missing_malformed_or_unknown_configuration_fails_closed(config):
    assert assessment_policy_name(config) is None
    decision = evaluate_response(Synthetic(config), "simulation", **ALLOWED)
    assert (decision.action, decision.allowed) == ("alert_only", False)
    assert decision.checks["registered_detection_policy"] is False


def test_assessment_without_any_configuration_attribute_fails_closed():
    synthetic = Synthetic(None)
    del synthetic.config
    decision = evaluate_response(synthetic, "simulation", **ALLOWED)
    assert (decision.action, decision.allowed) == ("alert_only", False)


def test_audit_metadata_on_the_assessment_cannot_authorize():
    forged = Synthetic(CUSTOM_CONFIGS["raised_high_threshold"].to_dict(),
                       policy={"name": "A", "fingerprint": A_SHA, "registered": True, "action_eligible": True},
                       policy_name="A", fingerprint=A_SHA)
    decision = evaluate_response(forged, "simulation", **ALLOWED)
    assert (decision.action, decision.allowed) == ("alert_only", False)


def test_experimental_policy_d_is_still_refused_with_its_own_reason():
    decision = evaluate_response(Synthetic(POLICY_D_CONFIG.to_dict()), "simulation", **ALLOWED)
    assert (decision.action, decision.allowed) == ("alert_only", False)
    assert decision.checks["standard_detection_policy"] is False
    assert decision.checks["registered_detection_policy"] is False
    assert "experimental" in decision.reason


def test_registered_policy_does_not_bypass_any_existing_check():
    """Registration is necessary, never sufficient: every M6 condition still applies."""
    base = Synthetic(POLICY_A.to_dict())
    refusals = [
        evaluate_response(base, "alert_only", **ALLOWED),
        evaluate_response(base, "simulation", managed_identity_valid=False, worker_running=True),
        evaluate_response(base, "simulation", managed_identity_valid=True, worker_running=False),
        evaluate_response(base, "simulation", worker_released=True, **ALLOWED),
        evaluate_response(base, "simulation", worker_suspended=True, **ALLOWED),
        evaluate_response(Synthetic(POLICY_A.to_dict(), eligible_for_containment=False), "simulation", **ALLOWED),
        evaluate_response(Synthetic(POLICY_A.to_dict(), attribution="etw_candidate"), "simulation", **ALLOWED),
        evaluate_response(Synthetic(POLICY_A.to_dict(), level="Uncertain"), "simulation", **ALLOWED),
        evaluate_response(Synthetic(POLICY_A.to_dict(), process_name="lsass.exe",
                                    features={"process_context": {**context(), "name": "lsass.exe"}}),
                          "simulation", **ALLOWED),
    ]
    assert all(decision.allowed is False for decision in refusals)


# --- controller path (fake process control; nothing is suspended) ---------------------

class FakeContainment:
    """Records calls; never touches a process."""

    def __init__(self):
        self.calls = []

    def validate(self, pid):
        self.calls.append(("validate", pid))
        return {"pid": pid, "create_time": CREATED, "parent_pid": 4000,
                "executable": "C:\\Python312\\python.exe", "launch_pid": 4000}

    def suspend(self, pid):
        self.calls.append(("suspend", pid))
        return True

    def resume(self, pid):
        self.calls.append(("resume", pid))
        return True

    def terminate(self, pid):
        self.calls.append(("terminate", pid))
        return True

    def count(self, name):
        return sum(1 for call, _ in self.calls if call == name)


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def lab(app, tmp_path, monkeypatch):
    """Controller with a registered-looking running lab worker and recorded (fake) process control."""
    controller = Controller(tmp_path / "data")
    fake = FakeContainment()
    controller.containment = fake
    monkeypatch.setattr(Controller, "lab_active", property(lambda self: self.lab["status"] in {"Running", "Contained"}))
    controller.lab.update(status="Running", pid=PID, scenario="suspicious")
    yield controller, fake
    controller.lab.update(status="Idle", pid=None)
    controller.close()


def run_lab_events(controller):
    """Real scoring and response path for synthetic lab events; returns the last stored response."""
    for event in lab_events():
        controller._ingest(event)
    return controller.store.recent_events(1)[0]["response"]


def save_form(controller, simulation, **changes):
    """What the Settings form sends: every editable value, no rule-version fields."""
    form = {key: value for key, value in POLICY_A.to_dict().items()}
    form.update(changes)
    controller.save_settings(form["high_threshold"], simulation, risk_config=form)


def test_policy_a_in_simulation_still_suspends_the_verified_child_positive_control(lab):
    controller, fake = lab
    save_form(controller, True)
    assert controller.detection_policy == {"name": "A", "fingerprint": A_SHA, "experimental": False,
                                           "process_action_possible": True}
    response = run_lab_events(controller)
    assert fake.count("suspend") == 1
    assert response["policy"] == {"name": "A", "fingerprint": A_SHA, "registered": True,
                                  "experimental": False, "action_eligible": True}


@pytest.mark.parametrize("changes", [{"high_threshold": 74}, {"uncertain_threshold": 39}, {"window_seconds": 10.5},
                                     {"weights": {**POLICY_A.weights, "frequency": 29}},
                                     {"enabled_indicators": ["frequency", "entropy", "operations", "context"]}])
def test_gui_style_custom_save_in_simulation_never_reaches_process_control(lab, changes):
    controller, fake = lab
    save_form(controller, True, **changes)
    status = controller.detection_policy
    assert status["name"] is None and status["experimental"] is False
    assert status["process_action_possible"] is False
    response = run_lab_events(controller)
    assert fake.count("suspend") == 0
    assert controller.lab["status"] == "Running"
    containment = response["containment"]
    assert containment["permitted"] is False and containment["attempted"] is False
    assert response["checks"]["registered_detection_policy"] is False
    assert response["policy"]["name"] is None and response["policy"]["registered"] is False
    assert response["policy"]["action_eligible"] is False
    assert response["policy"]["fingerprint"] == policy_fingerprint(controller.engine.config) != A_SHA
    assert "worker_suspended" not in [row["action"] for row in controller.store.recent_actions(200)]


def test_explicit_reselection_of_policy_a_restores_eligibility(lab):
    controller, fake = lab
    save_form(controller, True, high_threshold=74)
    run_lab_events(controller)
    assert fake.count("suspend") == 0
    controller.select_detection_policy("A")
    assert controller.detection_policy["process_action_possible"] is True
    run_lab_events(controller)
    assert fake.count("suspend") == 1


def test_policy_d_in_simulation_reports_identity_and_never_reaches_process_control(lab):
    controller, fake = lab
    save_form(controller, True)
    controller.select_detection_policy(POLICY_D)
    response = run_lab_events(controller)
    assert fake.count("suspend") == 0
    assert response["policy"] == {"name": "D", "fingerprint": D_SHA, "registered": True,
                                  "experimental": True, "action_eligible": False}


def test_audit_metadata_is_never_read_back_as_authorization(lab, monkeypatch):
    controller, fake = lab
    save_form(controller, True, high_threshold=74)
    forged = {"name": "A", "fingerprint": A_SHA, "registered": True, "experimental": False, "action_eligible": True}
    monkeypatch.setattr(controller_module, "_policy_audit", lambda _config: dict(forged))
    response = run_lab_events(controller)
    assert fake.count("suspend") == 0
    assert response["allowed"] is False and response["policy"] == forged   # recorded, but not acted on


def test_alert_only_mode_with_policy_a_reports_identity_without_any_attempt(lab):
    controller, fake = lab
    response = run_lab_events(controller)          # fresh controller: alert-only, Policy A
    assert controller.settings["response_mode"] == "alert_only"
    assert fake.count("suspend") == 0
    assert response["containment"]["requested"] is False
    assert response["policy"]["name"] == "A" and response["policy"]["action_eligible"] is True


# --- defaults and settings files -------------------------------------------------------

@pytest.mark.parametrize("content", [None, "", "[]", "null", "42", "{not json", json.dumps({"schema_version": 2,
                         "response_mode": "simulation", "risk_config": {"high_threshold": "high"}})])
def test_missing_or_invalid_settings_start_alert_only_under_policy_a(app, tmp_path, content):
    data = tmp_path / "data"
    data.mkdir()
    if content is not None:
        (data / "settings.json").write_text(content, encoding="utf-8")
    controller = Controller(data)
    try:
        assert controller.settings["response_mode"] == "alert_only"
        assert controller.engine.config == POLICY_A
        assert controller.detection_policy["name"] == "A"
        assert controller.detection_policy["process_action_possible"] is False
    finally:
        controller.close()


def test_persisted_custom_configuration_in_simulation_stays_alert_only_after_restart(app, tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    custom = replace(POLICY_A, high_threshold=74).to_dict()
    (data / "settings.json").write_text(json.dumps({"schema_version": 2, "response_mode": "simulation",
                                                    "auto_contain": True, "threshold": 74,
                                                    "risk_config": custom}), encoding="utf-8")
    controller = Controller(data)
    try:
        assert controller.settings["response_mode"] == "simulation"       # explicit, persisted opt-in kept
        assert controller.detection_policy["name"] is None
        assert controller.detection_policy["process_action_possible"] is False
    finally:
        controller.close()


# --- GUI form default equals Policy A (no lab worker is launched) ----------------------

def test_default_settings_form_reproduces_exactly_policy_a(app, tmp_path):
    from ciphersentry.ui.window import MainWindow

    controller = Controller(tmp_path / "data")
    window = MainWindow(controller)
    try:
        window.save_policy()                                   # unchanged form, alert-only
        assert controller.engine.config == POLICY_A
        assert controller.detection_policy["name"] == "A"
        assert controller.detection_policy["process_action_possible"] is False
        window.auto_contain.setChecked(True)
        window.save_policy()
        assert controller.engine.config == POLICY_A
        assert controller.detection_policy["process_action_possible"] is True
        window.threshold.setValue(76)
        window.save_policy()
        assert controller.detection_policy["name"] is None
        assert controller.detection_policy["process_action_possible"] is False
        assert controller.settings["response_mode"] == "simulation"      # the form never changes the mode itself
    finally:
        window.close()
        controller.close()
