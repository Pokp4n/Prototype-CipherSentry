"""M7-B.3: the read-only history adapter shows stored records exactly as recorded.

Every record here is a synthetic fixture written through the existing EventStore
API (or, for the legacy format, the original prototype's columns). No workload
runs and no value is a measurement. ``C:\\Users\\Analyst`` is a synthetic profile.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path

import pytest

from ciphersentry.engine import (
    DETECTION_POLICIES, INDICATOR_NAMES, FileEvent, RiskConfig, RiskEngine, Signal, policy_fingerprint,
)
from ciphersentry.storage import EventStore
from ciphersentry.ui import explanations as ex
from ciphersentry.ui import history as h

PROFILE = r"C:\Users\Analyst"
DOCS = PROFILE + r"\Documents\Coursework"
POLICY_A = "dce51df451e15491ee075618bfe0c09c9268f8f8343686ce9102477f85d6bc97"
NAMES = [("File modification frequency", 30), ("Entropy change", 35), ("Repeated operations", 25),
         ("Directory spread", 10)]


def signals(points):
    result = [Signal(name, f"synthetic value {p}", p, f"Synthetic explanation for {name.lower()} in {DOCS}.",
                     maximum, True) for (name, maximum), p in zip(NAMES, points)]
    result.append(Signal("Process context", "Writer unavailable", 0, "Descriptive only.", 0, True))
    return result


def audit_response(policy=True, containment=True):
    response = {"action": "alert_only", "allowed": False, "outcome": "not_attempted",
                "reason": f"Alert only: folder monitoring never authorizes process action ({DOCS}).",
                "checks": {"registered_detection_policy": True}}
    if policy:
        response["policy"] = {"name": "A", "fingerprint": policy_fingerprint(DETECTION_POLICIES["A"].config),
                              "registered": True, "experimental": False, "action_eligible": True}
    if containment:
        response["containment"] = {"requested": False, "permitted": False, "attempted": False, "succeeded": False,
                                   "failed": False, "released": False, "detail": ""}
    return response


@pytest.fixture
def store(tmp_path):
    value = EventStore(tmp_path / "evidence.sqlite3")
    yield value
    value.close()


def record(store, name="assignment.docx", operation="modified", level="High", score=90,
           points=(30, 35, 25, 0), entropy=(5.42, 7.98), response="audit", unscored=False, folder=DOCS):
    engine = RiskEngine()
    event = FileEvent(timestamp=1_765_000_000.0, path=f"{folder}\\{name}", operation=operation,
                      entropy_before=entropy[0], entropy_after=entropy[1], observed_at=1_765_000_000.05)
    assessment = engine.ingest(event)
    if unscored:
        assessment = engine._expired_assessment("folder:unattributed", event)
    else:
        assessment = replace(assessment, level=level, score=score, signals=signals(points))
    stored = audit_response() if response == "audit" else response
    row_id = store.record_event(event, assessment, stored)
    alert_id = store.record_alert(assessment, stored) if level in ("High", "Uncertain") and not unscored else None
    event_record = next(item for item in store.recent_events(500) if item["id"] == row_id)
    alert_record = next((item for item in store.recent_alerts(100) if item["id"] == alert_id), None)
    return event_record, alert_record


def legacy(store):
    """The original prototype format: no event_json / response_json, signals without
    maximum or availability, no recorded configuration and the legacy Elevated level."""
    assessment = RiskEngine().ingest(FileEvent(1_764_000_000.0, PROFILE + r"\Archive\old-report.xlsx", "modified")).to_dict()
    assessment.pop("config", None)
    assessment.pop("missing_evidence", None)
    for item in assessment["signals"]:
        item.pop("maximum", None)
        item.pop("available", None)
    connection = store._connection
    with connection:
        connection.execute(
            "INSERT INTO events (timestamp, path, operation, pid, process_name, entropy_before, entropy_after, "
            "source, score, level, assessment_json) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (1_764_000_000.0, PROFILE + r"\Archive\old-report.xlsx", "modified", None, "Unattributed activity",
             3.1, 7.7, "folder", 55, "Elevated", json.dumps(assessment)))
        connection.execute(
            "INSERT INTO alerts (timestamp, key, pid, process_name, level, score, reason, response_action, "
            "response_reason, status, assessment_json, response_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (1_764_000_001.0, "folder:unattributed", None, "Unattributed activity", "Elevated", 55,
             "Uncertain behavioural risk; gather more evidence and reassess.", "alert_only", "Legacy record.",
             "acknowledged", json.dumps(assessment),
             json.dumps({"action": "alert_only", "allowed": False, "reason": "Legacy record."})))
    return store.recent_events(500)[-1], store.recent_alerts(100)[-1]


# --- Display-only path abbreviation (B3-D4) ------------------------------------------
@pytest.mark.parametrize("home, expected", [
    (PROFILE, PROFILE), (PROFILE + "\\", PROFILE), ("C:/Users/Analyst/", "C:/Users/Analyst"),
    ("/home/analyst", "/home/analyst"),
    ("C:\\", None), ("C:", None), ("C:/", None), ("/", None), ("/home", None), ("", None),
    ("relative\\folder", None), (123, None),
])
def test_profile_prefix_requires_an_established_profile_below_a_root(home, expected):
    assert h.profile_prefix(home) == expected


def test_profile_prefix_defaults_to_the_current_users_home():
    assert h.profile_prefix() == h.profile_prefix(str(Path.home()))


@pytest.mark.parametrize("path, shown", [
    (DOCS + r"\a.docx", r"%USERPROFILE%\Documents\Coursework\a.docx"),
    (r"c:\users\ANALYST\Desktop\b.txt", r"%USERPROFILE%\Desktop\b.txt"),        # NTFS is case-insensitive
    ("C:/Users/Analyst/Desktop/c.txt", "%USERPROFILE%/Desktop/c.txt"),        # separators kept as stored
    (PROFILE, "%USERPROFILE%"),
    (r"C:\Users\Analyst2\Documents\d.txt", r"C:\Users\Analyst2\Documents\d.txt"),   # other user: unchanged
    (r"C:\Users\Other\Documents\e.txt", r"C:\Users\Other\Documents\e.txt"),
    (r"D:\Lab\Users\Analyst\f.txt", r"D:\Lab\Users\Analyst\f.txt"),
    (r"\\server\share\Users\Analyst\g.txt", r"\\server\share\Users\Analyst\g.txt"),
    ("", ""), (None, None),
])
def test_display_path_abbreviates_only_the_current_users_whole_profile_prefix(path, shown):
    assert h.display_path(path, PROFILE) == shown


def test_display_path_posix_uses_home_token_at_a_boundary_only():
    assert h.display_path("/home/analyst/docs/a.txt", "/home/analyst") == "$HOME/docs/a.txt"
    assert h.display_path("/home/analyst2/a.txt", "/home/analyst") == "/home/analyst2/a.txt"
    assert h.display_path("/home/Analyst/a.txt", "/home/analyst") == "/home/Analyst/a.txt"   # case-sensitive


def test_display_text_replaces_every_complete_occurrence_in_free_text():
    text = (f'Moved "{DOCS}\\a.docx" to {PROFILE}\\Desktop; other user C:\\Users\\Analyst2\\x and '
            f"C:\\Users\\Other\\y kept, end {PROFILE}")
    assert h.display_text(text, PROFILE) == (
        'Moved "%USERPROFILE%\\Documents\\Coursework\\a.docx" to %USERPROFILE%\\Desktop; other user '
        'C:\\Users\\Analyst2\\x and C:\\Users\\Other\\y kept, end %USERPROFILE%')
    assert h.display_text(None, PROFILE) == ""
    assert h.display_text("no paths here", PROFILE) == "no paths here"
    assert h.display_text(f"{PROFILE}\\x", "C:\\") == f"{PROFILE}\\x"      # unreliable profile: unchanged


def test_search_matches_original_stored_text_and_the_displayed_form(store):
    event, _alert = record(store)
    text = h.search_text(event, PROFILE)
    for query in (DOCS.casefold(), "c:\\users\\analyst\\documents", "%userprofile%\\documents\\coursework",
                  "assignment", "modified", "unattributed", "folder"):
        assert query in text, query
    assert h.search_text(event, "C:\\") == " ".join(
        str(event.get(key, "")) for key in ("path", "process_name", "operation", "source")).casefold()


# --- File Activity record accuracy ---------------------------------------------------
def test_event_view_shows_the_stored_record_verbatim(store):
    event, _alert = record(store)
    original = deepcopy(event)
    view = h.EventRecordView.from_record(event, PROFILE)
    assert event == original                                        # never mutated
    rows = dict(view.rows)
    assert view.record_id == event["id"] and view.filename == "assignment.docx"
    assert rows["Full path"] == view.path == r"%USERPROFILE%\Documents\Coursework\assignment.docx"
    assert rows["Recorded operation"] == "modified"
    assert rows["Recorded time"] == h.format_time(event["timestamp"])
    assert rows["Observed by collector"] == h.format_time(event["observed_at"])
    assert rows["Evidence source"] == "Folder monitoring" and rows["Writer"] == "Writer not verified"
    assert rows["Sampled Shannon entropy"] == "5.42 → 7.98 bits/byte"
    assert rows["Measurement scope"] == h.ENTROPY_SCOPE["folder"]
    assert rows["Window assessment"] == "1 event · 1 file · 1 folder"
    config = RiskConfig()
    assert rows["Recorded thresholds"] == (f"Uncertain ≥ {config.uncertain_threshold} · High ≥ "
                                           f"{config.high_threshold} · {config.window_seconds:g} s window")
    assert view.pill == "HIGH · 90/100" and view.tone == "danger" and not view.unscored
    assert "not a file-level verdict" in view.what_happened
    response = dict(view.response)
    assert response["Recorded decision"] == "Alert only" and response["Permission"] == "Not permitted"
    assert response["OS action attempted"] == "No" and response["Actual outcome"] == "Not attempted"
    assert response["Release"] == "Not applicable (no lab worker)"
    assert response["Recorded reason"].endswith(r"(%USERPROFILE%\Documents\Coursework).")


@pytest.mark.parametrize("entropy, shown", [
    ((0.0, 0.0), "0.00 → 0.00 bits/byte"),                       # measured zero is a value
    ((None, None), h.NOT_MEASURED),                              # never shown as 0
    ((None, 7.99), "Not measured → 7.99 bits/byte"),
    ((4.5, None), "4.50 → Not measured bits/byte"),
])
def test_measured_zero_entropy_is_distinct_from_not_measured(store, entropy, shown):
    event, _ = record(store, level="Low", score=0, points=(0, 0, 0, 0), entropy=entropy)
    assert dict(h.EventRecordView.from_record(event, PROFILE).rows)["Sampled Shannon entropy"] == shown


def test_unscored_late_observation_is_never_presented_as_low_or_zero(store):
    response = {"action": "none", "allowed": False, "outcome": "not_attempted", "checks": {},
                "reason": "Late observation: stored without a risk score or response decision."}
    event, alert = record(store, name="project.pdf", unscored=True, entropy=(None, None), response=response)
    view = h.EventRecordView.from_record(event, PROFILE)
    assert alert is None
    assert view.unscored and view.score is None and view.pill == "UNSCORED" and view.tone == "neutral"
    assert dict(view.rows)["Window assessment"] == "Not scored"
    assert "0/100" not in view.pill and "Low" not in view.what_happened
    assert dict(view.response)["Recorded decision"] == "No response decision"


def test_legacy_record_reports_missing_fields_as_not_recorded(store):
    event, alert = legacy(store)
    view = h.EventRecordView.from_record(event, PROFILE)
    rows = dict(view.rows)
    assert view.legacy_level and view.pill == "ELEVATED (LEGACY LEVEL) · 55/100" and view.tone == "warning"
    assert rows["Observed by collector"] == h.NOT_RECORDED
    assert rows["Recorded thresholds"] == h.NOT_RECORDED
    assert view.missing == (h.NOT_RECORDED_OLDER,)
    assert view.response == (("Recorded response", h.NOT_RECORDED_OLDER),)
    assert all(value == h.NOT_RECORDED for _label, value in view.supplementary)

    alert_view = h.AlertView.from_record(alert, PROFILE)
    assert alert_view.title == h.ALERT_TITLES["Elevated"] and alert_view.status == "Reviewed"
    assert alert_view.policy == (("Recorded policy (audit only)", h.POLICY_NOT_RECORDED),)
    assert alert_view.configuration == (("Recorded configuration", h.NOT_RECORDED),)
    response = dict(alert_view.response)
    assert response["Actual outcome"] == h.NOT_RECORDED and response["OS action attempted"] == h.NOT_RECORDED
    assert all(signal.maximum is None and signal.available is None and signal.bar is None
               for signal in alert_view.signals)
    assert {signal.status for signal in alert_view.signals if signal.name != "Process context"} == {
        "0 points · maximum not recorded"}
    assert "Policy not recorded" in alert_view.meta


def test_move_source_is_shown_only_when_recorded():
    base = {"id": 7, "path": DOCS + r"\presentation.pptx", "operation": "moved", "level": "Uncertain",
            "score": 50, "source": "folder", "timestamp": 1.0, "assessment": {}, "response": None}
    assert dict(h.EventRecordView.from_record(base, PROFILE).rows)["Move source"] == h.NOT_RECORDED
    moved = dict(base, operation_correlation={"move_source": DOCS + r"\draft.pptx"})
    view = h.EventRecordView.from_record(moved, PROFILE)
    assert view.move_source == r"%USERPROFILE%\Documents\Coursework\draft.pptx"
    assert "Move source" not in dict(h.EventRecordView.from_record(dict(base, operation="modified"), PROFILE).rows)


# --- Security alert accuracy ---------------------------------------------------------
def test_alert_view_keeps_recorded_policy_configuration_and_missing_evidence(store):
    _event, alert = record(store)
    original = deepcopy(alert)
    view = h.AlertView.from_record(alert, PROFILE)
    assert alert == original
    assert view.title == h.ALERT_TITLES["High"] and view.score == 90 and view.status == "Open"
    assert view.source == "Folder monitoring" and view.source_note == h.FOLDER_NO_AUTOMATIC
    assert view.meta == "Recorded alert · Policy A · Writer not verified"
    policy = dict(view.policy)
    assert policy["Recorded policy (audit only)"] == "Policy A" and policy["Fingerprint"] == POLICY_A
    assert policy["Registered"] == "Yes" and policy["Action eligible"] == "Yes"
    assert policy["Registered-policy check"] == "Met"
    assert [title for title, _ in view.explanation] == list(h.EXPLANATION_TITLES)
    assert "File modification frequency (+30); Entropy change (+35); Repeated operations (+25)" in view.explanation[1][1]
    assert h.NOT_CONFIRMED in view.explanation[2][1] and h.VIEW_NO_ACTION in view.explanation[3][1]
    for heading in ("EVIDENCE", "RECORDED CONFIGURATION", "MISSING / UNCERTAIN EVIDENCE"):
        assert heading in view.evidence_text.splitlines()
    assert DOCS not in view.evidence_text and "%USERPROFILE%" in view.evidence_text
    # A recorded zero is drawn as an empty bar; the descriptive context indicator has none.
    assert [s.bar for s in view.signals] == [(30, 30), (35, 35), (25, 25), (0, 10), None]
    assert view.signals[-1].status == "Descriptive only · 0 points"


def test_alert_configuration_is_the_recorded_one_not_the_current_settings(store):
    _event, alert = record(store)
    alert["assessment"]["config"] = dict(alert["assessment"]["config"], uncertain_threshold=33, high_threshold=66,
                                         window_seconds=12.5, enabled_indicators=["frequency", "operations"],
                                         rules_version="synthetic-rules-1")
    view = h.AlertView.from_record(alert, PROFILE)
    configuration = dict(view.configuration)
    assert configuration["Uncertain threshold"] == "33" and configuration["High threshold"] == "66"
    assert configuration["Evidence window"] == "12.5 s" and configuration["Rules version"] == "synthetic-rules-1"
    assert configuration["Enabled indicators"] == "File modification frequency, Repeated operations"
    disabled = {s.name for s in view.signals if s.disabled}
    assert disabled == {INDICATOR_NAMES["entropy"], INDICATOR_NAMES["spread"], INDICATOR_NAMES["context"]}
    assert all(s.bar is None and s.status == "Disabled in recorded configuration"
               for s in view.signals if s.disabled)
    assert view.meta.endswith("Policy A · synthetic-rules-1 · Writer not verified")


def test_default_configuration_has_no_rules_version_so_it_is_shown_as_not_recorded(store):
    _event, alert = record(store)
    assert dict(h.AlertView.from_record(alert, PROFILE).configuration)["Rules version"] == h.NOT_RECORDED


def test_response_rows_never_infer_absent_fields():
    rows = dict(h.response_rows({"action": "suspend_lab"}, "lab"))
    assert rows["Recorded decision"] == "Suspend the lab worker"
    assert rows["Permission"] == rows["OS action attempted"] == rows["Actual outcome"] == h.NOT_RECORDED
    assert rows["Release"] == rows["Recorded reason"] == h.NOT_RECORDED
    released = dict(h.response_rows({"containment": {"released": True, "attempted": True, "succeeded": True,
                                                     "requested": True, "detail": f"Worker in {PROFILE}\\lab"}},
                                    "lab", PROFILE))
    assert released["Release"].startswith("Released") and released["Action succeeded"] == "Yes"
    assert released["Detail"] == r"Worker in %USERPROFILE%\lab"
    assert h.response_rows(None) == [("Recorded response", h.NOT_RECORDED_OLDER)]


def test_unavailable_and_unscored_signals_draw_no_bar():
    signal_dicts = [{"name": "Entropy change", "value": "Not scored", "points": 0, "maximum": 35,
                     "available": False, "explanation": "x"}]
    (signal,) = h.recorded_signals({"signals": signal_dicts})
    assert signal.status == h.UNAVAILABLE and signal.bar is None


def test_invalid_timestamps_are_reported_not_guessed():
    for value in (None, "yesterday", float("nan"), float("inf"), True, 10**20):
        assert h.format_time(value) == h.TIME_NOT_RECORDED


# --- Wording ---------------------------------------------------------------------------
def test_fixed_wording_has_no_forbidden_or_incident_claims():
    for text in h.template_texts():
        assert ex.forbidden_terms_in(text) == [], text
    assert h.REVIEW_NOTE == ("Marking this alert as reviewed records your acknowledgement only. It does not resolve "
                             "an incident, change the current risk assessment or trigger a protective action.")
    for caption in h.COUNT_CAPTIONS.values():
        assert "incident" not in caption.replace("not incidents", ""), caption
    assert "anonymi" in h.PRIVACY_NOTE and "not anonymization" in h.PRIVACY_NOTE


def test_adapter_is_pure_and_has_no_side_effect_imports():
    source = Path(h.__file__).read_text(encoding="utf-8")
    imports = [line for line in source.splitlines() if line.startswith(("import ", "from "))]
    assert imports == ["from __future__ import annotations", "from dataclasses import dataclass",
                       "from datetime import datetime", "import math", "import ntpath",
                       "from pathlib import Path, PureWindowsPath", "import re",
                       "from ..engine import INDICATOR_NAMES, UNSCORED_LEVEL",
                       "from .explanations import CONTEXT_INDICATOR, assessment_source, bounded, forbidden_terms_in"]
    for forbidden in ("time.time", "open(", "datetime.now", ".write", "setattr(", ".pop(", ".update("):
        assert forbidden not in source, forbidden


# --- M7-B.3 bounded UX refinement -----------------------------------------------------------
@pytest.mark.parametrize("kwargs", [{}, {"name": "project.pdf", "unscored": True, "entropy": (None, None)},
                                    {"operation": "moved", "name": "presentation.pptx"}])
def test_summary_and_detail_rows_partition_the_stored_rows_without_loss(store, kwargs):
    event, _alert = record(store, **kwargs)
    view = h.EventRecordView.from_record(event, PROFILE)
    summary, detail = view.summary_rows, view.detail_rows
    assert sorted(summary + detail) == sorted(view.rows) and len(summary) + len(detail) == len(view.rows)
    assert [name for name, _ in summary] == [name for name, _ in view.rows if name in h.SUMMARY_ROW_LABELS]
    assert summary[0][0] == "Full path" and ("Evidence source", "Folder monitoring") in summary


def test_legacy_rows_still_partition_without_loss(store):
    event, _alert = legacy(store)
    view = h.EventRecordView.from_record(event, PROFILE)
    assert len(view.summary_rows) + len(view.detail_rows) == len(view.rows)
    assert dict(view.detail_rows)["Observed by collector"] == h.NOT_RECORDED


def test_alert_glance_uses_only_recorded_fields(store):
    _event, alert = record(store)
    view = h.AlertView.from_record(alert, PROFILE)
    glance = dict(view.glance)
    assert list(glance) == ["Status", "Source", "Certainty", "Policy", "Next step"]
    assert glance["Status"] == f"Open · not yet reviewed · recorded {view.recorded_time}"
    assert glance["Source"] == "Folder monitoring · Writer not verified"
    assert glance["Certainty"] == h.NOT_CONFIRMED and glance["Policy"] == "Policy A · audit only"
    assert glance["Next step"] == h.NEXT_STEP_SHORT and view.source_short == "Folder"
    assert view.meta == "Recorded alert · Policy A · Writer not verified"       # unchanged


def test_legacy_alert_glance_reports_not_recorded_policy_and_reviewed_status(store):
    _event, alert = legacy(store)
    glance = dict(h.AlertView.from_record(alert, PROFILE).glance)
    assert glance["Status"].startswith("Reviewed · acknowledged, not resolved · ")
    assert glance["Policy"] == "Policy not recorded"


def test_page_notices_and_new_wording_are_accurate():
    assert "technical record" in h.PRIVACY_NOTE and "copied as displayed" in h.PRIVACY_NOTE
    assert "technical record" not in h.ALERTS_PRIVACY_NOTE.lower()
    assert "JSON export" in h.ALERTS_PRIVACY_NOTE and "file events only" in h.ALERTS_PRIVACY_NOTE
    assert "not anonymization" in h.ALERTS_PRIVACY_NOTE
    assert "not a probability of infection" in h.SCORE_CAPTION
    assert "investigat" not in h.VIEW_EVIDENCE.lower()
    for text in (h.ALERTS_PRIVACY_NOTE, h.EXPORT_TOOLTIP, h.RECORDED_DETAILS, h.SELECTED_PREFIX, h.VIEW_EVIDENCE,
                 h.SCORE_CAPTION, h.NEXT_STEP_SHORT, *h.STATUS_GLANCE.values()):
        assert text in h.template_texts()
