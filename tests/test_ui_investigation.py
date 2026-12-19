"""M7-C.1: the Investigation workspace presents one stored record, read-only.

Every record is a synthetic fixture written through the existing ``EventStore`` API
into a temporary data directory, with supplementary evidence built by the evidence
modules' own constructors (so stored shapes are real). No workload, ETW session,
file re-read or process action is involved. ``C:\\Users\\Analyst`` is a synthetic
profile, made the display "current user" by patching ``history.profile_prefix``.
Test names carry the acceptance-criterion IDs of the C.1 preparation package
(NAV, RB, FI, BT, PI, RA, SAFE, A11Y).
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import replace
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import QEvent, QEventLoop, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QDialog, QLabel, QPushButton, QTextEdit

from ciphersentry import block_entropy, chi_square, file_header
from ciphersentry.controller import Controller, _policy_audit
from ciphersentry.engine import (
    DETECTION_POLICIES, RULE_CHI_SQUARE_TRANSITION, UNSCORED_LEVEL, FileEvent, RiskEngine, Signal,
)
from ciphersentry.operation_correlation import CachedSample, DestinationState, OperationCorrelation, PathHistory
from ciphersentry.storage import EventStore
from ciphersentry.ui import history, investigation as inv
from ciphersentry.ui.explanations import forbidden_terms_in
from ciphersentry.ui.investigation_page import GroupCard, InvestigationPage, SectionView
from ciphersentry.ui.navigation import PAGE_BY_KEY
from ciphersentry.ui.theme import STYLESHEET
from ciphersentry.ui.widgets import BlockStrip
from ciphersentry.ui.window import MainWindow

PROFILE = r"C:\Users\Analyst"
DOCS = PROFILE + r"\Documents\Coursework"
NAMES = [("File modification frequency", 30), ("Entropy change", 35), ("Repeated operations", 25),
         ("Directory spread", 10)]
POINTS = {90: (30, 35, 25, 0), 50: (15, 0, 25, 10), 10: (10, 0, 0, 0)}


# --- synthetic evidence -------------------------------------------------------------
def _text(size: int) -> bytes:
    line = b"Coursework notes: the quick brown fox jumps over the lazy dog.\n"
    return (line * (size // len(line) + 1))[:size]


def _noise(size: int, seed: int = 1) -> bytes:
    out, counter = bytearray(), 0
    while len(out) < size:
        out += hashlib.sha256(f"{seed}:{counter}".encode()).digest()
        counter += 1
    return bytes(out[:size])


def full_evidence():
    """Block, header and chi-square evidence for a 40 KiB text file rewritten as 48 KiB of noise."""
    before = _text(40 * 1024)
    after = _noise(36 * 1024) + before[36 * 1024:] + _text(8 * 1024)      # 9 changed, 1 unchanged, 2 added
    blocks = block_entropy.block_evidence(block_entropy.measure_blocks(before, len(before)),
                                          block_entropy.measure_blocks(after, len(after)), "modified")
    sides = [file_header.header_side(*file_header.classify(data, len(data)), len(data))
             for data in (b"PK\x03\x04" + before[4:], after)]
    header = file_header.header_evidence(*sides, "modified")
    chi = chi_square.chi_square_evidence(chi_square.measure_sample(b"a" * 4096, 4096),
                                         chi_square.measure_sample(_noise(48 * 1024, 2), 48 * 1024), "modified")
    return blocks, header, chi


def _signals(score):
    result = [Signal(name, f"synthetic value {p}", p, f"Synthetic explanation for {name.lower()}.", maximum, True)
              for (name, maximum), p in zip(NAMES, POINTS[score])]
    result.append(Signal("Process context", "Writer unavailable", 0, "Descriptive only.", 0, True))
    return result


def _response(config, action="alert_only", allowed=False, outcome="not_attempted", containment=None, checks=None,
              reason=f"Alert only: folder monitoring never authorizes process action ({DOCS})."):
    return {"action": action, "allowed": allowed, "outcome": outcome, "reason": reason,
            "checks": checks if checks is not None else {"high_risk": True, "registered_detection_policy": True},
            "policy": _policy_audit(config.to_dict()),
            "containment": containment or {"requested": False, "permitted": False, "attempted": False,
                                           "succeeded": False, "failed": False, "released": False, "detail": ""}}


def populate_investigation(store: EventStore, now: float) -> dict:
    """Stored fixtures for every Investigation state; returns their identities."""
    engine, ids = RiskEngine(), {}
    policy_a, policy_d = DETECTION_POLICIES["A"].config, DETECTION_POLICIES["D"].config
    blocks, header, chi = full_evidence()

    def add(name, event, level, score, response, *, config=None, features=None, alert=False, fields=None):
        assessment = engine.ingest(event)
        if level == UNSCORED_LEVEL:
            assessment = engine._expired_assessment("folder:unattributed", event)
        else:
            assessment = replace(assessment, level=level, score=score, signals=_signals(score))
        if config is not None:
            assessment = replace(assessment, config=config.to_dict())
        if features:
            assessment = replace(assessment, features={**assessment.features, **features})
        if fields:
            assessment = replace(assessment, **fields)
        ids[name] = store.record_event(event, assessment, response)
        if alert:
            ids[name + "_alert"] = store.record_alert(assessment, response)

    add("unscored", FileEvent(now - 300, DOCS + r"\late.pdf", "modified", observed_at=now - 299), UNSCORED_LEVEL, 0,
        {"action": "none", "allowed": False, "outcome": "not_attempted", "checks": {},
         "reason": "Late observation: stored without a risk score or response decision."},
        features={"late_by_seconds": 2.75})   # a fresh engine has no watermark; store a realistic lateness
    add("deferred", FileEvent(now - 60, DOCS + r"\tiny.txt", "modified", entropy_before=4.10, entropy_after=4.12,
                              observed_at=now - 60,
                              block_entropy=block_entropy.block_evidence(
                                  block_entropy.measure_blocks(_text(600), 600), None, "modified",
                                  after_unmeasured="deferred_under_load"),
                              chi_square=chi_square.chi_square_evidence(
                                  chi_square.measure_sample(_text(600), 600),
                                  chi_square.measure_sample(_text(700), 700), "modified")),
        "Low", 10, _response(policy_a), config=policy_a)
    add("lab", FileEvent(now - 40, r"C:\Lab\run-1\data-001.txt", "modified", pid=4321, process_name="python.exe",
                         entropy_before=4.0, entropy_after=7.9, source="lab", attribution="cooperative_lab",
                         observed_at=now - 40),
        "High", 90, _response(policy_a, action="suspend_lab", allowed=True, outcome="suspended",
                              containment={"requested": True, "permitted": True, "attempted": True,
                                           "succeeded": True, "failed": False, "released": False,
                                           "detail": "Lab worker suspended."},
                              checks={"high_risk": True, "managed_identity_revalidated": True,
                                      "registered_detection_policy": True},
                              reason="Synthetic simulation-mode decision for the registered lab worker."),
        config=policy_a, alert=True, features={"contributing_families": 3},
        # Consistent with the recorded suspension: the engine's eligible wording for an attributed High.
        fields={"eligible_for_containment": True, "attribution": "cooperative_lab",
                "response_reason": "Candidate for a separate safety review only; response mode and live "
                                   "registered-child identity must be checked before any action."})
    add("moved", FileEvent(now - 20, DOCS + r"\slides.pptx.locked", "moved", entropy_before=5.1, entropy_after=7.99,
                           observed_at=now - 20,
                           operation_correlation=OperationCorrelation(
                               10.0, DOCS + r"\slides.pptx", PathHistory("modified", "modified", 2, 3.5, 1.25),
                               destination=DestinationState(CachedSample(5.25, 2048), None, "not-observed"))),
        "Uncertain", 50, _response(policy_d), config=policy_d,
        features={"experimental_rules": {RULE_CHI_SQUARE_TRANSITION: {"transitions": 1, "credit": 0.25}}})
    add("full", FileEvent(now - 5, DOCS + r"\assignment.docx", "modified", entropy_before=4.31, entropy_after=7.98,
                          observed_at=now - 5, block_entropy=blocks, file_header=header, chi_square=chi,
                          operation_correlation=OperationCorrelation(
                              10.0, None, PathHistory("created", "modified", 3, 4.2, 0.8))),
        "High", 90, _response(policy_a), config=policy_a, alert=True)
    # A record written before supplementary evidence, response and policy auditing existed.
    legacy = {"key": "folder:unattributed", "score": 60, "level": "Elevated", "event_count": 4, "files_count": 2,
              "directories_count": 1, "first_seen": now - 900, "last_seen": now - 900,
              "signals": [{"name": "File modification frequency", "value": "4 changes", "points": 30,
                           "explanation": "Legacy explanation."},
                          {"name": "Entropy change", "value": "1 rise", "points": 30,
                           "explanation": "Legacy explanation."}],
              "eligible_for_containment": False, "features": {}}
    with store._connection:
        cursor = store._connection.execute(
            "INSERT INTO events (timestamp, path, operation, pid, process_name, entropy_before, entropy_after, "
            "source, score, level, assessment_json, event_json, response_json) VALUES "
            "(?, ?, 'modified', NULL, 'Unattributed activity', 3.0, 6.5, 'folder', 60, 'Elevated', ?, NULL, NULL)",
            (now - 900, DOCS + r"\old.txt", json.dumps(legacy)))
        ids["legacy"] = int(cursor.lastrowid)
        cursor = store._connection.execute(
            "INSERT INTO alerts (timestamp, key, pid, process_name, level, score, reason, response_action, "
            "response_reason, status, assessment_json, response_json) VALUES "
            "(?, 'folder:unattributed', NULL, 'Unattributed activity', 'Elevated', 60, 'Legacy alert', "
            "'alert_only', 'Legacy', 'open', ?, 'null')", (now - 900, json.dumps(legacy)))
        ids["legacy_alert"] = int(cursor.lastrowid)

    def candidate(folder_event_id, pids, session):
        return {"kind": "etw_watchdog_candidate", "schema_version": 2, "path": DOCS + r"\assignment.docx",
                "operation": "modified", "monitor_session": "m-1", "etw_session_id": session,
                "provenance": "test_fixture", "folder_ref": "f-1", "folder_event_id": folder_event_id,
                "matched_write_count": 3, "unverified_event_pids": pids, "system_pid4_writes": 1,
                "unknown_pid_writes": 0, "reader_prior_key_candidates": 0, "shared_write_count": 0,
                "etw_refs": [{"seq": 1}, {"seq": 2}], "etw_refs_truncated": True,
                "status": "single_unverified_pid" if len(pids) == 1 else "multiple_unverified_pids",
                "stream_state": "complete", "known_gaps": [], "evidence_completeness": "no_known_gaps",
                "kernel_loss_status": "not_reported",
                "candidate_process_context": [{"pid": pid, "name": "writer.exe"} for pid in pids],
                "verified_writer_pid": None, "containment_authorized": False, "risk_scored": False}

    for detail in (candidate(ids["full"], [5120], "etw-a"), candidate(ids["full"], [5120, 6144], "etw-b"),
                   candidate(None, [7000], "etw-c"), candidate(str(ids["full"]), [7001], "etw-d"),
                   candidate(True, [7002], "etw-e"), candidate(ids["moved"], [7003], "etw-f")):
        store.record_action("etw_candidate_observation", json.dumps(detail), None)
    return ids


# --- pure formatter tests (no window) -----------------------------------------------
@pytest.fixture
def stored(tmp_path, monkeypatch):
    original = history.profile_prefix
    monkeypatch.setattr(history, "profile_prefix", lambda home=None: original(PROFILE if home is None else home))
    store = EventStore(tmp_path / "evidence.sqlite3")
    ids = populate_investigation(store, time.time())
    events = {record["id"]: record for record in store.recent_events(500)}
    alerts = {record["id"]: record for record in store.recent_alerts(100)}
    candidates = store.recent_etw_candidates(inv.ETW_LOOKUP_LIMIT)
    yield ids, events, alerts, candidates
    store.close()


def view_of(stored, name, kind=inv.EVENT, with_etw=True):
    ids, events, alerts, candidates = stored
    record = (events if kind == inv.EVENT else alerts)[ids[name]]
    return inv.build(kind, record, candidates if with_etw and kind == inv.EVENT else None)


def rows_of(section: inv.Section) -> dict:
    return {f"{group.title}/{name}": value for group in section.groups for name, value in group.rows}


def group(section: inv.Section, title: str) -> inv.Group:
    return next(item for item in section.groups if item.title == title)


def test_identity_kinds_are_distinct_and_unknown_kinds_fail_closed(stored):
    ids = stored[0]
    event, alert = view_of(stored, "full"), view_of(stored, "full_alert", inv.ALERT)
    assert event.identity == f"Event #{ids['full']}" and alert.identity == f"Alert #{ids['full_alert']}"
    assert [section.key for section in event.sections] == list(inv.SECTION_KEYS)
    with pytest.raises(ValueError):
        inv.build("assessment", stored[1][ids["full"]])
    with pytest.raises(ValueError):
        inv.build(inv.EVENT, ["not", "a", "record"])


def test_rb1_rb2_rb3_recorded_signals_total_and_descriptive_context(stored):
    risk = view_of(stored, "full").section("risk")
    signals = group(risk, "Recorded indicators").signals
    assert [(s.name, s.points, s.maximum) for s in signals] == [
        ("File modification frequency", 30, 30), ("Entropy change", 35, 35), ("Repeated operations", 25, 25),
        ("Directory spread", 0, 10), ("Process context", 0, 0)]
    context = signals[-1]
    assert context.status == "Descriptive only · 0 points" and context.bar is None
    rows = rows_of(risk)
    assert rows["Total/Sum of recorded points"] == "90 / 100" and rows["Total/Recorded score"] == "90 / 100"
    assert rows["Total/Check"] == "Equal to the recorded score"
    assert risk.summary.startswith("Recorded score 90 out of 100 (High). 3 of 5 recorded indicators")
    assert inv.CONTEXT_NOTE in risk.notes


def test_rb2_mismatched_total_is_reported_not_corrected(stored):
    ids, events = stored[0], stored[1]
    record = json.loads(json.dumps(events[ids["full"]]))
    record["score"] = 88
    rows = rows_of(inv.build(inv.EVENT, record).section("risk"))
    assert rows["Total/Sum of recorded points"] == "90 / 100" and rows["Total/Recorded score"] == "88 / 100"
    assert rows["Total/Check"].startswith("Differs from the recorded score")


def test_rb4_unscored_shows_dash_label_and_late_interval(stored):
    view = view_of(stored, "unscored")
    risk = view.section("risk")
    assert view.score_text == "—" and view.level_text == "Unscored" and view.tone == "neutral"
    assert risk.summary.startswith("Unscored.") and "(late by 2.750 s)" in risk.summary
    assert all(signal.status == history.UNAVAILABLE for signal in group(risk, "Recorded indicators").signals)
    assert rows_of(risk)["Total/Recorded score"] == "— (Unscored; stored numerically as 0)"
    ids, events = stored[0], stored[1]
    record = events[ids["unscored"]]
    for stored_value, expected in ((-10.0, "recorded lateness -10.000 s is not positive; shown as recorded"),
                                   (None, "late by an unrecorded interval")):
        odd = json.loads(json.dumps(record))
        odd["assessment"]["features"]["late_by_seconds"] = stored_value
        assert expected in inv.build(inv.EVENT, odd).section("risk").summary


def test_rb5_disabled_indicator_is_not_a_measured_zero(stored):
    ids, events = stored[0], stored[1]
    record = json.loads(json.dumps(events[ids["full"]]))
    record["assessment"]["config"]["enabled_indicators"] = ["frequency", "entropy", "operations", "context"]
    spread = next(s for s in group(inv.build(inv.EVENT, record).section("risk"), "Recorded indicators").signals
                  if s.name == "Directory spread")
    assert spread.status == "Disabled in recorded configuration" and spread.bar is None


def test_rb6_rb7_configuration_from_record_legacy_and_experimental_credit(stored):
    full = rows_of(view_of(stored, "full").section("risk"))
    assert full["Recorded configuration/Evidence window"] == "10 s"
    assert full["Recorded configuration/High threshold"] == "75"
    legacy = view_of(stored, "legacy").section("risk")
    assert rows_of(legacy)["Recorded configuration/Recorded configuration"] == history.NOT_RECORDED
    assert all(s.status in (history.NOT_RECORDED,) or "maximum not recorded" in s.status
               for s in group(legacy, "Recorded indicators").signals)
    assert view_of(stored, "legacy").level_text == "Elevated (legacy level)"
    moved = view_of(stored, "moved").section("risk")
    credit = group(moved, "Experimental rule credit")
    assert credit.detail and credit.rows[0][0] == RULE_CHI_SQUARE_TRANSITION
    assert "credit 0.25" in credit.rows[0][1]
    assert rows_of(moved)["Recorded configuration/Experimental rules"] == RULE_CHI_SQUARE_TRANSITION


def test_fi1_fi2_shannon_and_stored_block_statuses(stored):
    ids, events = stored[0], stored[1]
    record = events[ids["full"]]
    file = view_of(stored, "full").section("file")
    rows = rows_of(file)
    assert rows["Shannon entropy/Before"] == "4.31 / 8 bits/byte" and rows["Shannon entropy/Change"] == "+3.67 bits/byte"
    assert inv.SHANNON_SCOPE["folder"] in group(file, "Shannon entropy").notes
    blocks = group(file, "Block entropy")
    assert blocks.blocks == tuple(record["block_entropy"]["blocks"])           # stored statuses, never derived
    assert len(blocks.blocks) == 12 and set(blocks.blocks) == {"changed", "unchanged", "after_only"}
    summary = record["block_entropy"]["summary"]
    assert rows["Block entropy/Block statuses"].startswith(f"changed {summary['changed']} · unchanged ")
    detail = group(file, "Per-block stored values")
    assert detail.detail and len(detail.rows) == 12
    first_before = record["block_entropy"]["before"]["entropy"][0]
    assert detail.rows[0] == ("Block 1 (0–4 KiB)", f"changed · {first_before:.2f} → "
                              f"{record['block_entropy']['after']['entropy'][0]:.2f} bits/byte")
    assert detail.rows[-1][1].startswith("after only · — →")                 # no before value is invented


def test_fi2_changed_block_with_equal_entropy_stays_changed():
    data = _text(8192)
    rotated = data[1:4096] + data[:1] + data[4096:]     # block 1 reordered: same entropy, different content
    evidence = block_entropy.block_evidence(block_entropy.measure_blocks(data, 8192),
                                            block_entropy.measure_blocks(rotated, 8192), "modified")
    record = {"id": 1, "path": r"C:\w\a.txt", "operation": "modified", "source": "folder", "level": "Low",
              "score": 0, "assessment": {}, "block_entropy": evidence.to_dict()}
    blocks = group(inv.build(inv.EVENT, record).section("file"), "Block entropy")
    assert blocks.blocks == ("changed", "unchanged")
    assert evidence.to_dict()["before"]["entropy"][0] == evidence.to_dict()["after"]["entropy"][0]


def test_fi3_missing_and_deferred_reasons_are_shown_as_text(stored):
    file = view_of(stored, "deferred").section("file")
    rows = rows_of(file)
    assert rows["Block entropy/After sample"] == inv.MISSING_REASONS["deferred_under_load"]
    assert group(file, "Block entropy").blocks is None and group(file, "Block entropy").tone == "warning"
    assert rows["Block entropy/Block statuses"] == "Not comparable (a side was not measured)"
    assert group(file, "File header").status == history.NOT_RECORDED
    assert inv.NOT_RECORDED_EVIDENCE in group(file, "File header").notes


def test_fi4_header_label_and_coverage_are_observations_not_formats(stored):
    rows = rows_of(view_of(stored, "full").section("file"))
    assert rows["File header/Before"] == "ZIP local-file header at byte 0 · 1,024 bytes examined"
    assert rows["File header/After"] == "No recognised signature · 1,024 bytes examined"
    assert rows["File header/Comparison"] == "Different label before and after"
    assert inv.HEADER_NOTE in group(view_of(stored, "full").section("file"), "File header").notes


def test_fi5_fi6_chi_square_values_underflow_minimum_and_policy_labels(stored):
    ids, events = stored[0], stored[1]
    record = events[ids["full"]]["chi_square"]
    file = view_of(stored, "full").section("file")
    rows = rows_of(file)
    assert record["before"]["p_value"] == 0.0                                 # p underflows for one byte value
    assert f"10^{record['before']['log10_p_value']:.1f}" in rows["Chi-square uniformity/Before"]
    assert "uniformity rejected (p ≤ 0.01)" in rows["Chi-square uniformity/Before"]
    assert rows["Chi-square uniformity/After"].startswith(f"χ² {record['after']['statistic']:.1f} · p = ")
    assert rows["Chi-square uniformity/Scoring"] == "Recorded; not scored under the recorded policy (Policy A)."
    assert group(file, "Chi-square uniformity").status == "Not scored"
    deferred = rows_of(view_of(stored, "deferred").section("file"))
    assert deferred["Chi-square uniformity/Before"] == "Below the 1,280-byte minimum (600 bytes); not tested"
    assert deferred["Chi-square uniformity/Comparison"] == inv.CHI_COMPARISON["not-comparable-below-minimum"]
    moved = view_of(stored, "moved").section("file")
    assert group(moved, "Chi-square uniformity").status == history.NOT_RECORDED   # D, but not collected here


def test_fi6_chi_square_under_policy_d_is_entropy_family_only(stored):
    ids, events = stored[0], stored[1]
    record = json.loads(json.dumps(events[ids["moved"]]))
    record["chi_square"] = events[ids["full"]]["chi_square"]
    chi = group(inv.build(inv.EVENT, record).section("file"), "Chi-square uniformity")
    assert chi.status == "Read by an experimental rule"
    assert dict(chi.rows)["Scoring"].startswith(f"Read by the experimental rule {RULE_CHI_SQUARE_TRANSITION}")


def test_fi7_fi8_lab_and_alert_records_have_no_file_samples(stored):
    lab = view_of(stored, "lab").section("file")
    assert inv.LAB_NO_SUPPLEMENTARY in group(lab, "Supplementary evidence").notes
    assert [g.title for g in lab.groups] == ["Shannon entropy", "Supplementary evidence"]
    assert inv.SHANNON_SCOPE["lab"] in group(lab, "Shannon entropy").notes
    alert = view_of(stored, "full_alert", inv.ALERT).section("file")
    assert alert.summary == inv.ALERT_NOT_LINKED and alert.groups == ()


def test_fi9_no_educational_example_in_any_record_section(stored):
    texts = []
    for name, kind in (("full", inv.EVENT), ("moved", inv.EVENT), ("full_alert", inv.ALERT)):
        for section in view_of(stored, name, kind).sections:
            texts += [section.summary, *section.notes]
            for item in section.groups:
                texts += [item.title, item.status, *item.notes, *(v for row in item.rows for v in row)]
    joined = " ".join(texts).lower()
    assert "example" not in joined and "educational" not in joined and "illustrat" not in joined


def test_bt1_bt2_bt5_direct_versus_inferred_summary(stored):
    timeline = view_of(stored, "moved").section("timeline")
    rows = rows_of(timeline)
    assert group(timeline, "This observation").status == "Direct"
    assert rows["This observation/Move source"] == r"%USERPROFILE%\Documents\Coursework\slides.pptx"
    inferred = group(timeline, "Earlier observations of this path")
    assert inferred.status == "Inferred · bounded"
    assert rows["Earlier observations of this path/Earlier observations"] == "2"
    assert rows["Earlier observations of this path/First"] == "modified · 3.500 s before this observation"
    assert rows["Earlier observations of this path/Last"] == "modified · 1.250 s before this observation"
    assert rows["Earlier observations of this path/Correlation window"] == "10 s"
    assert rows["Move destination/Cached sample"] == "5.25 bits/byte · 2,048 bytes"
    assert rows["Move destination/Earlier observations"] == inv.HISTORY_MISSING["not-observed"]
    assert rows["Recorded relationship/Label"] == "move-onto-previously-observed-path"
    assert "does not prove" in rows["Recorded relationship/Meaning"]
    assert inv.TIMELINE_NOTE in timeline.notes and "Not an attack reconstruction" in timeline.summary


def test_bt3_bt4_missing_summary_and_no_invented_rows(stored):
    deferred = view_of(stored, "deferred").section("timeline")
    assert group(deferred, "Earlier observations of this path").status == history.NOT_RECORDED
    allowed = {"Recorded operation", "Recorded time", "Move source", "Earlier observations", "First", "Last",
               "Arrived by a move from", "Correlation window", "Cached sample", "Label", "Meaning"}
    for name in ("full", "moved", "deferred", "legacy"):
        for item in view_of(stored, name).section("timeline").groups:
            # Only the recorded summary labels exist; no timestamped sequence row is produced.
            assert {label for label, _ in item.rows} <= allowed
    record = {"id": 9, "path": r"C:\w\a.txt", "operation": "modified", "source": "folder", "level": "Low",
              "score": 0, "assessment": {},
              "operation_correlation": {"window_seconds": 10.0, "move_source": None, "history": None,
                                        "history_missing": "out-of-order", "destination": None,
                                        "relationship": "no-recent-observation-of-path"}}
    rows = rows_of(inv.build(inv.EVENT, record).section("timeline"))
    assert rows["Earlier observations of this path/Earlier observations"] == inv.HISTORY_MISSING["out-of-order"]


def test_pi1_to_pi7_exact_bounded_unverified_etw_links(stored):
    ids = stored[0]
    process = view_of(stored, "full").section("process")
    rows = rows_of(process)
    assert rows["Writer for this record/Writer"] == "Writer not verified"
    assert inv.WRITER_NOTE in group(process, "Writer for this record").notes
    linked = [g for g in process.groups if g.title == "ETW candidate (audit record)"]
    assert len(linked) == 2                                    # exact int matches only (not None, "id", True)
    assert {dict(g.rows)["ETW session"] for g in linked} == {"etw-a", "etw-b"}
    for item in linked:
        assert item.status == "UNVERIFIED" and dict(item.rows)["Authority"] == inv.ETW_FIXED
        assert dict(item.cards)["Matched writes"] == "3" and dict(item.cards)["System PID 4"] == "1"
        assert dict(item.rows)["ETW references"] == "2 recorded · truncated"
    assert dict(next(g for g in linked if dict(g.rows)["ETW session"] == "etw-b").cards)[
        "Candidates (unverified)"] == "2"
    assert "within the latest 6 ETW audit records (lookup limit 100)" in rows["ETW association/Lookup scope"]
    none = view_of(stored, "deferred").section("process")
    association = group(none, "ETW association")
    assert association.status == "No linked candidate"
    assert "does not mean that no ETW evidence exists" in association.notes[0]
    assert ids["full"] != ids["deferred"]


def test_pi2_pi8_lab_identity_and_alert_without_etw(stored):
    lab = rows_of(view_of(stored, "lab").section("process"))
    assert lab["Writer for this record/Writer"] == "CipherSentry's lab worker (cooperative telemetry)"
    assert lab["Lab worker identity/Identity revalidation at decision"] == "Met"
    alert = view_of(stored, "full_alert", inv.ALERT).section("process")
    assert group(alert, "ETW association").notes == (inv.ALERT_NO_ETW,)
    assert not [g for g in alert.groups if g.title.startswith("ETW candidate")]


def test_ra1_to_ra3_ra7_snapshot_rows_outcomes_and_eligibility(stored):
    folder = rows_of(view_of(stored, "full").section("response"))
    assert folder["Recorded decision/Recorded decision"] == "Alert only"
    assert folder["Recorded decision/Permission"] == "Not permitted"
    for name in ("Automatic action requested", "Containment permitted", "OS action attempted", "Action succeeded",
                 "Attempt failed", "Release"):
        assert f"Recorded decision/{name}" in folder, name
    assert folder["Recorded decision/Actual outcome"] == "Not attempted"
    assert folder["Recorded decision/Release"] == "Not applicable (no lab worker)"
    features = stored[1][stored[0]["full"]]["assessment"]["features"]
    assert folder["Eligibility/Contributing indicator families"] == str(features["contributing_families"])
    eligible = stored[1][stored[0]["full"]]["assessment"]["eligible_for_containment"]
    assert folder["Eligibility/Overall containment eligibility"] == ("Yes" if eligible else "No")
    lab = rows_of(view_of(stored, "lab").section("response"))
    assert lab["Eligibility/Overall containment eligibility"] == "Yes"
    assert lab["Eligibility/Contributing indicator families"] == "3"
    lab = rows_of(view_of(stored, "lab").section("response"))
    assert lab["Recorded decision/Actual outcome"] == "Lab worker suspended"
    assert lab["Recorded decision/OS action attempted"] == "Yes" and lab["Recorded decision/Attempt failed"] == "No"
    assert lab["Recorded decision/Release"] == "Not released"
    failed = json.loads(json.dumps(stored[1][stored[0]["lab"]]))
    failed["response"]["outcome"] = "failed"
    assert rows_of(inv.build(inv.EVENT, failed).section("response"))[
        "Recorded decision/Actual outcome"] == "Attempt failed"                 # differs from "Not attempted"


def test_ra4_ra5_ra6_ra8_missing_unscored_policy_and_release_note(stored):
    legacy = view_of(stored, "legacy").section("response")
    assert legacy.summary == "No response recorded for this record."
    assert rows_of(legacy)["Recorded policy (audit only)/Recorded policy (audit only)"] == history.POLICY_NOT_RECORDED
    unscored = view_of(stored, "unscored").section("response")
    assert group(unscored, "Recorded checks").notes == ("No checks evaluated (record not scored).",)
    full = view_of(stored, "full").section("response")
    policy = group(full, "Recorded policy (audit only)")
    assert policy.rows == tuple(history.policy_rows(stored[1][stored[0]["full"]]["response"]))
    assert dict(policy.rows)["Recorded policy (audit only)"] == "Policy A"
    assert inv.RELEASE_NOTE in full.notes and inv.NO_ACTION_NOTE in full.notes
    alert = view_of(stored, "legacy_alert", inv.ALERT).section("response")
    assert alert.summary == "No response recorded for this record."


def test_safe1_no_recalculation_or_measurement(stored, monkeypatch):
    def refuse(*_args, **_kwargs):
        raise AssertionError("Investigation must not measure or score")
    for module, names in ((block_entropy, ("measure_blocks", "measure_sample", "block_evidence")),
                          (chi_square, ("measure_sample", "measure_counts", "chi_square_evidence")),
                          (file_header, ("classify", "header_evidence"))):
        for name in names:
            monkeypatch.setattr(module, name, refuse)
    monkeypatch.setattr(RiskEngine, "ingest", refuse)
    monkeypatch.setattr(RiskEngine, "_assess", refuse)
    ids = stored[0]
    for name, kind in [(key, inv.ALERT if key.endswith("_alert") else inv.EVENT) for key in ids]:
        view = view_of(stored, name, kind)
        assert len(view.sections) == 5


def test_safe3_fixed_wording_passes_the_forbidden_term_guard():
    texts = inv.template_texts() + [BlockStrip.LEGEND, history.INVESTIGATION_NOTE, history.SUPPLEMENTARY_NOTE]
    assert [(t, forbidden_terms_in(t)) for t in texts if forbidden_terms_in(t)] == []


@pytest.mark.parametrize("hostile", [
    {"id": "1", "level": None, "score": "90", "assessment": [], "response": "yes", "path": 7},
    {"id": 2, "level": "High", "score": 90, "assessment": {"signals": "x", "config": [1], "features": 3},
     "block_entropy": {"blocks": ["changed"] * 99, "before": "x", "summary": []}, "file_header": {"before": 1},
     "chi_square": {"before": {"status": "measured", "p_value": "0"}}, "operation_correlation": {"history": 5},
     "response": {"checks": [1], "containment": "x", "policy": "A"}},
    {"id": 3, "level": "High", "score": 90, "source": "folder", "path": "<b>C:\\w\\x.txt</b>",
     "assessment": {"signals": [{"name": "<script>", "points": True, "maximum": "35"}], "missing_evidence": [None]}},
])
def test_safe4_hostile_records_render_as_text_without_errors(hostile):
    for kind in inv.KINDS:
        view = inv.build(kind, hostile, [{"folder_event_id": 2, "etw_refs": "x"}, "junk", None])
        assert len(view.sections) == 5
        for section in view.sections:
            for item in section.groups:
                assert item.blocks is None or len(item.blocks) <= inv.MAX_BLOCKS
                for name, value in item.rows:
                    assert isinstance(name, str) and isinstance(value, str)


def test_safe5_paths_use_the_display_form(stored):
    view = view_of(stored, "full")
    assert dict(view.context)["File"] == r"%USERPROFILE%\Documents\Coursework\assignment.docx"
    shown = " ".join([*(v for _, v in view.context), *(s.summary for s in view.sections),
                      *(v for s in view.sections for g in s.groups for _, v in g.rows)])
    assert PROFILE not in shown and "%USERPROFILE%" in shown


# --- window and page tests -------------------------------------------------------------
def pump(app, predicate=lambda: True, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 20)
        if predicate():
            return
        time.sleep(.01)
    assert predicate(), "The window did not reach the expected state"


@pytest.fixture
def ui(tmp_path, monkeypatch):
    original = history.profile_prefix
    monkeypatch.setattr(history, "profile_prefix", lambda home=None: original(PROFILE if home is None else home))
    app = QApplication.instance() or QApplication([])
    if app.styleSheet() != STYLESHEET:
        app.setStyleSheet(STYLESHEET)
    windows = []

    def create(populated=True, size=(1440, 900)):
        controller = Controller(tmp_path / "data")
        controller.timer.stop()
        ids = populate_investigation(controller.store, time.time()) if populated else {}
        window = MainWindow(controller)
        window.refresh_timer.stop()
        window.resize(*size)
        window.show()
        windows.append((controller, window))
        pump(app)
        return controller, window, ids

    yield app, create
    for controller, window in windows:
        window.close()
        window.deleteLater()
        if not controller._closed:
            controller.close()
    app.sendPostedEvents(None, QEvent.Type.DeferredDelete.value)
    app.processEvents()


def select_event(app, window, record_id):
    window.navigate("file_activity")
    pump(app)
    table = window.events_table
    row = next(r for r in range(table.rowCount())
               if table.item(r, 0).data(Qt.ItemDataRole.UserRole)["id"] == record_id)
    table.selectRow(row)
    pump(app, lambda: window._event_detail_id == record_id)


def select_alert(app, window, alert_id):
    window.navigate("alerts")
    pump(app)
    table = window.alerts_table
    row = next(r for r in range(table.rowCount())
               if table.item(r, 0).data(Qt.ItemDataRole.UserRole)["id"] == alert_id)
    table.selectRow(row)
    pump(app, lambda: window._alert_detail_key is not None and window._alert_detail_key[0] == alert_id)


def page_texts(widget) -> list[str]:
    return [label.text() for label in widget.findChildren(QLabel) if label.isVisibleTo(widget)]


def spy_controller(monkeypatch, controller):
    calls = []
    for name in ["start_monitor", "stop_monitor", "choose_folder", "start_lab", "pause_lab", "resume_lab",
                 "stop_lab", "save_settings", "select_detection_policy", "acknowledge_alert", "export"]:
        monkeypatch.setattr(controller, name, lambda *a, _n=name, **k: calls.append(_n))
    return calls


def test_nav1_nav2_page_is_implemented_with_an_honest_empty_state(ui):
    app, create = ui
    _controller, window, _ids = create(populated=False)
    window.navigate("investigation")
    pump(app)
    page = window.investigation_page
    assert window.stack.widget(PAGE_BY_KEY["investigation"].stack_index).isAncestorOf(page)
    assert window.navigate(5) is None and window.current_page_key == "investigation"
    assert page.empty.isVisible() and not page.content.isVisible()
    assert inv.EMPTY_TITLE in page_texts(page) and inv.EMPTY_BODY in page_texts(page)
    assert {b.text() for b in page.findChildren(QPushButton) if b.isVisibleTo(page)} == {
        "Open File Activity", "Open Security Alerts"}
    for text, key in (("Open File Activity", "file_activity"), ("Open Security Alerts", "alerts")):
        window.navigate("investigation")
        QTest.mouseClick(next(b for b in page.findChildren(QPushButton) if b.text() == text),
                         Qt.MouseButton.LeftButton)
        pump(app)
        assert window.current_page_key == key


def test_nav3_event_opens_by_record_identity_after_filtering(ui, monkeypatch):
    app, create = ui
    controller, window, ids = create()
    calls = spy_controller(monkeypatch, controller)
    window.navigate("file_activity")
    window.risk_filter.setCurrentText("High")
    window.refresh_tables()
    select_event(app, window, ids["full"])
    assert window.event_investigation_button.isVisible()
    QTest.mouseClick(window.event_investigation_button, Qt.MouseButton.LeftButton)
    pump(app, lambda: window.current_page_key == "investigation")
    page = window.investigation_page
    assert page.pinned_identity == f"Event #{ids['full']}" and page.record["id"] == ids["full"]
    assert page.title.text() == "assignment.docx" and page.score.text() == "90/100"
    assert page.eyebrow.text().endswith(f"EVENT #{ids['full']}")
    assert page.tabs.count() == 5 and page.tabs.currentIndex() == 0
    assert [page.tabs.tabText(i) for i in range(5)] == [inv.SECTION_TITLES[k] for k in inv.SECTION_KEYS]
    assert calls == []


def test_nav4_alert_opens_by_identity_and_is_never_acknowledged(ui, monkeypatch):
    app, create = ui
    controller, window, ids = create()
    select_alert(app, window, ids["full_alert"])
    status_before = {a["id"]: a["status"] for a in controller.store.recent_alerts(100)}
    calls = spy_controller(monkeypatch, controller)
    assert window.alert_investigation_button.isEnabled()
    QTest.mouseClick(window.alert_investigation_button, Qt.MouseButton.LeftButton)
    pump(app, lambda: window.current_page_key == "investigation")
    assert window.investigation_page.pinned_identity == f"Alert #{ids['full_alert']}"
    assert calls == []
    assert {a["id"]: a["status"] for a in controller.store.recent_alerts(100)} == status_before


def test_nav3_nav4_no_selection_or_mismatch_opens_nothing(ui):
    app, create = ui
    _controller, window, ids = create()
    window.navigate("file_activity")
    pump(app)
    window.events_table.clearSelection()
    pump(app)
    window.open_selected_event_investigation()
    assert window.investigation_page.view is None and window.current_page_key == "file_activity"
    select_event(app, window, ids["full"])
    window._event_detail_id = -1                         # displayed record differs from the highlight
    window.open_selected_event_investigation()
    assert window.investigation_page.view is None and window.current_page_key == "file_activity"
    window.navigate("alerts")
    pump(app)
    window.alerts_table.clearSelection()
    pump(app)
    assert not window.alert_investigation_button.isEnabled()
    window.open_selected_alert_investigation()
    assert window.investigation_page.view is None and window.current_page_key == "alerts"


def test_nav5_pinned_record_survives_refresh_and_page_switches(ui):
    app, create = ui
    controller, window, ids = create()
    window.open_investigation(inv.EVENT, controller.store.recent_events(500)[0] | {})
    first = window.investigation_page.pinned_identity
    window.investigation_page.tabs.setCurrentIndex(3)
    for key in ("overview", "file_activity", "alerts", "investigation"):
        window.navigate(key)
        window._events_dirty = True
        window.refresh_tables()
        pump(app)
    assert window.investigation_page.pinned_identity == first and window.investigation_page.tabs.currentIndex() == 3
    select_event(app, window, ids["moved"])
    window.open_selected_event_investigation()
    pump(app)
    assert window.investigation_page.pinned_identity == f"Event #{ids['moved']}"
    assert window.investigation_page.tabs.currentIndex() == 0


def test_nav5_pinned_record_is_a_copy(ui):
    app, create = ui
    controller, window, ids = create()
    record = next(r for r in controller.store.recent_events(500) if r["id"] == ids["full"])
    window.open_investigation(inv.EVENT, record)
    record["score"] = 1
    record["assessment"]["signals"].clear()
    assert window.investigation_page.record["score"] == 90
    assert window.investigation_page.record["assessment"]["signals"]


def test_nav6_safe2_page_controls_are_read_only(ui, monkeypatch):
    app, create = ui
    controller, window, ids = create()
    calls = spy_controller(monkeypatch, controller)
    monkeypatch.setattr(QDialog, "exec", lambda self: 0)
    settings_before = json.dumps(controller.settings, sort_keys=True, default=str)
    alerts_before = controller.store.recent_alerts(100)
    for name, kind in (("full", inv.EVENT), ("lab", inv.EVENT), ("full_alert", inv.ALERT),
                       ("legacy_alert", inv.ALERT)):
        records = controller.store.recent_events(500) if kind == inv.EVENT else alerts_before
        window.open_investigation(kind, next(r for r in records if r["id"] == ids[name]))
        page = window.investigation_page
        for index in range(page.tabs.count()):
            page.tabs.setCurrentIndex(index)
            pump(app)
            for button in page.findChildren(QPushButton):
                if button.isVisibleTo(page):
                    assert button.text() in {"Show details", "Hide details", inv.ORIGINAL_RECORD}, button.text()
                    QTest.mouseClick(button, Qt.MouseButton.LeftButton)
            pump(app)
    assert calls == []
    assert json.dumps(controller.settings, sort_keys=True, default=str) == settings_before
    assert controller.store.recent_alerts(100) == alerts_before
    assert not controller.monitoring and not controller.lab_active


def test_original_record_viewer_shows_the_stored_record(ui, monkeypatch):
    app, create = ui
    controller, window, ids = create()
    shown = []
    monkeypatch.setattr(QDialog, "exec", lambda self: shown.append(
        "\n".join(w.toPlainText() for w in self.findChildren(QTextEdit))) or 0)
    alert = next(a for a in controller.store.recent_alerts(100) if a["id"] == ids["full_alert"])
    window.open_investigation(inv.ALERT, alert)
    window.investigation_page.original_button.click()
    assert json.loads(shown[-1]) == json.loads(json.dumps(alert, default=str))
    event = next(r for r in controller.store.recent_events(500) if r["id"] == ids["full"])
    window.open_investigation(inv.EVENT, event)
    window.investigation_page.original_button.click()
    assert f"File: {event['path']}" in shown[-1]


def test_page_renders_sections_block_strip_and_cards(ui):
    app, create = ui
    controller, window, ids = create()
    event = next(r for r in controller.store.recent_events(500) if r["id"] == ids["full"])
    window.open_investigation(inv.EVENT, event)
    page = window.investigation_page
    file = page.sections["file"]
    strips = file.findChildren(BlockStrip)
    assert len(strips) == 1 and strips[0].statuses == tuple(event["block_entropy"]["blocks"])
    assert BlockStrip.LEGEND in page_texts(file)
    detail = next(card for card in file.cards if card.group.title == "Per-block stored values")
    assert not detail.body.isVisibleTo(file)
    detail.toggle.click()
    assert detail.body.isVisibleTo(file) and detail.toggle.text() == "Hide details"
    process = page.sections["process"]
    assert sum(card.group.title == "ETW candidate (audit record)" for card in process.cards) == 2
    risk = page.sections["risk"]
    assert len(risk.cards[0].indicators) == 5
    deferred = next(r for r in controller.store.recent_events(500) if r["id"] == ids["deferred"])
    window.open_investigation(inv.EVENT, deferred)
    assert page.sections["file"].findChildren(BlockStrip) == []       # unavailable: no cells drawn


def test_a11y1_a11y2_keyboard_order_and_focusable_indicators(ui):
    app, create = ui
    controller, window, ids = create()
    event = next(r for r in controller.store.recent_events(500) if r["id"] == ids["full"])
    window.open_investigation(inv.EVENT, event)
    page = window.investigation_page
    pump(app)
    meters = page.sections["risk"].cards[0].indicators
    assert all(m.focusPolicy() == Qt.FocusPolicy.StrongFocus and m.accessibleName() for m in meters)
    window.activateWindow()
    page.original_button.setFocus(Qt.FocusReason.TabFocusReason)
    pump(app, page.original_button.hasFocus)
    window.focusNextChild()
    bar = page.tabs.tabBar()
    pump(app, bar.hasFocus)
    QTest.keyClick(bar, Qt.Key.Key_Right)
    pump(app)
    assert page.tabs.currentIndex() == 1
    QTest.keyClick(bar, Qt.Key.Key_Left)
    pump(app)
    window.focusNextChild()
    pump(app, lambda: meters[0].hasFocus())
    assert meters[0].hasFocus()


def test_existing_pages_keep_their_tab_order_and_actions(ui):
    app, create = ui
    _controller, window, ids = create()
    select_event(app, window, ids["full"])

    def next_control(widget):
        following = widget.nextInFocusChain()
        while widget.isAncestorOf(following) or not (
                following.focusPolicy().value & Qt.FocusPolicy.TabFocus.value):
            following = following.nextInFocusChain()
        return following

    assert next_control(window.view_evidence_button) is window.technical_record_button
    assert next_control(window.technical_record_button) is window.event_investigation_button
    select_alert(app, window, ids["full_alert"])
    window.activateWindow()
    window.alerts_table.setFocus(Qt.FocusReason.TabFocusReason)
    pump(app, window.alerts_table.hasFocus)
    window.focusNextChild()
    pump(app, window.acknowledge_button.hasFocus)
    window.focusNextChild()
    pump(app, window.alert_tabs.tabBar().hasFocus)
    assert window.alert_tabs.tabBar().hasFocus()


@pytest.mark.parametrize("size", [(1440, 900), (1140, 760)])
def test_layout_normal_and_minimum_size(ui, size):
    app, create = ui
    controller, window, ids = create(size=size)
    event = next(r for r in controller.store.recent_events(500) if r["id"] == ids["full"])
    window.open_investigation(inv.EVENT, event)
    pump(app)
    page = window.investigation_page
    assert page.side_by_side == (size[0] >= 1440)
    bar = page.tabs.tabBar()
    for index in range(page.tabs.count()):
        page.tabs.setCurrentIndex(index)
        section = page.tabs.currentWidget()

        def required():
            value = section.layout().heightForWidth(section.width())
            return value if value > 0 else section.minimumSizeHint().height()

        def settled():
            needed = required()
            return section.height() >= needed - 2 and page.tabs.height() <= needed + bar.height() + 24

        # Qt applies nested layout requests asynchronously; wait (bounded) for them to settle. A
        # section that stays clipped, or blank space that persists, still fails below.
        pump(app, settled)
        assert section.width() <= page.tabs.width()
        # Only the current section sizes the tab widget (one scroll area: the page's), and the
        # section is not clipped at its actual width.
        needed = required()
        assert section.height() >= needed - 2
        assert page.tabs.height() <= needed + bar.height() + 24          # no blank space from other tabs
        assert bar.tabRect(index).width() > 0
    area = window.stack.currentWidget()
    assert area.horizontalScrollBar().maximum() == 0                        # no horizontal page scrolling


def test_existing_alert_and_activity_notes_now_point_to_investigation(ui):
    app, create = ui
    _controller, window, ids = create()
    select_event(app, window, ids["full"])
    labels = [w.text() for w in window.findChildren(QLabel) if w.isVisible()]
    assert history.INVESTIGATION_NOTE in labels and history.SUPPLEMENTARY_NOTE in labels
    assert "planned" not in history.INVESTIGATION_NOTE.lower() and "M7-C.1" not in history.SUPPLEMENTARY_NOTE
    for page_key in ("file_activity", "alerts"):
        page = window.stack.widget(PAGE_BY_KEY[page_key].stack_index)
        texts = [b.text() for b in page.findChildren(QPushButton)]
        assert texts.count("Open in Investigation") == 1, page_key


def test_page_modules_import_no_controller_storage_or_process_code():
    import ast
    import ciphersentry.ui.investigation as formatter
    import ciphersentry.ui.investigation_page as page_module
    allowed = {formatter: {"__future__", "dataclasses", "ciphersentry.engine", "ciphersentry.ui.explanations",
                           "ciphersentry.ui.history"},
               page_module: {"__future__", "PySide6.QtCore", "PySide6.QtWidgets", "ciphersentry.ui",
                             "ciphersentry.ui.history", "ciphersentry.ui.theme", "ciphersentry.ui.widgets"}}
    for module, permitted in allowed.items():
        tree = ast.parse(open(module.__file__, encoding="utf-8").read())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported |= {alias.name for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                base = "ciphersentry.ui" if node.level == 1 else "ciphersentry" if node.level == 2 else ""
                imported.add(".".join(part for part in (base, node.module) if part))
        assert imported <= permitted, (module.__name__, imported - permitted)
        names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
        assert not names & {"open", "subprocess", "psutil", "socket"}, module.__name__
    assert SectionView and GroupCard and InvestigationPage
