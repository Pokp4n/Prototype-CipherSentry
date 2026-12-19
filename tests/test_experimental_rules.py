"""M3B Step 3B: opt-in experimental scoring rules under m3b-v2.

entropy-chi-square-transition-v1 adds folder-monitor chi-square transitions to
the entropy indicator's distinct-path count (union with the Shannon paths).
operations-related-paths-v1 adds corroborated related changes to the repeated-
operations indicator (the greater of the two fractions). Neither is on by
default, m3-v1 is unchanged, and experimental assessments are alert-only.

Paths are POSIX-style strings unless a test checks Windows lexical identity, so
the tests behave the same on Windows and Ubuntu.
"""
from __future__ import annotations

import builtins
import glob
import json
import os
import random
import threading
import time
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

from ciphersentry import chi_square as cs
from ciphersentry.chi_square import ChiSquareEvidence
from ciphersentry.engine import (
    EXPERIMENTAL_RULES, RULE_CHI_SQUARE_TRANSITION as CHI, RULE_RELATED_PATHS as REL, RULES_EXPERIMENTAL, FileEvent,
    RiskConfig, RiskEngine, shannon_entropy,
)
from ciphersentry.monitor import FolderMonitor
from ciphersentry.operation_correlation import CorrelationTracker
from ciphersentry.response import evaluate_response
from scripts import eval_workloads as w

REPO = Path(__file__).resolve().parent.parent
PILOT = REPO / "docs" / "validation" / "evaluation-pilot-windows-20261118"
T0 = 1_000_000.0
A = RiskConfig()
V2 = RiskConfig(rules_version=RULES_EXPERIMENTAL)
ONLY_CHI = RiskConfig(rules_version=RULES_EXPERIMENTAL, experimental_rules=(CHI,))
ONLY_REL = RiskConfig(rules_version=RULES_EXPERIMENTAL, experimental_rules=(REL,))
B = RiskConfig.from_dict(w.STEP3B_POLICY_B)
C = RiskConfig.from_dict(w.STEP3B_POLICY_C)
B_SHA256 = "757b522d05c24bee2e099b3e9f4a46b68ef8934e4dbf9d304c6866a4f9b660de"
C_SHA256 = "3c3cb991ff1309e9caaa44ad3438ccd8a69276523c1af005b9621daaa9e718a7"


# --- content and evidence helpers ---------------------------------------------------

def _text(seed: int, size: int = 4096) -> bytes:
    words = [b"alpha ", b"report ", b"ledger ", b"quarter ", b"summary ", b"draft "]
    return b"".join(words[(seed + i * 7) % len(words)] for i in range(size // 6 + 1))[:size]


def _skewed(seed: int, size: int = 4096) -> bytes:
    """High Shannon entropy (about 7.6 bits/byte) but far from uniform: chi-square rejects it."""
    rng = random.Random(seed)
    return bytes(rng.randrange(200) for _ in range(size))


def _uniform(seed: int, size: int = 4096) -> bytes:
    """Seeded random bytes whose chi-square test does not reject uniformity (p > 0.01).

    Below the 1,280-byte minimum there is no test result, so plain random bytes are returned.
    """
    if size < cs.MIN_SAMPLE_BYTES:
        return random.Random(seed).randbytes(size)
    while True:
        data = random.Random(seed).randbytes(size)
        if cs.measure_sample(data, size).uniformity == cs.NOT_REJECTED:
            return data
        seed += 1000


def _content(before: bytes | None, after: bytes | None, *, before_missing=None, after_missing=None,
             after_file_size=None) -> dict:
    """FileEvent keyword arguments for one before/after content pair, as the monitor would record it."""
    b_side = cs.measure_sample(before, len(before)) if before is not None else None
    a_side = (cs.measure_sample(after, len(after) if after_file_size is None else after_file_size)
              if after is not None else None)
    evidence = ChiSquareEvidence(
        b_side, a_side,
        before_missing=None if b_side is not None else (before_missing or "not_in_baseline"),
        after_missing=None if a_side is not None else (after_missing or "deleted"))
    return {"entropy_before": shannon_entropy(before) if before is not None else None,
            "entropy_after": shannon_entropy(after) if after is not None else None,
            "chi_square": evidence}


class _Stream:
    """Builds folder events whose operation-correlation evidence comes from the real tracker."""

    def __init__(self, window: float = 10.0):
        self.tracker = CorrelationTracker(window, 4096)

    def event(self, at: float, operation: str, path: str, *, source: str | None = None, cached=None,
              observed_at: float | None = None, **content) -> FileEvent:
        correlation = self.tracker.observe(operation, path, at, move_source=source, destination_cached=cached)
        return FileEvent(at, path, operation, source="folder", observed_at=at if observed_at is None else observed_at,
                         operation_correlation=correlation, **content)


def _assess(events, config):
    engine = RiskEngine(config=config)
    result = None
    for event in events:
        result = engine.ingest(event)
    return result


def _points(assessment, name: str) -> int:
    return {s.name: s.points for s in assessment.signals}[name]


def _rule(assessment, name: str) -> dict:
    return assessment.features["experimental_rules"][name]


# --- registration, configuration and fingerprints ----------------------------------

def test_rules_are_registered_opt_in_and_limited_to_m3b_v2():
    assert set(EXPERIMENTAL_RULES) == {CHI, REL}
    for config in (A, V2):
        assert not config.uses_rule(CHI) and not config.uses_rule(REL)
    assert ONLY_CHI.uses_rule(CHI) and not ONLY_CHI.uses_rule(REL)
    assert ONLY_REL.uses_rule(REL) and not ONLY_REL.uses_rule(CHI)
    assert B.uses_rule(CHI) and B.uses_rule(REL)
    with pytest.raises(ValueError):
        RiskConfig(experimental_rules=(CHI,))                      # rules need m3b-v2
    for bad in ([CHI, CHI], ["entropy-chi-square-transition-v2"], ["operations_related_paths_v1"], [CHI.upper()]):
        with pytest.raises(ValueError):
            RiskConfig(rules_version=RULES_EXPERIMENTAL, experimental_rules=bad)


def test_policies_a_b_c_serialize_canonically_with_reproducible_distinct_fingerprints():
    assert A.to_dict() == w.FROZEN_POLICY
    assert w.policy_sha256(A.to_dict()) == "dce51df451e15491ee075618bfe0c09c9268f8f8343686ce9102477f85d6bc97"
    assert w.policy_sha256(V2.to_dict()) == "48dda602f933aef3e06e57d53dcb87d5637655aa21fa419e08559d380fb8da8c"
    assert B.to_dict() == w.STEP3B_POLICY_B and C.to_dict() == w.STEP3B_POLICY_C
    assert w.policy_sha256(B.to_dict()) == B_SHA256 and w.policy_sha256(C.to_dict()) == C_SHA256
    reordered = RiskConfig(rules_version=RULES_EXPERIMENTAL, experimental_rules=(REL, CHI))
    assert reordered == B and reordered.to_dict()["experimental_rules"] == [CHI, REL]
    prints = {w.policy_sha256(c.to_dict()) for c in (A, V2, ONLY_CHI, ONLY_REL, B, C)}
    assert len(prints) == 6
    assert dict(B.weights) == dict(A.weights) and dict(C.weights) == {
        "frequency": 35, "entropy": 25, "operations": 30, "spread": 10, "context": 0}
    for config in (B, C):
        assert (config.window_seconds, config.uncertain_threshold, config.high_threshold) == (10.0, 40, 75)
    assert w.evaluation_policy("m3b-v2-policy-b")["status"] == "experimental"
    assert w.DEFAULT_POLICY_VERSION == "m3-v1" and RiskConfig() == A    # A stays the application default


# --- entropy: chi-square transition rule -------------------------------------------

def _entropy_mix() -> list[FileEvent]:
    s = _Stream()
    return [
        s.event(T0, "modified", "/w/a/both.txt", **_content(_text(1), _uniform(1))),          # Shannon and chi
        s.event(T0 + .1, "modified", "/w/a/chi.bin", **_content(_skewed(2), _uniform(2))),    # chi only
        s.event(T0 + .2, "modified", "/w/b/shannon.txt", **_content(_text(3), _skewed(3))),   # Shannon only
        s.event(T0 + .3, "modified", "/w/a/both.txt", **_content(_uniform(1), _uniform(4))),  # repeat path
    ]


def test_shannon_only_chi_only_and_overlapping_paths_are_counted_once():
    events = _entropy_mix()
    baseline, with_rule = _assess(events, A), _assess(events, ONLY_CHI)
    assert baseline.features["entropy_rise_files"] == 2 and _points(baseline, "Entropy change") == round(35 * .67)
    detail = _rule(with_rule, CHI)
    assert (detail["shannon_only"], detail["chi_square_only"], detail["both"], detail["qualifying_paths"]) == (1, 1, 1, 3)
    assert _points(with_rule, "Entropy change") == 35
    assert with_rule.features["entropy_rise_files"] == 2          # the Shannon feature keeps its meaning
    signal = {s.name: s for s in with_rule.signals}["Entropy change"]
    assert signal.value.startswith("3 qualifying paths (1 Shannon only, 1 chi-square only, 1 both)")
    assert CHI in signal.explanation and "does not prove" in signal.explanation


@pytest.mark.parametrize("paths,b_points,c_points", [(0, 0, 0), (1, 9, 6), (2, 23, 17), (3, 35, 25), (5, 35, 25)])
def test_entropy_tiers_and_cap_are_unchanged(paths, b_points, c_points):
    s = _Stream()
    events = [s.event(T0 + i * .1, "modified", f"/w/d{i}/f.bin", **_content(_skewed(10 + i), _uniform(10 + i)))
              for i in range(paths)] or [s.event(T0, "modified", "/w/x.txt", **_content(_text(1), _text(2)))]
    assert _points(_assess(events, A), "Entropy change") == 0       # Shannon never qualifies here
    assert _points(_assess(events, B), "Entropy change") == b_points
    assert _points(_assess(events, C), "Entropy change") == c_points


def test_already_uniform_originals_get_no_transition_credit():
    s = _Stream()
    events = [s.event(T0 + i * .1, "modified", f"/w/f{i}.zip", **_content(_uniform(20 + i), _uniform(40 + i)))
              for i in range(4)]
    result = _assess(events, B)
    assert _rule(result, CHI)["chi_square_paths"] == 0 and _points(result, "Entropy change") == 0
    assert all(e.chi_square.comparison == "not-rejected-to-not-rejected" for e in events)


def test_missing_deferred_below_minimum_and_short_read_measurements_give_no_credit():
    s = _Stream()
    events = [
        s.event(T0, "created", "/w/new.bin", **_content(None, _uniform(1))),                                # no before
        s.event(T0 + .1, "modified", "/w/def.bin", **_content(None, _uniform(2), before_missing="deferred_under_load")),
        s.event(T0 + .2, "modified", "/w/small.bin", **_content(_skewed(3, 1000), _uniform(3, 1000))),       # < 1,280 B
        s.event(T0 + .3, "modified", "/w/short.bin", **_content(_skewed(4), _uniform(4), after_file_size=10_000)),
        s.event(T0 + .4, "deleted", "/w/gone.txt", **_content(_text(5), None)),
    ]
    assert events[3].chi_square.after.short_read and events[3].chi_square.comparison == "rejected-to-not-rejected"
    detail = _rule(_assess(events, B), CHI)
    assert detail["chi_square_paths"] == 0 and detail["short_read_excluded"] == 1
    assert detail["unavailable"] == {"before not_in_baseline": 1, "before deferred_under_load": 1,
                                     "below the 1,280-byte minimum": 1, "after deleted": 1}


def test_missing_chi_square_evidence_keeps_the_shannon_contribution_and_is_visible():
    s = _Stream()
    events = [s.event(T0 + i * .1, "modified", f"/w/f{i}.txt", entropy_before=4.0, entropy_after=7.9)
              for i in range(3)]   # Shannon rises, no chi-square evidence (collector off)
    baseline, with_rule = _assess(events, A), _assess(events, B)
    assert _points(with_rule, "Entropy change") == _points(baseline, "Entropy change") == 35
    assert any("no folder observation in this window carries chi-square evidence" in m
               for m in with_rule.missing_evidence)
    assert not any("chi-square" in m for m in baseline.missing_evidence)


def test_rule_credit_matches_the_computed_comparison_for_every_kind_of_evidence():
    s = _Stream()
    pairs = [(_skewed(1), _uniform(1)), (_uniform(2), _skewed(2)), (_skewed(3), _skewed(4)), (_uniform(5), _uniform(6)),
             (_skewed(7, 1000), _uniform(7, 1000)), (_skewed(8), _uniform(8, 1000)), (None, _uniform(9)),
             (_skewed(10), None)]
    for i, (before, after) in enumerate(pairs):
        operation = "deleted" if after is None else "created" if before is None else "modified"
        event = s.event(T0 + i, operation, f"/w/k{i}.bin", **_content(before, after))
        credited = _rule(_assess([event], ONLY_CHI), CHI)["chi_square_paths"] == 1
        assert credited == (event.chi_square.comparison == "rejected-to-not-rejected"), event.chi_square.comparison


def test_transitions_report_equal_and_different_sample_lengths_separately():
    s = _Stream()
    events = [s.event(T0, "modified", "/w/eq.bin", **_content(_skewed(1, 4096), _uniform(1, 4096))),
              s.event(T0 + .1, "modified", "/w/diff.bin", **_content(_skewed(2, 3000), _uniform(2, 5000)))]
    detail = _rule(_assess(events, B), CHI)
    assert detail["transitions_by_sample_length"] == {"equal-length": 1, "different-length": 1}
    assert detail["chi_square_paths"] == 2      # a length change alone is not evidence; both are transitions


def test_a_move_after_a_rewrite_does_not_count_the_destination_again():
    s = _Stream()
    rewritten = _uniform(7)
    events = [s.event(T0, "modified", "/w/p.txt", **_content(_skewed(7), rewritten)),
              # the move's before side is the source's own latest sample, never the destination's earlier content
              s.event(T0 + .1, "moved", "/w/p.txt.locked", source="/w/p.txt", **_content(rewritten, rewritten))]
    detail = _rule(_assess(events, B), CHI)
    assert detail["chi_square_paths"] == 1 and detail["transitions_by_operation"] == {"modified": 1}


def test_lab_events_carrying_supplementary_evidence_are_never_scored_by_the_rules():
    from ciphersentry.controller import _worker_event_fields
    content = _content(_skewed(1), _uniform(1))
    lab = [FileEvent(T0 + i * .1, f"/lab/f{i}.bin", "modified", source="lab", **content) for i in range(3)]
    result = _assess(lab, B)
    assert _rule(result, CHI)["folder_observations"] == 0 and _rule(result, CHI)["chi_square_paths"] == 0
    with pytest.raises(ValueError, match="chi-square"):
        _worker_event_fields(lab[0].to_dict())       # the live worker boundary refuses it outright


# --- repeated operations: related-paths rule ---------------------------------------

def _mixed(paths_per_pattern: int) -> list[FileEvent]:
    """Mixed operations across distinct paths; every operation type stays below six."""
    s, events, t = _Stream(), [], T0
    for i in range(paths_per_pattern):
        events += [s.event(t, "modified", f"/w/a/m{i}.doc"), s.event(t + .1, "deleted", f"/w/a/m{i}.doc"),
                   s.event(t + .2, "moved", f"/w/b/r{i}.doc", source=f"/w/tmp/r{i}"),
                   s.event(t + .3, "deleted", f"/w/b/r{i}.doc"),
                   s.event(t + .4, "moved", f"/w/c/e{i}.doc", source=f"/w/tmp/e{i}"),
                   s.event(t + .5, "modified", f"/w/c/e{i}.doc")]
        t += 1.0
    return events


@pytest.mark.parametrize("per_pattern,expected_paths,baseline_fraction,rule_fraction", [(1, 3, 0, .5), (2, 6, .5, 1.0)])
def test_related_paths_lift_the_operations_indicator_in_a_mixed_scenario(per_pattern, expected_paths,
                                                                         baseline_fraction, rule_fraction):
    events = _mixed(per_pattern)
    baseline, with_rule = _assess(events, A), _assess(events, ONLY_REL)
    detail = _rule(with_rule, REL)
    assert detail["related_paths"] == expected_paths
    assert detail["patterns"] == {"modified then deleted": per_pattern, "moved then deleted": per_pattern,
                                  "moved then modified": per_pattern}
    assert detail["original_fraction"] == baseline_fraction and detail["applied_fraction"] == rule_fraction
    assert _points(baseline, "Repeated operations") == round(25 * baseline_fraction)
    assert _points(with_rule, "Repeated operations") == round(25 * rule_fraction)    # max, never the sum
    assert _points(_assess(events, C), "Repeated operations") == round(30 * rule_fraction)


def test_a_target_path_is_counted_once_and_repeated_activity_on_one_path_adds_nothing():
    s = _Stream()
    events = [s.event(T0 + i * .3, "modified", "/w/draft.txt") for i in range(20)]   # autosave
    with_rule = _assess(events, ONLY_REL)
    assert _rule(with_rule, REL)["related_paths"] == 1 and _rule(with_rule, REL)["duplicate_targets"] == 18
    assert _points(with_rule, "Repeated operations") == _points(_assess(events, A), "Repeated operations") == 25


def test_unrelated_operations_close_together_do_not_qualify():
    s = _Stream()
    events = [s.event(T0 + i * .05, op, f"/w/u{i}.txt") for i, op in enumerate(
        ["modified", "deleted", "created", "modified", "deleted", "created", "modified", "deleted"])]
    detail = _rule(_assess(events, ONLY_REL), REL)
    assert detail["related_paths"] == 0
    assert detail["excluded"] == {"history not-observed": 6}         # creations are never candidates


def test_temporary_file_saves_and_renames_are_handled_conservatively():
    s = _Stream()
    events = []
    for i in range(3):   # editor save: write a temporary file, then move it over the observed original
        t = T0 + i
        events += [s.event(t, "created", f"/w/~tmp{i}"), s.event(t + .1, "modified", f"/w/~tmp{i}"),
                   s.event(t + .2, "moved", f"/w/doc{i}.txt", source=f"/w/~tmp{i}", cached=(4.2, 3000))]
    events += [s.event(T0 + 5, "modified", "/w/x.txt"),                        # rewrite then rename to a new name
               s.event(T0 + 5.1, "moved", "/w/x.txt.locked", source="/w/x.txt")]
    baseline, with_rule = _assess(events, A), _assess(events, ONLY_REL)
    detail = _rule(with_rule, REL)
    assert detail["related_paths"] == 3 and detail["patterns"] == {"modified then moved": 3}
    assert detail["excluded"]["earlier operation was created"] == 3
    assert detail["excluded"]["move destination not previously observed"] == 1
    # Bulk saves are already counted by the original rule; the related-path rule adds nothing here.
    assert _points(with_rule, "Repeated operations") == _points(baseline, "Repeated operations")


def test_missing_expired_out_of_order_and_uncorroborated_history_give_no_credit():
    s = _Stream()
    s.tracker.observe("modified", "/w/hidden.txt", T0 + 13.5)       # seen by the monitor, not in this engine group
    events = [
        s.event(T0, "modified", "/w/old.txt"), s.event(T0 + 12, "modified", "/w/old.txt"),        # expired
        s.event(T0 + 15, "modified", "/w/late.txt"), s.event(T0 + 13, "modified", "/w/late.txt"),  # out of order
        s.event(T0 + 14, "modified", "/w/hidden.txt"),                                            # uncorroborated
        s.event(T0 + 14.5, "modified", "/w/clock.txt"),
        s.event(T0 + 14.6, "modified", "/w/clock.txt", observed_at=T0 + 20),                     # other clock
        FileEvent(T0 + 14.7, "/w/plain.txt", "modified", source="folder", observed_at=T0 + 14.7),  # no evidence
    ]
    excluded = _rule(_assess(events, ONLY_REL), REL)["excluded"]
    assert _rule(_assess(events, ONLY_REL), REL)["related_paths"] == 0
    assert excluded["history expired"] == 1 and excluded["history out-of-order"] == 1
    assert excluded["earlier change not corroborated in this window"] == 1
    assert excluded["timestamp differs from the correlation clock"] == 1
    assert excluded["no operation-correlation evidence"] == 1


def test_an_observation_never_corroborates_itself():
    s = _Stream()
    s.tracker.observe("modified", "/w/same.txt", T0)        # an earlier observation at the same instant, not ingested
    event = s.event(T0, "modified", "/w/same.txt")           # history: last modified, age 0
    assert event.operation_correlation.history.last_age_seconds == 0
    detail = _rule(_assess([event], ONLY_REL), REL)
    assert detail["related_paths"] == 0 and detail["excluded"] == {"earlier change not corroborated in this window": 1}


def test_history_outside_a_shorter_engine_window_is_not_current_activity():
    s = _Stream(window=10.0)
    events = [s.event(T0, "modified", "/w/p.txt"), s.event(T0 + 5, "modified", "/w/p.txt")]
    short = RiskConfig(rules_version=RULES_EXPERIMENTAL, experimental_rules=(REL,), window_seconds=2.0)
    detail = _rule(_assess(events, short), REL)
    # the first observation has left the 2 s window; the second's history is 5 s old
    assert detail["related_paths"] == 0 and detail["excluded"] == {"earlier change outside the window": 1}


def test_missing_correlation_evidence_keeps_the_original_contribution_and_is_visible():
    events = [FileEvent(T0 + i * .1, f"/w/f{i % 2}.txt", "modified", source="folder", observed_at=T0 + i * .1)
              for i in range(6)]
    baseline, with_rule = _assess(events, A), _assess(events, B)
    assert _points(with_rule, "Repeated operations") == _points(baseline, "Repeated operations") == 25
    assert any("operation-correlation evidence" in m for m in with_rule.missing_evidence)


def test_windows_paths_use_the_existing_lexical_identity():
    s = _Stream()
    events = [s.event(T0, "modified", "C:\\W\\Report.DOCX"), s.event(T0 + .1, "modified", "c:\\w\\report.docx")]
    # the tracker keys exact strings, so the second observation has no history: no credit is guessed
    detail = _rule(_assess(events, ONLY_REL), REL)
    assert detail["related_paths"] == 0 and detail["excluded"] == {"history not-observed": 2}
    s2 = _Stream()
    same = [s2.event(T0, "modified", "C:\\W\\Report.DOCX"), s2.event(T0 + .1, "modified", "C:\\W\\Report.DOCX"),
            s2.event(T0 + .2, "deleted", "C:\\W\\Report.DOCX")]
    assert _rule(_assess(same, ONLY_REL), REL)["related_paths"] == 1


# --- independence, equivalence and policy C ----------------------------------------

def _strip(event: FileEvent) -> FileEvent:
    data = event.to_dict()
    for name in ("chi_square", "operation_correlation"):
        data.pop(name, None)
    return FileEvent(**data)


def _comparable(assessment) -> dict:
    data = assessment.to_dict()
    data.pop("config")
    return data


def test_evidence_has_no_effect_when_its_rule_is_disabled():
    events = _entropy_mix() + _mixed(2)
    events.sort(key=lambda e: e.timestamp)
    for config in (A, V2):
        assert _comparable(_assess(events, config)) == _comparable(_assess([_strip(e) for e in events], A))
    only_chi, only_rel, baseline = _assess(events, ONLY_CHI), _assess(events, ONLY_REL), _assess(events, A)
    assert _points(only_chi, "Repeated operations") == _points(baseline, "Repeated operations")
    assert _points(only_rel, "Entropy change") == _points(baseline, "Entropy change")
    assert set(only_chi.features["experimental_rules"]) == {CHI} and set(only_rel.features["experimental_rules"]) == {REL}
    assert "experimental_rules" not in baseline.features


def test_policy_c_can_reach_high_without_entropy_on_benign_bulk_rewrite():
    # A legitimate find-and-replace: 40 low-entropy text files rewritten across 4 folders in 2 s.
    s = _Stream()
    events = [s.event(T0 + i * .05, "modified", f"/w/dept{i % 4}/doc{i}.txt", **_content(_text(i), _text(i + 1)))
              for i in range(40)]
    results = {name: _assess(events, config) for name, config in (("A", A), ("B", B), ("C", C))}
    for result in results.values():
        assert _points(result, "Entropy change") == 0
    assert (results["A"].score, results["A"].level) == (65, "Uncertain")
    assert (results["B"].score, results["B"].level) == (65, "Uncertain")
    assert (results["C"].score, results["C"].level) == (75, "High")       # disclosed limitation of policy C


def test_absent_supplementary_evidence_reproduces_the_m3_pilot_scores_under_policy_b():
    records = [json.loads(Path(p).read_text(encoding="utf-8")) for p in sorted(glob.glob(str(PILOT / "runs" / "*.json")))]
    count = 0
    for record in records:
        engine = RiskEngine(config=B)
        for observed in record["observed_events"]:
            timestamp = 1_000_000.0 + observed["notification_wall_s"]
            assessment = engine.ingest(FileEvent(
                timestamp=timestamp, path=observed["path"], operation=observed["operation"],
                entropy_before=observed["entropy_before"], entropy_after=observed["entropy_after"],
                source="folder", observed_at=timestamp))
            assert (assessment.level, assessment.score) == (observed["level"], observed["score"]), record["run_id"]
            count += 1
    assert count == 1278   # old exports lack the new evidence: this shows no effect, not effectiveness


# --- alert-only enforcement ----------------------------------------------------------

def _lab(index: int) -> FileEvent:
    return FileEvent(T0 + index * .1, f"C:\\Demo\\folder{index % 3}\\file{index}.txt", "modified", pid=321,
                     process_name="CipherSentry lab", entropy_before=3.0, entropy_after=7.9, source="lab",
                     attribution="cooperative_lab",
                     process_context={"pid": 321, "create_time": 900.0, "executable": "C:\\Python\\python.exe",
                                      "parent_pid": 1, "signature_status": "not_checked", "identity_verified": True})


def test_experimental_policies_are_alert_only_even_in_simulation_mode():
    events = [_lab(i) for i in range(8)]
    baseline, experimental = _assess(events, A), _assess(events, B)
    assert (baseline.score, baseline.level, baseline.eligible_for_containment) == (92, "High", True)
    assert (experimental.score, experimental.level) == (92, "High")
    assert experimental.eligible_for_containment is False
    assert "experimental scoring rules" in experimental.response_reason
    kwargs = {"mode": "simulation", "managed_identity_valid": True, "worker_running": True}
    assert evaluate_response(baseline, **kwargs).allowed is True            # baseline behaviour unchanged
    decision = evaluate_response(experimental, **kwargs)
    assert (decision.action, decision.allowed) == ("alert_only", False)
    assert "experimental scoring rules" in decision.reason
    # ESR-1B (owner decision D-2): empty-rule m3b-v2 still *scores* exactly like the
    # baseline, but it is not a registered policy, so it is alert-only. Registration,
    # not scoring equivalence, authorizes a lab process action.
    unregistered = _assess(events, V2)
    assert (unregistered.score, unregistered.level) == (baseline.score, baseline.level)
    assert unregistered.eligible_for_containment is False
    decision = evaluate_response(unregistered, **kwargs)
    assert (decision.action, decision.allowed) == ("alert_only", False)
    assert decision.checks["registered_detection_policy"] is False


# --- no file I/O, persistence and replay --------------------------------------------

def test_rules_perform_no_file_io(monkeypatch):
    events = _entropy_mix() + _mixed(2)
    events.sort(key=lambda e: e.timestamp)
    engine = RiskEngine(config=B)

    def refuse(*args, **kwargs):
        raise AssertionError("file I/O during scoring")
    for target, name in ((builtins, "open"), (os, "open"), (os, "stat"), (os, "lstat"), (os, "scandir")):
        monkeypatch.setattr(target, name, refuse)
    for event in events:
        engine.ingest(event)
    monkeypatch.undo()


def test_experimental_assessments_persist_export_and_replay_identically(tmp_path):
    from ciphersentry.storage import EventStore
    from scripts.ablation import run_ablation
    events = sorted(_entropy_mix() + _mixed(2), key=lambda e: e.timestamp)
    engine = RiskEngine(config=B)
    store = EventStore(tmp_path / "evidence.sqlite3")
    try:
        assessments = []
        for event in events:
            assessment = engine.ingest(event)
            json.dumps(assessment.to_dict(), allow_nan=False)            # features are plain JSON
            store.record_event(event, assessment)
            assessments.append(assessment)
        store.export_json(tmp_path / "export.json")
        store.export_csv(tmp_path / "export.csv")
    finally:
        store.close()
    exported = json.loads((tmp_path / "export.json").read_text(encoding="utf-8"))["events"]
    assert all(row["assessment"]["config"] == B.to_dict() for row in exported)
    assert any("experimental_rules" in row["assessment"]["features"] for row in exported)
    (tmp_path / "b.json").write_text(json.dumps(B.to_dict()), encoding="utf-8")
    report = run_ablation(tmp_path / "export.json", tmp_path / "report.json", tmp_path / "b.json")
    assert report["variants"]["baseline"]["peak_score"] == max(a.score for a in assessments)
    (tmp_path / "a.json").write_text(json.dumps(A.to_dict()), encoding="utf-8")
    paired = run_ablation(tmp_path / "export.json", tmp_path / "report_a.json", tmp_path / "a.json")
    assert paired["variants"]["baseline"]["peak_score"] == max(_assess(events[:i + 1], A).score
                                                               for i in range(len(events)))


# --- monitor-produced evidence and controller collection ------------------------------

class _ChiMonitor(FolderMonitor):
    COLLECT_CHI_SQUARE = True


def _run(monitor: FolderMonitor, items: list[tuple], expected: int) -> list[FileEvent]:
    events = []
    monitor.callback = events.append
    monitor._stop.clear()
    for operation, path, at in items:
        monitor._pending.put_nowait((operation, str(path), "", at))
    consumer = threading.Thread(target=monitor._consume)
    consumer.start()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and (len(events) < expected or monitor._pending.qsize()):
        time.sleep(0.01)
    time.sleep(0.05)
    monitor._stop.set()
    consumer.join(timeout=2)
    return events


def test_monitor_produced_evidence_drives_the_chi_square_rule(tmp_path):
    root = tmp_path / "watched"
    root.mkdir()
    for i in range(3):
        (root / f"f{i}.bin").write_bytes(_skewed(50 + i))
    monitor = _ChiMonitor(root, lambda event: None)
    monitor._build_baseline()
    for i in range(3):
        (root / f"f{i}.bin").write_bytes(_uniform(60 + i))
    at = time.time() - 1
    events = _run(monitor, [("modified", root / f"f{i}.bin", at + i * .1) for i in range(3)], 3)
    assert len(events) == 3 and all(e.chi_square.comparison == "rejected-to-not-rejected" for e in events)
    baseline, experimental = _assess(events, A), _assess(events, B)
    assert baseline.features["entropy_rise_files"] == 0 and _points(baseline, "Entropy change") == 0
    detail = _rule(experimental, CHI)
    assert (detail["chi_square_only"], detail["qualifying_paths"]) == (3, 3)
    assert _points(experimental, "Entropy change") == 35


@pytest.fixture()
def qt_app():
    from PySide6.QtWidgets import QApplication
    return QApplication.instance() or QApplication([])


def _controller(tmp_path, risk_config: dict | None, made: list):
    from ciphersentry.controller import Controller
    data = tmp_path / "data"
    data.mkdir()
    if risk_config is not None:
        (data / "settings.json").write_text(json.dumps(
            {"schema_version": 2, "response_mode": "alert_only", "risk_config": risk_config}), encoding="utf-8")

    class Idle(FolderMonitor):
        def start(self):
            self._running = True   # no observer or worker: only the collection switches are inspected
            made.append(self)

    controller = Controller(data, monitor_factory=lambda *args: Idle(*args))
    watched = tmp_path / "watched"
    watched.mkdir()
    controller.choose_folder(watched)
    return controller


def _start(controller, qt_app, made):
    controller.start_monitor()
    deadline = time.monotonic() + 5
    while (not made or not controller.monitoring) and time.monotonic() < deadline:
        qt_app.processEvents()
        time.sleep(0.01)
    assert controller.monitoring


def test_default_policy_leaves_chi_square_collection_off(tmp_path, qt_app):
    made = []
    controller = _controller(tmp_path, None, made)
    try:
        _start(controller, qt_app, made)
        assert made[0].COLLECT_CHI_SQUARE is False and FolderMonitor.COLLECT_CHI_SQUARE is False
        assert not any(a["action"] == "experimental_evidence_collection" for a in controller.store.recent_actions())
    finally:
        controller.close()


def test_selecting_the_chi_square_rule_collects_its_evidence_for_that_session_only(tmp_path, qt_app):
    made = []
    controller = _controller(tmp_path, w.STEP3B_POLICY_B, made)
    try:
        _start(controller, qt_app, made)
        assert made[0].COLLECT_CHI_SQUARE is True and made[0].COLLECT_OPERATION_CORRELATION is True
        assert FolderMonitor.COLLECT_CHI_SQUARE is False and type(made[0]).COLLECT_CHI_SQUARE is False
        audit = [a for a in controller.store.recent_actions() if a["action"] == "experimental_evidence_collection"]
        assert len(audit) == 1 and CHI in audit[0]["detail"]
        assert controller.settings["response_mode"] == "alert_only"
    finally:
        controller.close()


def test_selecting_the_rule_mid_session_requires_a_controlled_restart(tmp_path, qt_app):
    made = []
    controller = _controller(tmp_path, None, made)
    try:
        _start(controller, qt_app, made)
        with pytest.raises(ValueError, match="Stop monitoring"):
            controller.save_settings(75, False, risk_config=dict(w.STEP3B_POLICY_B))
        assert controller.engine.config == A and controller.settings["risk_config"] == A.to_dict()
        assert not (tmp_path / "data" / "settings.json").exists()
        with pytest.raises(ValueError, match="chi-square"):
            controller.save_settings(75, False, risk_config=dict(w.STEP3B_POLICY_C))
        controller.save_settings(75, False, risk_config=dict(ONLY_REL.to_dict()))  # correlation is already collected
        assert controller.engine.config == ONLY_REL
        controller.stop_monitor()
        controller.save_settings(75, False, risk_config=dict(w.STEP3B_POLICY_B))
        assert controller.engine.config == B
        _start(controller, qt_app, made)
        assert made[-1].COLLECT_CHI_SQUARE is True
    finally:
        controller.close()
