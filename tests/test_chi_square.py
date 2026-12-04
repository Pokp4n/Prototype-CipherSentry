"""M3B Step 3A: Pearson chi-square evidence (chi-square-v1) and the worker-evidence provenance boundary.

Evidence only: nothing here may change a score, an alert, a response or containment eligibility.
Reference values were computed with mpmath (60 significant digits); see
docs/CHI_SQUARE_EVIDENCE.md and the Step 3A evidence package for the full SciPy/mpmath comparison.
"""
from __future__ import annotations

import csv
import glob
import json
import math
import os
import random
import threading
import time
import tracemalloc
from dataclasses import asdict, replace
from pathlib import Path, PurePath
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

from ciphersentry import chi_square as cs
from ciphersentry.block_entropy import BlockEvidence, measure_sample, measure_sample_with_counts
from ciphersentry.chi_square import ChiSquareEvidence, ChiSquareSide
from ciphersentry.controller import _worker_event_fields
from ciphersentry.engine import FileEvent, RiskConfig, RiskEngine, RULES_EXPERIMENTAL, shannon_entropy
from ciphersentry.monitor import FolderMonitor
from ciphersentry.response import evaluate_response
from ciphersentry.storage import EventStore
from scripts import ablation
from scripts.eval_workloads import evaluation_policy, policy_sha256

REPO = Path(__file__).resolve().parent.parent
PILOT = REPO / "docs" / "validation" / "evaluation-pilot-windows-20261118"
M3_POLICY_SHA256 = "dce51df451e15491ee075618bfe0c09c9268f8f8343686ce9102477f85d6bc97"
CRITICAL_0_01 = 310.45738821990585   # scipy.stats.chi2.isf(0.01, 255)

# (statistic, exact upper-tail p, exact log10 p) from mpmath at 60 digits.
REFERENCE = [
    (100.0, 0.99999999999999999996, -1.6684498517133312712e-20),
    (254.0, 0.50590535096393668761, -0.29593072703179515507),
    (255.0, 0.48822252177040634337, -0.31138219039403417483),
    (300.0, 0.027727522053904829889, -1.5570889406060934176),
    (CRITICAL_0_01, 0.0099999999999999854957, -2.0000000000000006299),
    (320.0, 0.003534328375272905354, -2.4516931025531443618),
    (400.0, 1.660002524412451766e-8, -7.7798912515156290979),
    (1000.0, 9.3784773436583980501e-89, -88.027867666410458729),
    (100000.0, 0.0, -21332.729910288166893),                 # p below the double range
    (255 * 1280.0, 0.0, -70429.876631126250146),
    (255 * 65536.0, 0.0, -3628231.9985311048917),
]


class _ChiMonitor(FolderMonitor):
    COLLECT_CHI_SQUARE = True


class _NoChiMonitor(FolderMonitor):
    COLLECT_CHI_SQUARE = False


class _ChiNoBlocksMonitor(FolderMonitor):
    COLLECT_CHI_SQUARE = True
    COLLECT_BLOCK_ENTROPY = False


def _run(monitor: FolderMonitor, items: list[tuple], expected: int) -> list[FileEvent]:
    """Run the monitor's consumer on notifications with explicit times: (operation, path, observed_at[, dest])."""
    events = []
    monitor.callback = events.append
    monitor._stop.clear()
    for operation, path, at, *rest in items:
        monitor._pending.put_nowait((operation, str(path), str(rest[0]) if rest else "", at))
    consumer = threading.Thread(target=monitor._consume)
    consumer.start()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and (len(events) < expected or monitor._pending.qsize()):
        time.sleep(0.01)
    time.sleep(0.05)
    monitor._stop.set()
    consumer.join(timeout=2)
    return events


def _one(monitor, operation, path, at, destination=None) -> FileEvent:
    item = (operation, path, at, destination) if destination is not None else (operation, path, at)
    events = _run(monitor, [item], 1)
    assert len(events) == 1
    return events[0]


def _monitor(root: Path, cls=_ChiMonitor) -> FolderMonitor:
    monitor = cls(root, lambda event: None)
    monitor._build_baseline()
    return monitor


def _text(seed: int, size: int = 3000) -> bytes:
    words = [b"alpha ", b"report ", b"ledger ", b"quarter ", b"summary ", b"draft "]
    return b"".join(words[(seed + i * 7) % len(words)] for i in range(size // 6 + 1))[:size]


def _noise(size: int, seed: int) -> bytes:
    return random.Random(seed).randbytes(size)


def _side(data: bytes, file_size: int | None = None) -> ChiSquareSide:
    return cs.measure_sample(data, len(data) if file_size is None else file_size)


# --- statistic and probability (C1, C2) -----------------------------------------

def test_counts_cover_all_256_values_and_statistic_matches_the_definition():
    data = b"\x00\x00\x01" * 500 + b"\xff"
    counts = cs.byte_counts(data)
    assert len(counts) == 256 and sum(counts) == len(data)
    assert counts[0] == 1000 and counts[1] == 500 and counts[255] == 1 and counts.count(0) == 253
    expected = len(data) / 256
    direct = sum((observed - expected) ** 2 / expected for observed in counts)   # zero categories included
    assert math.isclose(cs.statistic(counts), direct, rel_tol=1e-12)
    assert cs.DEGREES_OF_FREEDOM == 255 and cs.CATEGORIES == 256 and cs.MIN_SAMPLE_BYTES == 1280
    assert cs.P_THRESHOLD == 0.01
    with pytest.raises(ValueError):
        cs.statistic([0] * 256)          # empty sample
    with pytest.raises(ValueError):
        cs.statistic([1] * 255)          # wrong number of categories
    with pytest.raises(ValueError):
        cs.statistic([1.0] * 256)        # counts must be integers


@pytest.mark.parametrize("statistic, exact_p, exact_log10", REFERENCE)
def test_upper_tail_agrees_with_high_precision_reference(statistic, exact_p, exact_log10):
    p, log10_p = cs.upper_tail(statistic)
    assert math.isfinite(log10_p)
    assert abs(log10_p - exact_log10) <= 1e-12 * max(1.0, abs(exact_log10))
    if exact_p > 1e-300:
        assert math.isclose(p, exact_p, rel_tol=1e-12)
    else:
        assert p == 0.0                   # underflow is reported as 0.0 with a finite log10_p


def test_upper_tail_not_lower_tail_and_boundary_is_strict():
    assert cs.upper_tail(0.0) == (1.0, 0.0)
    assert cs.upper_tail(100.0)[0] > 0.999999    # small statistic: upper tail near 1, not near 0
    assert cs.uniformity(0.01) == cs.REJECTED     # p == 0.01 does not meet p > 0.01
    assert cs.uniformity(math.nextafter(0.01, 1.0)) == cs.NOT_REJECTED
    assert cs.uniformity(math.nextafter(0.01, 0.0)) == cs.REJECTED
    # The exact p at the SciPy critical value is just below 0.01 (mpmath), so it is rejected.
    assert cs.uniformity(cs.upper_tail(CRITICAL_0_01)[0]) == cs.REJECTED
    assert cs.uniformity(cs.upper_tail(CRITICAL_0_01 - 1e-6)[0]) == cs.NOT_REJECTED
    assert cs.uniformity(cs.upper_tail(CRITICAL_0_01 + 1e-6)[0]) == cs.REJECTED
    for bad in (-1.0, math.inf, math.nan, True, "1"):
        with pytest.raises(ValueError):
            cs.log_upper_tail(bad)


def test_probability_is_monotone_stable_and_deterministic():
    grid = [x / 4 for x in range(0, 4000)] + [10.0 ** e for e in range(3, 8)] + [255 * 65536.0]
    logs = [cs.log_upper_tail(x) for x in grid]
    assert all(math.isfinite(v) and v <= 0 for v in logs)
    assert all(a >= b for a, b in zip(logs, logs[1:]))           # nonincreasing in the statistic
    assert [cs.log_upper_tail(x) for x in grid] == logs           # bit-identical on repetition
    # Both numerical branches meet continuously at a + 1 = 128.5 (statistic 257).
    assert abs(cs.log_upper_tail(math.nextafter(257.0, 0)) - cs.log_upper_tail(257.0)) < 1e-12


def test_minimum_sample_eligibility_and_input_validation():
    assert _side(b"").status == cs.BELOW_MINIMUM and _side(b"").statistic is None
    short = _side(_noise(1279, 1))
    assert (short.status, short.statistic, short.p_value, short.log10_p_value, short.uniformity) == (
        cs.BELOW_MINIMUM, None, None, None, None)
    eligible = _side(_noise(1280, 1))
    assert eligible.status == cs.MEASURED and eligible.uniformity in cs.UNIFORMITY
    with pytest.raises(ValueError):
        cs.measure_sample("text", 4)
    with pytest.raises(ValueError):
        cs.measure_sample(b"x" * (64 * 1024 + 1), 70000)
    with pytest.raises(ValueError):
        cs.measure_counts([0] * 255, 10)


def test_random_structured_and_extreme_samples():
    random_like = _side(_noise(65536, 7))
    assert random_like.uniformity == cs.NOT_REJECTED and random_like.p_value > 0.01
    text = _side(_text(3, 65536))
    assert text.uniformity == cs.REJECTED and text.p_value == 0.0 and text.log10_p_value < -1000
    uniform = _side(bytes(range(256)) * 256)
    assert (uniform.statistic, uniform.p_value, uniform.log10_p_value, uniform.uniformity) == (
        0.0, 1.0, 0.0, cs.NOT_REJECTED)
    single = _side(b"\x00" * 65536)
    assert single.statistic == 255 * 65536 and single.p_value == 0.0 and math.isfinite(single.log10_p_value)
    assert single.status == cs.MEASURED          # an underflowed probability is a measurement, not a gap
    assert _side(_noise(4096, 1)) == _side(_noise(4096, 1))   # deterministic


# --- evidence representation and strict validation (C4, E) -----------------------

def _evidence(before: bytes | None, after: bytes | None, operation="modified", **kwargs) -> ChiSquareEvidence:
    return cs.chi_square_evidence(_side(before) if before is not None else None,
                                  _side(after) if after is not None else None, operation, **kwargs)


def test_comparison_is_computed_for_every_transition_and_gap():
    random_bytes, text = _noise(4096, 2), _text(1, 4096)
    assert _evidence(text, random_bytes).comparison == "rejected-to-not-rejected"
    assert _evidence(text, text).comparison == "rejected-to-rejected"
    assert _evidence(random_bytes, random_bytes).comparison == "not-rejected-to-not-rejected"
    assert _evidence(random_bytes, text).comparison == "not-rejected-to-rejected"
    assert _evidence(None, text).comparison == cs.NOT_COMPARABLE_MISSING
    assert _evidence(text, None, "deleted").after_missing == "deleted"
    assert _evidence(text, None).after_missing == "unreadable"
    assert _evidence(b"x" * 100, text).comparison == cs.NOT_COMPARABLE_BELOW_MINIMUM
    assert _evidence(text, random_bytes).sample_lengths_equal is True
    assert _evidence(text, _noise(5000, 2)).sample_lengths_equal is False
    assert _evidence(None, text).sample_lengths_equal is None
    gap = _evidence(None, None, before_unmeasured="deferred_under_load", after_unmeasured="not_collected")
    assert (gap.before_missing, gap.after_missing) == ("deferred_under_load", "not_collected")
    for evidence in (_evidence(text, random_bytes), _evidence(None, None, "deleted")):
        assert ChiSquareEvidence.from_dict(json.loads(json.dumps(evidence.to_dict()))) == evidence


def test_serialized_fields_and_no_raw_content():
    evidence = _evidence(_text(1, 70000)[:65536], _noise(65536, 3))
    data = evidence.to_dict()
    assert list(data) == ["format", "collector", "degrees_of_freedom", "minimum_sample_bytes", "p_threshold",
                          "before", "before_missing", "after", "after_missing", "comparison", "sample_lengths_equal"]
    assert (data["format"], data["collector"], data["degrees_of_freedom"]) == ("chi-square-v1", "folder-monitor", 255)
    assert list(data["after"]) == ["status", "sample_bytes", "file_size", "short_read", "statistic", "p_value",
                                   "log10_p_value", "uniformity"]
    # Only scalars: no byte histogram and no sampled content.
    assert all(not isinstance(v, (list, dict, bytes)) for v in data["after"].values())
    side = cs.measure_sample(_noise(65536, 3), 5_000_000)
    assert side.file_size == 5_000_000 and side.sample_bytes == 65536 and side.short_read is False
    assert cs.measure_sample(_noise(2000, 3), 9000).short_read is True   # fewer bytes than the observed size


def _tamper(data: dict, path: tuple, value) -> dict:
    copy = json.loads(json.dumps(data))
    target = copy
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return copy


def test_strict_loading_rejects_inconsistent_or_malformed_evidence():
    good = _evidence(_text(1, 4096), _noise(4096, 4)).to_dict()
    statistic = good["after"]["statistic"]
    bad_values = [
        (("format",), "chi-square-v2"), (("collector",), "lab-worker"), (("degrees_of_freedom",), 254),
        (("minimum_sample_bytes",), 1000), (("p_threshold",), 0.05), (("p_threshold",), 1),
        (("comparison",), "rejected-to-rejected"), (("sample_lengths_equal",), False),
        (("sample_lengths_equal",), None), (("before_missing",), "not_in_baseline"),
        (("after", "statistic"), math.nextafter(statistic, math.inf)),     # not achievable for 4,096 bytes
        (("after", "statistic"), -1.0), (("after", "statistic"), None), (("after", "statistic"), True),
        (("after", "p_value"), 0.5), (("after", "p_value"), good["after"]["p_value"] * (1 + 1e-6)),
        (("after", "log10_p_value"), good["after"]["log10_p_value"] + 1e-6), (("after", "log10_p_value"), 0.5),
        (("after", "uniformity"), "uniformity-rejected"), (("after", "status"), "below-minimum-sample"),
        (("after", "short_read"), True), (("after", "short_read"), 0), (("after", "sample_bytes"), 4095),
        (("after", "sample_bytes"), 70000), (("after", "file_size"), -1), (("after", "file_size"), 2**63),
        (("after", "extra"), 1), (("extra",), 1),
    ]
    for path, value in bad_values:
        with pytest.raises(ValueError):
            ChiSquareEvidence.from_dict(_tamper(good, path, value))
    for missing in ("comparison", "p_threshold"):
        with pytest.raises(ValueError):
            ChiSquareEvidence.from_dict({k: v for k, v in good.items() if k != missing})
    short = _evidence(b"x" * 100, b"y" * 100).to_dict()
    with pytest.raises(ValueError):   # a below-minimum sample cannot carry a statistic
        ChiSquareEvidence.from_dict(_tamper(short, ("after", "statistic"), 0.0))
    with pytest.raises(ValueError):
        ChiSquareEvidence.from_dict(_tamper(good, ("after",), None))     # a side needs a reason when null
    with pytest.raises(ValueError):
        FileEvent(1.0, "a.txt", "modified", chi_square="chi-square-v1")
    with pytest.raises(ValueError):
        FileEvent(1.0, "a.txt", "modified", chi_square=_tamper(good, ("format",), "x"))
    assert FileEvent(1.0, "a.txt", "modified", chi_square=good).chi_square.to_dict() == good
    with pytest.raises(AttributeError):
        _side(_noise(2000, 1)).p_value = 0.5   # immutable


def test_imported_values_tolerate_last_bit_platform_differences_only():
    good = _evidence(_text(1, 4096), _noise(4096, 4)).to_dict()
    p, log10_p = good["after"]["p_value"], good["after"]["log10_p_value"]
    nudged = _tamper(_tamper(good, ("after", "p_value"), math.nextafter(p, 1.0)),
                     ("after", "log10_p_value"), math.nextafter(log10_p, 0.0))
    assert ChiSquareEvidence.from_dict(nudged).after.uniformity == cs.uniformity(math.nextafter(p, 1.0))


# --- block pass byte counts reused without changing block or Shannon results ------

def test_block_pass_counts_are_reused_and_results_are_unchanged():
    for data in (_noise(65536, 9), _text(2, 50000), b"", b"\x01" * 4097):
        whole, blocks, counts = measure_sample_with_counts(data, len(data))
        assert (whole, blocks) == measure_sample(data, len(data))
        assert whole == shannon_entropy(data)               # bit-identical Shannon value
        assert counts == cs.byte_counts(data)


# --- monitor integration (C3, C5) --------------------------------------------------

def test_collection_is_off_by_default_and_absent_when_off(tmp_path):
    assert FolderMonitor.COLLECT_CHI_SQUARE is False
    root = tmp_path.resolve()
    path = root / "a.txt"
    path.write_bytes(_text(1))
    monitor = _monitor(root, FolderMonitor)
    path.write_bytes(_noise(3000, 1))
    event = _one(monitor, "modified", path, time.time() - 1)
    assert event.chi_square is None and "chi_square" not in event.to_dict()
    assert monitor._baseline[str(path)].chi is None and monitor._baseline[str(path)].chi_missing == "not_collected"
    with mock.patch("ciphersentry.monitor.measure_counts") as measure, \
            mock.patch("ciphersentry.monitor.byte_counts") as count:
        path.write_bytes(_noise(3100, 2))
        _one(monitor, "modified", path, time.time() - 1)
    assert not measure.called and not count.called      # no chi-square computation when off


@pytest.mark.parametrize("cls", [_ChiMonitor, _ChiNoBlocksMonitor], ids=["blocks-on", "blocks-off"])
def test_enabled_evidence_measures_the_existing_sample_and_keeps_shannon(tmp_path, cls):
    root = tmp_path.resolve()
    path = root / "doc.docx"
    original, replacement = _text(5, 90000), _noise(90000, 5)
    path.write_bytes(original)
    off_root = root / "off"
    off_root.mkdir()
    (off_root / "doc.docx").write_bytes(original)
    on = _monitor(root, cls)
    off = _monitor(off_root, type("Off", (cls,), {"COLLECT_CHI_SQUARE": False}))   # same block setting
    t = time.time() - 1
    path.write_bytes(replacement)
    (off_root / "doc.docx").write_bytes(replacement)
    with_chi = _one(on, "modified", path, t)
    without = _one(off, "modified", off_root / "doc.docx", t)
    evidence = with_chi.chi_square
    assert evidence.before == cs.measure_sample(original[:65536], 90000)   # first 64 KiB only
    assert evidence.after == cs.measure_sample(replacement[:65536], 90000)
    assert evidence.comparison == "rejected-to-not-rejected" and evidence.sample_lengths_equal is True
    assert evidence.after.sample_bytes == 65536 and evidence.after.file_size == 90000
    assert (with_chi.entropy_before, with_chi.entropy_after) == (without.entropy_before, without.entropy_after)
    assert with_chi.file_header == without.file_header and with_chi.block_entropy == without.block_entropy
    assert with_chi.operation_correlation.to_dict()["relationship"] == without.operation_correlation.to_dict()["relationship"]


def test_missing_reasons_on_the_monitor_path(tmp_path):
    root = tmp_path.resolve()
    kept, gone, tiny = root / "kept.txt", root / "gone.txt", root / "tiny.txt"
    kept.write_bytes(_text(1, 4000))
    gone.write_bytes(_text(2, 4000))
    tiny.write_bytes(b"short")
    monitor = _monitor(root, _NoChiMonitor)      # baseline taken with collection off
    monitor.COLLECT_CHI_SQUARE = True            # then switched on for this monitor
    t = time.time() - 1
    kept.write_bytes(_noise(4000, 1))
    switched = _one(monitor, "modified", kept, t)
    assert switched.chi_square.before_missing == "not_collected" and switched.chi_square.after is not None
    new = root / "new.bin"
    new.write_bytes(_noise(5000, 2))
    created = _one(monitor, "created", new, t + 0.1)
    assert created.chi_square.before_missing == "not_in_baseline"
    gone.unlink()
    deleted = _one(monitor, "deleted", gone, t + 0.2)
    assert deleted.chi_square.after_missing == "deleted" and deleted.chi_square.before_missing == "not_collected"
    tiny.write_bytes(b"still short")
    short = _one(monitor, "modified", tiny, t + 0.3)
    assert short.chi_square.after.status == cs.BELOW_MINIMUM
    assert short.chi_square.comparison == cs.NOT_COMPARABLE_MISSING      # before was not collected
    tiny.write_bytes(b"short again")
    again = _one(monitor, "modified", tiny, t + 0.4)
    assert again.chi_square.comparison == cs.NOT_COMPARABLE_BELOW_MINIMUM


def test_backlogged_samples_defer_chi_square_and_keep_shannon(tmp_path):
    root = tmp_path.resolve()
    path = root / "a.txt"
    path.write_bytes(_text(1, 5000))
    monitor = _monitor(root)
    path.write_bytes(_noise(5000, 3))
    late = _one(monitor, "modified", path, time.time() - FolderMonitor.BLOCK_DEFER_AGE_SECONDS - 1)
    assert late.chi_square.after is None and late.chi_square.after_missing == "deferred_under_load"
    assert late.block_entropy.after_missing == "deferred_under_load"
    assert late.entropy_after == shannon_entropy(_noise(5000, 3))
    assert monitor.chi_square_deferred_count == 1
    path.write_bytes(_noise(5100, 4))
    fresh = _one(monitor, "modified", path, time.time() - 0.5)
    assert fresh.chi_square.before_missing == "deferred_under_load" and fresh.chi_square.after is not None
    assert monitor.chi_square_deferred_count == 2
    monitor._chi_deferred, monitor._baseline_warning_sent = 5, True
    monitor.start()          # session state is reset on start
    try:
        assert monitor.chi_square_deferred_count == 0
        assert monitor._baseline[str(path)].chi == cs.measure_sample(_noise(5100, 4), 5100)
    finally:
        monitor.stop()


def test_move_before_side_is_the_source_never_the_cached_destination(tmp_path):
    root = tmp_path.resolve()
    target, temporary = root / "report.docx", root / "~tmp.docx"
    target.write_bytes(_noise(6000, 1))       # destination already random-like
    temporary.write_bytes(_text(1, 6000))     # source is text
    monitor = _monitor(root)
    os.replace(temporary, target)
    moved = _one(monitor, "moved", temporary, time.time() - 1, target)
    assert moved.chi_square.before == cs.measure_sample(_text(1, 6000), 6000)      # source sample
    assert moved.chi_square.after == cs.measure_sample(_text(1, 6000), 6000)
    assert moved.chi_square.comparison == "rejected-to-rejected"
    assert moved.operation_correlation.destination.cached_sample is not None       # Step 2 evidence unchanged


def test_duplicate_suppression_and_emitted_events_are_unchanged(tmp_path):
    results = {}
    for cls in (_NoChiMonitor, _ChiMonitor):
        root = tmp_path / cls.__name__
        root.mkdir()
        root = root.resolve()
        for index in range(3):
            (root / f"f{index}.txt").write_bytes(_text(index, 3000))
        monitor = _monitor(root, cls)
        t = time.time() - 1
        (root / "f1.txt").write_bytes(_noise(3000, 1))
        # Unchanged modify: suppressed. Changed modify: emitted. Created without a recent
        # event: emitted. Repeated unchanged created and modified: suppressed.
        items = [("modified", root / "f0.txt", t), ("modified", root / "f1.txt", t + 0.1),
                 ("created", root / "f2.txt", t + 0.2), ("modified", root / "f1.txt", t + 0.3),
                 ("created", root / "f2.txt", t + 0.4)]
        events = _run(monitor, items, 2)
        results[cls] = [(Path(e.path).name, e.operation, e.entropy_before, e.entropy_after) for e in events]
    assert results[_ChiMonitor] == results[_NoChiMonitor]
    assert [item[:2] for item in results[_ChiMonitor]] == [("f1.txt", "modified"), ("f2.txt", "created")]


def _instrumented(run, root):
    """Record open/read/fstat/lstat/stat calls with lexical root-relative path labels (no filesystem query)."""
    calls = []
    real = {name: getattr(os, name) for name in ("open", "read", "fstat", "lstat", "stat")}
    root = PurePath(root)

    def label(value):
        path = PurePath(os.fspath(value))
        try:
            relative = path.relative_to(root)
        except ValueError:
            return path.name
        return "<root>" if not relative.parts else "<root>/" + relative.as_posix()

    def wrap(name):
        def call(*args, **kwargs):
            if name == "read":
                calls.append(("read", args[1]))
            elif name in {"open", "stat", "lstat"} and not isinstance(args[0], int):
                # A direct os.open is "os.open"; the logical sampling open is recorded below as "open".
                calls.append(("os.open" if name == "open" else name, label(args[0])))
            else:
                calls.append((name,))
            return real[name](*args, **kwargs)
        return call
    with mock.patch.multiple("ciphersentry.monitor.os", **{name: wrap(name) for name in real}), \
            mock.patch.multiple("ciphersentry.monitor", **_logical_open_patches(calls, label)):
        run()
    return calls


def _logical_open_patches(calls, label):
    """Record the monitor's sampling opener (os.open on POSIX, CreateFileW on Windows) as one logical "open",
    and on Windows its handle-based path check as a "final_path" metadata query."""
    import ciphersentry.monitor as monitor_module
    opener = monitor_module._open_sample_descriptor

    def logical_open(path):
        calls.append(("open", label(path)))
        return opener(path)
    patches = {"_open_sample_descriptor": logical_open}
    if hasattr(monitor_module, "_final_path_of_descriptor"):
        final_path = monitor_module._final_path_of_descriptor
        patches["_final_path_of_descriptor"] = lambda descriptor: calls.append(("final_path",)) or final_path(descriptor)
    return patches


@pytest.mark.parametrize("blocks", [True, False], ids=["blocks-on", "blocks-off"])
def test_collection_adds_no_file_opens_reads_or_metadata_queries(tmp_path, blocks):
    traces = {}
    for name, collect in (("off", False), ("on", True)):
        root = tmp_path / name
        root.mkdir()
        root = root.resolve()
        for index in range(4):
            (root / f"d{index}.docx").write_bytes(_text(index, 70000 if index == 0 else 3000))

        class Monitor(FolderMonitor):
            COLLECT_CHI_SQUARE = collect
            COLLECT_BLOCK_ENTROPY = blocks
        monitor = Monitor(root, lambda event: None)
        baseline = _instrumented(monitor._build_baseline, root)
        t = time.time() - 1
        (root / "~t.tmp").write_bytes(_noise(2000, 44))
        os.replace(root / "~t.tmp", root / "d0.docx")
        (root / "d1.docx").write_bytes(_noise(3000, 45))
        (root / "d2.docx").unlink()
        items = [("moved", root / "~t.tmp", t, root / "d0.docx"), ("modified", root / "d1.docx", t + 0.1),
                 ("deleted", root / "d2.docx", t + 0.2)]
        out = []
        events = _instrumented(lambda: out.extend(_run(monitor, items, 3)), root)
        assert len(out) == 3 and all((e.chi_square is not None) == collect for e in out)
        traces[name] = (baseline, events)
    assert traces["on"] == traces["off"]
    assert sum(1 for call in traces["on"][0] if call[0] == "read") == 4


def test_baseline_state_stays_bounded_and_keeps_no_content(tmp_path):
    root = tmp_path.resolve()
    for index in range(300):
        (root / f"f{index:03d}.bin").write_bytes(_noise(2000, index))
    sizes = {}
    for cls in (_NoChiMonitor, _ChiMonitor):
        monitor = cls(root, lambda event: None)
        tracemalloc.start()
        monitor._build_baseline()
        sizes[cls] = tracemalloc.take_snapshot().statistics("filename")
        total = sum(stat.size for stat in sizes[cls])
        tracemalloc.stop()
        sizes[cls] = total
        sample = next(iter(monitor._baseline.values()))
        if cls is _ChiMonitor:
            assert isinstance(sample.chi, ChiSquareSide)
            assert all(not isinstance(getattr(sample.chi, name), (bytes, list, dict)) for name in ChiSquareSide.__slots__)
    per_file = (sizes[_ChiMonitor] - sizes[_NoChiMonitor]) / 300
    assert per_file < 400, per_file      # a few scalars per stored sample; bounded by MAX_BASELINE_FILES


def test_controller_health_reports_chi_square_deferrals(tmp_path):
    from PySide6.QtWidgets import QApplication
    from ciphersentry.controller import Controller
    QApplication.instance() or QApplication([])
    controller = Controller(tmp_path / "data")
    try:
        assert controller.monitor_health["chi_square_deferred"] == 0      # no monitor
        monitor = FolderMonitor(tmp_path.resolve(), lambda event: None)
        monitor._chi_deferred = 3
        controller.monitor = monitor
        assert controller.monitor_health["chi_square_deferred"] == 3
        controller.monitor = type("Double", (), {"baseline_count": 0, "dropped_events": 0, "running": False})()
        assert controller.monitor_health["chi_square_deferred"] == 0      # monitors without the counter
    finally:
        controller.monitor = None
        controller.close()


# --- worker evidence provenance (Phase B) -----------------------------------------

def _valid_block_evidence() -> dict:
    return BlockEvidence(None, measure_sample(_noise(5000, 1), 5000)[1], before_missing="not_in_baseline").to_dict()


def test_worker_boundary_rejects_all_monitor_only_evidence_and_accepts_null_or_absent():
    message = asdict(FileEvent(1.0, "C:\\lab\\a.txt", "modified", pid=4242, source="lab"))
    for name in ("block_entropy", "file_header", "operation_correlation", "chi_square"):
        assert message[name] is None                 # dataclass serialization adds a null field
    assert _worker_event_fields(message) is message
    legacy = {k: v for k, v in message.items()
              if k not in {"block_entropy", "file_header", "operation_correlation", "chi_square"}}
    assert _worker_event_fields(legacy) is legacy    # messages from before the evidence fields existed
    valid = {"block_entropy": _valid_block_evidence(), "chi_square": _evidence(None, _noise(4096, 1)).to_dict()}
    for name, label in (("block_entropy", "block-entropy"), ("chi_square", "chi-square")):
        assert FileEvent(**{**message, name: valid[name]})       # the evidence itself is well formed
        for value in (valid[name], {}, [], "evidence", False, 0):
            with pytest.raises(ValueError, match=label):
                _worker_event_fields({**message, name: value})
    with pytest.raises(ValueError, match="file-header"):
        _worker_event_fields({**message, "file_header": {}})
    with pytest.raises(ValueError, match="operation-correlation"):
        _worker_event_fields({**message, "operation_correlation": {}})


def test_monitor_produced_evidence_still_reaches_the_store(tmp_path):
    from PySide6.QtWidgets import QApplication
    from ciphersentry.controller import Controller
    QApplication.instance() or QApplication([])
    controller = Controller(tmp_path / "data")
    try:
        block = BlockEvidence.from_dict(_valid_block_evidence())
        chi = _evidence(_text(1, 4096), _noise(4096, 2))
        event = FileEvent(time.time(), str(tmp_path / "a.txt"), "modified", entropy_before=4.0, entropy_after=7.9,
                          block_entropy=block, chi_square=chi)
        controller._ingest(event)
        row = controller.store.recent_events()[0]
        assert row["block_entropy"] == block.to_dict() and row["chi_square"] == chi.to_dict()
    finally:
        controller.close()


# --- persistence, exports and replay (E) ------------------------------------------

def test_sqlite_json_csv_exports_and_ablation_replay(tmp_path):
    evidence = _evidence(_text(1, 4096), _noise(4096, 3))
    carried = FileEvent(time.time(), "C:\\w\\report.docx", "modified", entropy_before=4.0, entropy_after=7.9,
                        chi_square=evidence)
    plain = FileEvent(time.time(), "C:\\w\\a.txt", "modified", entropy_before=4.0, entropy_after=4.1)
    store = EventStore(tmp_path / "evidence.sqlite3")
    try:
        for event in (carried, plain):
            store.record_event(event, RiskEngine().ingest(event))
        store.export_json(tmp_path / "export.json")
        store.export_csv(tmp_path / "export.csv")
        recent = {row["path"]: row for row in store.recent_events()}
    finally:
        store.close()
    assert recent[carried.path]["chi_square"] == evidence.to_dict()
    assert "chi_square" not in recent[plain.path]
    rows = json.loads((tmp_path / "export.json").read_text(encoding="utf-8"))["events"]
    by_path = {row["path"]: row for row in rows}
    assert by_path[carried.path]["chi_square"] == evidence.to_dict() and "chi_square" not in by_path[plain.path]
    with (tmp_path / "export.csv").open(newline="", encoding="utf-8") as handle:
        csv_rows = {row["path"]: json.loads(row["event_json"]) for row in csv.DictReader(handle)}
    assert csv_rows[carried.path]["chi_square"] == evidence.to_dict()
    for index, row in enumerate(rows):
        event = ablation._event_from_row(row, index)
        assert event.chi_square == (evidence if row["path"] == carried.path else None)
        assert RiskEngine().ingest(event).to_dict() == RiskEngine().ingest(replace(event, chi_square=None)).to_dict()
    tampered = {**by_path[carried.path], "chi_square": {**evidence.to_dict(), "comparison": "rejected-to-rejected"}}
    with pytest.raises(ValueError):
        ablation._event_from_row(tampered, 0)


def test_older_records_without_the_field_remain_valid():
    legacy = {"timestamp": 1.0, "path": "C:\\w\\a.txt", "operation": "modified", "pid": None,
              "process_name": "Unattributed folder activity", "entropy_before": 4.0, "entropy_after": 4.5,
              "source": "folder", "process_context": None, "attribution": "unavailable", "observed_at": 1.0}
    event = FileEvent(**legacy)
    assert event.chi_square is None and event.to_dict() == legacy
    assert ablation._event_from_row(dict(legacy), 0) == event


# --- frozen scoring, response and fingerprint equivalence ---------------------------

@pytest.mark.parametrize("config", [RiskConfig(), RiskConfig(rules_version=RULES_EXPERIMENTAL)],
                         ids=["m3-v1", "m3b-v2-no-rules"])
def test_m3_pilot_replay_is_identical_with_and_without_chi_square_evidence(config):
    pool = [_evidence(_text(1, 4096), _noise(4096, 1)), _evidence(_noise(4096, 2), _noise(4096, 3)),
            _evidence(None, _text(2, 4096)), _evidence(_text(3, 4096), None, "deleted"),
            _evidence(b"x" * 10, _noise(5000, 4))]
    records = [json.loads(Path(p).read_text(encoding="utf-8")) for p in sorted(glob.glob(str(PILOT / "runs" / "*.json")))]
    count = 0
    for record in records:
        plain_engine, enriched_engine = RiskEngine(config=config), RiskEngine(config=config)
        for index, observed in enumerate(record["observed_events"]):
            timestamp = 1_000_000.0 + observed["notification_wall_s"]
            event = FileEvent(timestamp=timestamp, path=observed["path"], operation=observed["operation"],
                              entropy_before=observed["entropy_before"], entropy_after=observed["entropy_after"],
                              source="folder", observed_at=timestamp)
            plain = plain_engine.ingest(event)
            enriched = enriched_engine.ingest(replace(event, chi_square=pool[count % len(pool)]))
            assert enriched.to_dict() == plain.to_dict()
            assert (plain.level, plain.score) == (observed["level"], observed["score"])
            for mode in ("alert_only", "simulation"):
                assert evaluate_response(enriched, mode=mode).to_dict() == evaluate_response(plain, mode=mode).to_dict()
            if index % 25 == 0:
                assert ([a.to_dict() for a in enriched_engine.latest(timestamp)]
                        == [a.to_dict() for a in plain_engine.latest(timestamp)])
            count += 1
        assert plain_engine.expired_observations == enriched_engine.expired_observations
    assert count == 1278


def test_policy_fingerprint_is_unchanged():
    assert policy_sha256(evaluation_policy("m3-v1")["policy"]) == M3_POLICY_SHA256
    assert policy_sha256(RiskConfig().to_dict()) == M3_POLICY_SHA256
    assert "chi" not in json.dumps(RiskConfig().to_dict())
    assert "chi" not in json.dumps(RiskConfig(rules_version=RULES_EXPERIMENTAL).to_dict())


def test_chi_square_evidence_alone_never_raises_alerts_or_responses(tmp_path):
    from PySide6.QtWidgets import QApplication
    from ciphersentry.controller import Controller
    QApplication.instance() or QApplication([])
    controller = Controller(tmp_path / "data")
    try:
        now = time.time()
        reference = RiskEngine(config=controller.engine.config)
        expected = []
        transition = _evidence(_text(1, 4096), _noise(4096, 1))
        for index in range(30):
            event = FileEvent(now + index * 0.1, f"C:\\w\\r{index}.docx", "modified", chi_square=transition)
            expected.append(reference.ingest(replace(event, chi_square=None)).to_dict())
            controller._ingest(event)
        rows = list(reversed(controller.store.recent_events()))
        assert [(row["score"], row["level"]) for row in rows] == [(e["score"], e["level"]) for e in expected]
        assert controller.settings["response_mode"] == "alert_only"
        assert all(row["response"]["action"] != "suspend_lab" for row in rows)
        assert not [a for a in controller.store.recent_actions() if a["action"].startswith(("worker_", "lab_"))]
    finally:
        controller.close()


# --- live watchdog (observational only) ---------------------------------------------

def test_live_watchdog_modification_carries_valid_evidence(tmp_path):
    root = tmp_path / "live"
    root.mkdir()
    root = root.resolve()
    (root / "doc.txt").write_bytes(_text(50, 4000))
    events, lock = [], threading.Lock()

    def collect(event):
        with lock:
            events.append(event)
    monitor = _ChiMonitor(root, collect)
    monitor.start()
    try:
        time.sleep(0.3)
        (root / "doc.txt").write_bytes(_noise(4000, 51))
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            with lock:
                if any(e.chi_square is not None and e.chi_square.after is not None for e in events):
                    break
            time.sleep(0.05)
    finally:
        monitor.stop()
    with lock:
        carried = [e.chi_square for e in events if e.chi_square is not None and e.chi_square.after is not None]
    # Notification delivery is not guaranteed; when an event arrives its evidence must be valid.
    if carried:
        assert all(ChiSquareEvidence.from_dict(c.to_dict()) == c for c in carried)
        assert carried[-1].after.uniformity == cs.NOT_REJECTED
