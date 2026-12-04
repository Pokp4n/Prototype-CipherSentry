"""M3B Step 1b: file-header signature evidence is labelled correctly and never scored.

Exact labels are checked with deterministic synthetic fixtures. Notification
sequences are fed to the monitor's consumer directly, so specific cases are
deterministic; one live-watchdog test is observational only.
"""
from __future__ import annotations

import copy
import csv
from dataclasses import asdict, replace
import glob
import json
import os
import random
import threading
import time
from pathlib import Path
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

from ciphersentry import file_header as fh
from ciphersentry.controller import _worker_event_fields
from ciphersentry.engine import FileEvent, RiskConfig, RiskEngine, RULES_EXPERIMENTAL
from ciphersentry.file_header import HeaderEvidence, HeaderSide, classify, header_evidence
from ciphersentry.monitor import FolderMonitor, _Sample, _same_state
from ciphersentry.response import evaluate_response
from ciphersentry.storage import EventStore
from scripts import ablation, attribution_probe
from scripts.attribution_probe import run_attribution_probe
from scripts.eval_workloads import evaluation_policy, policy_sha256

REPO = Path(__file__).resolve().parent.parent
PILOT = REPO / "docs" / "validation" / "evaluation-pilot-windows-20261118"
M3_POLICY_SHA256 = "dce51df451e15491ee075618bfe0c09c9268f8f8343686ce9102477f85d6bc97"
LEGACY_EVENT_KEYS = ["timestamp", "path", "operation", "pid", "process_name", "entropy_before", "entropy_after",
                     "source", "process_context", "attribution", "observed_at"]
OLE = fh.OLE_CFB_SIGNATURE


def _text_like(size: int) -> bytes:
    """Deterministic document-like content containing none of the four patterns."""
    line = b"Quarterly report: revenue, costs and notes for the review meeting.\r\n"
    return (line * (size // len(line) + 1))[:size]


def _has_pattern(data: bytes) -> bool:
    window = data[:fh.WINDOW_BYTES]
    return (window[:4] == fh.ZIP_LOCAL_HEADER or window[:8] == OLE or fh.PDF_HEADER in window)


def _noise(size: int, seed: int = 7) -> bytes:
    data = random.Random(seed).randbytes(size)
    assert not _has_pattern(data), "fixture precondition: seeded bytes must not contain a supported pattern"
    return data


def _zip_like(size: int = 20_000) -> bytes:
    return fh.ZIP_LOCAL_HEADER + _text_like(size - 4)


def _ole_like(size: int = 20_480) -> bytes:
    return OLE + _text_like(size - 8)


def _pdf_like(size: int = 9_000) -> bytes:
    return b"%PDF-1.7\n" + _text_like(size - 9)


# --- signature recognition (T1-T9, T13) ---------------------------------------

@pytest.mark.parametrize("prefix, label", [
    (fh.ZIP_LOCAL_HEADER, fh.ZIP),
    (OLE, fh.OLE),
    (fh.PDF_HEADER, fh.PDF_AT_0),
    (b"A" + fh.PDF_HEADER, fh.PDF_WITHIN),
])
def test_each_signature_is_recognised_at_its_minimum_length_and_inside_a_full_sample(prefix, label):
    assert fh.MIN_BYTES[label] == len(prefix)
    assert classify(prefix, len(prefix)) == (label, len(prefix))
    sample = prefix + _text_like(64 * 1024 - len(prefix))
    assert classify(sample, len(sample)) == (label, 1024)
    assert classify(prefix[:-1], len(prefix) - 1)[0] == fh.NONE_RECOGNISED  # one byte short: complete, no match


def test_precedence_follows_the_research_evaluator():
    zip_with_pdf = fh.ZIP_LOCAL_HEADER + b"A" * 196 + fh.PDF_HEADER + _text_like(2000)
    ole_with_pdf = OLE + b"A" * 100 + fh.PDF_HEADER + _text_like(2000)
    pdf_twice = fh.PDF_HEADER + b"A" * 50 + fh.PDF_HEADER + _text_like(2000)
    assert classify(zip_with_pdf, len(zip_with_pdf))[0] == fh.ZIP
    assert classify(ole_with_pdf, len(ole_with_pdf))[0] == fh.OLE
    assert classify(pdf_twice, len(pdf_twice))[0] == fh.PDF_AT_0


@pytest.mark.parametrize("offset, label", [
    (1, fh.PDF_WITHIN), (1019, fh.PDF_WITHIN),       # all five bytes inside the first 1,024
    (1020, fh.NONE_RECOGNISED), (1023, fh.NONE_RECOGNISED), (1024, fh.NONE_RECOGNISED),
])
def test_pdf_boundary_offsets_require_the_whole_pattern_inside_the_window(offset, label):
    data = b"A" * offset + fh.PDF_HEADER + b"A" * 4000
    assert classify(data, len(data)) == (label, 1024)


def test_empty_and_genuinely_short_samples():
    assert classify(b"", 0) == (fh.EMPTY, 0)
    for size in range(1, 8):
        assert classify(b"Q" * size, size) == (fh.NONE_RECOGNISED, size)
    assert classify(b"%PDF", 4) == (fh.NONE_RECOGNISED, 4)        # a complete 4-byte file cannot hold %PDF-
    assert classify(OLE[:7], 7) == (fh.NONE_RECOGNISED, 7)         # a complete 7-byte file cannot hold the OLE signature
    assert HeaderSide(fh.NONE_RECOGNISED, 7, 7).coverage == fh.SIZE_MATCHED_SHORT
    assert HeaderSide(fh.EMPTY, 0, 0).coverage == fh.SIZE_MATCHED_SHORT


def test_partial_reads_of_larger_files_are_indeterminate_unless_a_pattern_is_present():
    for data in (b"abc", OLE[:7], b""):
        assert classify(data, 100) == (fh.INDETERMINATE, len(data))
    assert classify(fh.ZIP_LOCAL_HEADER, 100) == (fh.ZIP, 4)   # a complete recognised pattern in an incomplete sample
    assert HeaderSide(fh.ZIP, 4, 100).coverage == fh.SIZE_DISCREPANCY


def test_bytes_examined_exceeding_the_observed_size():
    # The file grew between fstat and read: the sample no longer matches the observed size.
    assert classify(_text_like(300), 100) == (fh.INDETERMINATE, 300)
    assert classify(_zip_like(300), 100) == (fh.ZIP, 300)
    # A full window is first-1024 coverage of the sampled bytes, whatever the observed size.
    assert classify(_text_like(2000), 100) == (fh.NONE_RECOGNISED, 1024)
    assert HeaderSide(fh.NONE_RECOGNISED, 1024, 100).coverage == fh.FIRST_1024


def test_text_noise_and_spoofed_signatures_are_labelled_by_observed_bytes_only():
    text, noise = _text_like(5000), _noise(5000)
    assert classify(text, len(text))[0] == fh.NONE_RECOGNISED
    assert classify(noise, len(noise))[0] == fh.NONE_RECOGNISED
    spoof = b"PK\x03\x04 this is a plain text note, not an archive\r\n" * 10
    assert classify(spoof, len(spoof))[0] == fh.ZIP  # a label, not format validation


def test_research_label_mapping_is_documented_for_every_label():
    assert set(fh.RESEARCH_LABELS) == fh.LABELS
    assert fh.RESEARCH_LABELS[fh.ZIP] == "zip-container" and fh.RESEARCH_LABELS[fh.OLE] == "ole-compound-file"
    assert fh.RESEARCH_LABELS[fh.INDETERMINATE] is None


# --- evidence schema and comparison (T14, T16, T23) ---------------------------

def _side(label: str) -> HeaderSide:
    return {
        fh.ZIP: HeaderSide(fh.ZIP, 1024, 18_342),
        fh.OLE: HeaderSide(fh.OLE, 1024, 20_480),
        fh.PDF_AT_0: HeaderSide(fh.PDF_AT_0, 1024, 9_000),
        fh.PDF_WITHIN: HeaderSide(fh.PDF_WITHIN, 1024, 9_100),
        fh.NONE_RECOGNISED: HeaderSide(fh.NONE_RECOGNISED, 300, 300),
        fh.EMPTY: HeaderSide(fh.EMPTY, 0, 0),
        fh.INDETERMINATE: HeaderSide(fh.INDETERMINATE, 312, 4_096),
    }[label]


# Every label on each side, every comparison and every missing reason.
CATALOGUE = [
    HeaderEvidence(_side(fh.ZIP), _side(fh.OLE)),
    HeaderEvidence(_side(fh.ZIP), _side(fh.ZIP)),
    HeaderEvidence(_side(fh.NONE_RECOGNISED), _side(fh.NONE_RECOGNISED)),
    HeaderEvidence(_side(fh.PDF_AT_0), _side(fh.PDF_WITHIN)),
    HeaderEvidence(_side(fh.EMPTY), _side(fh.ZIP)),
    HeaderEvidence(_side(fh.OLE), _side(fh.NONE_RECOGNISED)),
    HeaderEvidence(_side(fh.PDF_WITHIN), _side(fh.EMPTY)),
    HeaderEvidence(_side(fh.NONE_RECOGNISED), _side(fh.INDETERMINATE)),
    HeaderEvidence(_side(fh.INDETERMINATE), _side(fh.PDF_AT_0)),
    HeaderEvidence(None, _side(fh.OLE), before_missing="not_in_baseline"),
    HeaderEvidence(_side(fh.PDF_WITHIN), None, after_missing="deleted"),
    HeaderEvidence(None, None, before_missing="not_collected", after_missing="unreadable"),
    HeaderEvidence(_side(fh.INDETERMINATE), None, after_missing="not_collected"),
]


def test_catalogue_covers_every_label_comparison_and_missing_reason():
    labels = {side.signature for e in CATALOGUE for side in (e.before, e.after) if side is not None}
    assert labels == fh.LABELS
    assert {e.comparison for e in CATALOGUE} == fh.COMPARISONS
    assert {e.before_missing for e in CATALOGUE} - {None} == fh.BEFORE_MISSING
    assert {e.after_missing for e in CATALOGUE} - {None} == fh.AFTER_MISSING


@pytest.mark.parametrize("before, after, expected", [
    (fh.ZIP, fh.OLE, fh.DIFFERENT),              # legitimate password protection also does this
    (fh.NONE_RECOGNISED, fh.NONE_RECOGNISED, fh.SAME),
    (fh.ZIP, fh.ZIP, fh.SAME),
    (fh.OLE, fh.NONE_RECOGNISED, fh.DIFFERENT),
    (fh.NONE_RECOGNISED, fh.PDF_AT_0, fh.DIFFERENT),
    (fh.EMPTY, fh.ZIP, fh.DIFFERENT),
    (fh.ZIP, fh.INDETERMINATE, fh.NOT_COMPARABLE_INDETERMINATE),
    (fh.INDETERMINATE, fh.INDETERMINATE, fh.NOT_COMPARABLE_INDETERMINATE),
])
def test_comparison_is_by_label_only(before, after, expected):
    assert HeaderEvidence(_side(before), _side(after)).comparison == expected


def test_missing_takes_precedence_over_indeterminate():
    evidence = HeaderEvidence(_side(fh.INDETERMINATE), None, after_missing="deleted")
    assert evidence.comparison == fh.NOT_COMPARABLE_MISSING


@pytest.mark.parametrize("evidence", CATALOGUE, ids=lambda e: f"{e.comparison}")
def test_evidence_round_trips_through_json_and_file_event(evidence):
    data = json.loads(json.dumps(evidence.to_dict()))
    assert list(data) == ["format", "collector", "before", "before_missing", "after", "after_missing", "comparison"]
    assert HeaderEvidence.from_dict(data) == evidence
    event = FileEvent(1.0, "a.txt", "modified", file_header=data)
    assert isinstance(event.file_header, HeaderEvidence)
    assert list(event.to_dict()) == LEGACY_EVENT_KEYS + ["file_header"]
    assert FileEvent(**event.to_dict()) == event


def _valid() -> dict:
    return HeaderEvidence(_side(fh.ZIP), _side(fh.OLE)).to_dict()


def _mutate(path, value):
    def apply(data):
        target = data
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
        return data
    return apply


def _drop(key):
    def apply(data):
        del data[key]
        return data
    return apply


@pytest.mark.parametrize("change", [
    _mutate(("format",), "file-header-v2"),
    _mutate(("format",), ["file-header-v1"]),
    _mutate(("collector",), "lab-worker"),
    _mutate(("extra",), 1),
    _drop("comparison"),
    _mutate(("before", "signature"), "docx"),
    _mutate(("before", "signature"), None),
    _mutate(("before", "bytes_examined"), True),            # bool is not an integer here
    _mutate(("before", "bytes_examined"), 1024.0),
    _mutate(("before", "bytes_examined"), 1025),
    _mutate(("before", "bytes_examined"), -1),
    _mutate(("before", "file_size"), -1),
    _mutate(("before", "file_size"), False),
    _mutate(("before", "file_size"), 2**63),
    _mutate(("before", "coverage"), "whole-file"),
    _mutate(("before", "coverage"), fh.SIZE_DISCREPANCY),    # recomputed coverage is first-1024
    _mutate(("before", "raw_bytes"), "504b0304"),            # never stored; refused if supplied
    _mutate(("before",), {"signature": fh.ZIP, "bytes_examined": 3, "file_size": 3,
                          "coverage": fh.SIZE_MATCHED_SHORT}),  # below the ZIP minimum length
    _mutate(("before",), {"signature": fh.EMPTY, "bytes_examined": 1, "file_size": 1,
                          "coverage": fh.SIZE_MATCHED_SHORT}),
    _mutate(("before",), {"signature": fh.EMPTY, "bytes_examined": 0, "file_size": 10,
                          "coverage": fh.SIZE_DISCREPANCY}),
    _mutate(("before",), {"signature": fh.NONE_RECOGNISED, "bytes_examined": 300, "file_size": 4096,
                          "coverage": fh.SIZE_DISCREPANCY}),   # an incomplete miss must be indeterminate
    _mutate(("before",), {"signature": fh.INDETERMINATE, "bytes_examined": 1024, "file_size": 4096,
                          "coverage": fh.FIRST_1024}),
    _mutate(("before",), {"signature": fh.INDETERMINATE, "bytes_examined": 50, "file_size": 50,
                          "coverage": fh.SIZE_MATCHED_SHORT}),
    _mutate(("before",), "zip"),
    _mutate(("comparison",), fh.SAME),                       # labels differ
    _mutate(("comparison",), "changed"),
    _mutate(("before_missing",), "not_in_baseline"),         # reason given with an observation
    _mutate(("after_missing",), "deferred_under_load"),      # a block-evidence reason, not a header reason
])
def test_invalid_or_inconsistent_evidence_is_refused(change):
    data = change(_valid())
    with pytest.raises(ValueError):
        HeaderEvidence.from_dict(data)
    with pytest.raises(ValueError):
        FileEvent(1.0, "a.txt", "modified", file_header=data)


def test_missing_sides_need_known_side_specific_reasons():
    created = header_evidence(None, _side(fh.OLE), "created").to_dict()
    assert created["before_missing"] == "not_in_baseline" and created["comparison"] == fh.NOT_COMPARABLE_MISSING
    for bad in ({**created, "before_missing": None}, {**created, "before_missing": "deleted"},
                {**created, "comparison": fh.DIFFERENT}):
        with pytest.raises(ValueError):
            HeaderEvidence.from_dict(bad)
    with pytest.raises(ValueError):
        HeaderEvidence(None, _side(fh.OLE), before_missing="unreadable")  # an after-side reason
    with pytest.raises(ValueError):
        HeaderEvidence(_side(fh.ZIP), _side(fh.OLE), after_missing="deleted")
    with pytest.raises(ValueError):
        HeaderEvidence({"signature": fh.ZIP}, None, after_missing="deleted")
    with pytest.raises(ValueError):
        FileEvent(1.0, "a.txt", "modified", file_header="evidence")


def test_constructor_validation_and_immutability():
    for args in ((fh.EMPTY, 1, 1), (fh.ZIP, 3, 3), (fh.NONE_RECOGNISED, 10, 20), ("docx", 10, 10),
                 (fh.ZIP, True, 10), (fh.ZIP, 1024, -5)):
        with pytest.raises(ValueError):
            HeaderSide(*args)
    side, evidence = _side(fh.ZIP), CATALOGUE[0]
    with pytest.raises(AttributeError):
        side.signature = fh.OLE
    with pytest.raises(AttributeError):
        del side.file_size
    with pytest.raises(AttributeError):
        evidence.after = None
    with pytest.raises(AttributeError):
        evidence.comparison = fh.SAME
    assert copy.deepcopy(evidence) is evidence and copy.copy(side) is side
    event = FileEvent(1.0, "a.txt", "modified", file_header=evidence)
    assert asdict(event)["file_header"] is evidence  # the dataclass copy keeps the same immutable object


def test_evidence_never_contains_bytes_contents_or_paths(tmp_path):
    root = tmp_path.resolve()
    path = root / "private-report.docx"
    secret = b"SECRET-CONTENT-MARKER"
    path.write_bytes(fh.ZIP_LOCAL_HEADER + secret + _text_like(5000))
    monitor = _HeaderMonitor(root, lambda event: None)
    monitor._build_baseline()
    stored = monitor._baseline[str(path)]
    assert not any(isinstance(value, (bytes, bytearray, memoryview)) for value in stored)
    path.write_bytes(OLE + secret + _text_like(5000))
    event = _deliver(monitor, "modified", path)
    text = json.dumps(event.file_header.to_dict())
    assert "SECRET" not in text and "private-report" not in text and str(root) not in text
    assert set(fh.HeaderSide.__slots__) == {"signature", "bytes_examined", "file_size"}


# --- FileEvent serialization and historical compatibility (T26) ---------------

def test_events_without_header_evidence_serialize_exactly_as_before():
    event = FileEvent(1.0, "a.txt", "modified", entropy_before=4.0, entropy_after=7.5)
    assert list(event.to_dict()) == LEGACY_EVENT_KEYS
    assert event.to_dict() == {"timestamp": 1.0, "path": "a.txt", "operation": "modified", "pid": None,
                               "process_name": "Unattributed activity", "entropy_before": 4.0, "entropy_after": 7.5,
                               "source": "folder", "process_context": None, "attribution": "unavailable",
                               "observed_at": None}
    assert FileEvent(**event.to_dict()) == event and event.file_header is None


def test_evidence_fields_are_appended_in_a_fixed_order(tmp_path):
    from ciphersentry.block_entropy import block_evidence, measure_blocks
    blocks = block_evidence(measure_blocks(b"x" * 10, 10), measure_blocks(b"y" * 10, 10), "modified")
    header = CATALOGUE[0]
    assert list(FileEvent(1.0, "a", "modified", block_entropy=blocks).to_dict()) == LEGACY_EVENT_KEYS + ["block_entropy"]
    both = FileEvent(1.0, "a", "modified", block_entropy=blocks, file_header=header)
    assert list(both.to_dict()) == LEGACY_EVENT_KEYS + ["block_entropy", "file_header"]
    assert FileEvent(**both.to_dict()) == both


def test_pilot_events_without_header_evidence_keep_their_serialization():
    """Claim 1: historical-style events serialize to the legacy key set and values."""
    count = 0
    for record_path in sorted(glob.glob(str(PILOT / "runs" / "*.json"))):
        record = json.loads(Path(record_path).read_text(encoding="utf-8"))
        for observed in record["observed_events"]:
            timestamp = 1_000_000.0 + observed["notification_wall_s"]
            event = FileEvent(timestamp=timestamp, path=observed["path"], operation=observed["operation"],
                              entropy_before=observed["entropy_before"], entropy_after=observed["entropy_after"],
                              source="folder", observed_at=timestamp)
            data = event.to_dict()
            assert list(data) == LEGACY_EVENT_KEYS
            assert json.dumps(data) == json.dumps({name: getattr(event, name) for name in LEGACY_EVENT_KEYS})
            count += 1
    assert count == 1278


# --- monitor integration (T10-T12, T15, T17-T22) ------------------------------

class _HeaderMonitor(FolderMonitor):
    COLLECT_FILE_HEADER = True


class _NoHeaderMonitor(FolderMonitor):
    COLLECT_FILE_HEADER = False   # explicit disabled mode (the production default is on)


HEALTHY_AGE = 0.2   # older than the 60 ms debounce, well below the 2 s block-deferral criterion
BACKLOG_AGE = 5.0   # a notification that has waited 5 s: block evidence is deferred


def _deliver_many(monitor: FolderMonitor, items: list[tuple], expected: int) -> list[FileEvent]:
    """Run the monitor's consumer on a synthetic notification sequence (no observer).

    Each item is (operation, path, age_seconds[, destination]).
    """
    events = []
    monitor.callback = events.append
    monitor._stop.clear()
    now = time.time()
    for operation, path, age, *rest in items:
        monitor._pending.put_nowait((operation, str(path), str(rest[0]) if rest else "", now - age))
    consumer = threading.Thread(target=monitor._consume)
    consumer.start()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and (len(events) < expected or monitor._pending.qsize()):
        time.sleep(0.01)
    time.sleep(0.05)
    monitor._stop.set()
    consumer.join(timeout=2)
    return events


def _deliver(monitor, operation, path, destination=None, age=HEALTHY_AGE):
    item = (operation, path, age, destination) if destination else (operation, path, age)
    events = _deliver_many(monitor, [item], 1)
    return events[0] if events else None


def test_collection_is_on_by_default_for_an_ordinary_monitor(tmp_path):
    assert FolderMonitor.COLLECT_FILE_HEADER is True
    root = tmp_path.resolve()
    path = root / "a.docx"
    path.write_bytes(_zip_like())
    monitor = FolderMonitor(root, lambda event: None)
    monitor._build_baseline()
    assert monitor._baseline[str(path)].header == fh.ZIP
    path.write_bytes(_ole_like())
    event = _deliver(monitor, "modified", path)
    assert (event.file_header.before.signature, event.file_header.after.signature) == (fh.ZIP, fh.OLE)
    assert event.file_header.comparison == fh.DIFFERENT
    assert list(event.to_dict()) == LEGACY_EVENT_KEYS + ["block_entropy", "file_header", "operation_correlation"]


def test_disabled_collection_adds_no_field(tmp_path):
    assert _NoHeaderMonitor.COLLECT_FILE_HEADER is False
    root = tmp_path.resolve()
    path = root / "a.docx"
    path.write_bytes(_zip_like())
    monitor = _NoHeaderMonitor(root, lambda event: None)
    monitor.COLLECT_OPERATION_CORRELATION = False   # serialization with block evidence only (M3B Step 2 field off)
    monitor._build_baseline()
    assert monitor._baseline[str(path)].header is None
    path.write_bytes(_ole_like())
    event = _deliver(monitor, "modified", path)
    assert event.file_header is None and list(event.to_dict()) == LEGACY_EVENT_KEYS + ["block_entropy"]


def test_enabled_collection_leaves_every_other_event_field_unchanged(tmp_path):
    results = {}
    for name, cls in (("off", _NoHeaderMonitor), ("on", _HeaderMonitor)):
        root = (tmp_path / name)
        root.mkdir()
        root = root.resolve()
        path = root / "a.docx"
        path.write_bytes(_zip_like())
        monitor = cls(root, lambda event: None)
        monitor._build_baseline()
        path.write_bytes(_ole_like())
        results[name] = _deliver(monitor, "modified", path)
    off, on = results["off"], results["on"]
    assert on.file_header.comparison == fh.DIFFERENT
    for name in ("operation", "pid", "process_name", "entropy_before", "entropy_after", "source",
                 "process_context", "attribution"):
        assert getattr(on, name) == getattr(off, name)
    assert on.block_entropy.to_dict() == off.block_entropy.to_dict()


def test_create_modify_move_and_delete_observations(tmp_path):
    root = tmp_path.resolve()
    doc, moved = root / "report.docx", root / "renamed.docx"
    doc.write_bytes(_zip_like())
    monitor = _HeaderMonitor(root, lambda event: None)
    monitor._build_baseline()

    new = root / "new.pdf"
    new.write_bytes(_pdf_like())
    created = _deliver(monitor, "created", new).file_header.to_dict()
    assert created["before"] is None and created["before_missing"] == "not_in_baseline"
    assert created["after"]["signature"] == fh.PDF_AT_0 and created["comparison"] == fh.NOT_COMPARABLE_MISSING

    doc.write_bytes(_ole_like())  # ZIP-style -> compound file, as password protection does
    modified = _deliver(monitor, "modified", doc).file_header.to_dict()
    assert (modified["before"]["signature"], modified["after"]["signature"]) == (fh.ZIP, fh.OLE)
    assert modified["comparison"] == fh.DIFFERENT and modified["before"]["coverage"] == fh.FIRST_1024

    os.replace(doc, moved)
    event = _deliver(monitor, "moved", doc, destination=moved)
    assert event.path == str(moved)
    move = event.file_header.to_dict()
    assert (move["before"]["signature"], move["after"]["signature"]) == (fh.OLE, fh.OLE)  # source sample vs destination
    assert move["comparison"] == fh.SAME

    moved.unlink()
    deleted = _deliver(monitor, "deleted", moved).file_header.to_dict()
    assert deleted["before"]["signature"] == fh.OLE
    assert deleted["after"] is None and deleted["after_missing"] == "deleted"
    assert deleted["comparison"] == fh.NOT_COMPARABLE_MISSING


def test_safe_save_records_only_the_delivered_notifications(tmp_path):
    """Write-temp-then-replace: no delete event for the replaced target is invented."""
    root = tmp_path.resolve()
    target, temp = root / "budget.xlsx", root / "~budget.tmp"
    target.write_bytes(_zip_like())
    monitor = _HeaderMonitor(root, lambda event: None)
    monitor._build_baseline()
    temp.write_bytes(_ole_like())
    os.replace(temp, target)
    events = _deliver_many(monitor, [("created", temp, HEALTHY_AGE), ("moved", temp, HEALTHY_AGE, target)], 2)
    assert [e.operation for e in events] == ["created", "moved"]
    created, move = (e.file_header.to_dict() for e in events)
    # The temp file vanished before sampling: silent, unreadable, nothing invented.
    assert created["before_missing"] == "not_in_baseline" and created["after_missing"] == "unreadable"
    # The move compares the temp path's stored sample (none) with the target now.
    assert move["before_missing"] == "not_in_baseline" and move["after"]["signature"] == fh.OLE
    # The target's earlier ZIP-style sample is not presented as the move's before side.
    assert all(e.file_header.before is None or e.file_header.before.signature != fh.ZIP for e in events)


def test_safe_save_with_a_sampled_temp_file(tmp_path):
    root = tmp_path.resolve()
    target, temp = root / "budget.xlsx", root / "~budget.tmp"
    target.write_bytes(_zip_like())
    monitor = _HeaderMonitor(root, lambda event: None)
    monitor._build_baseline()
    temp.write_bytes(_zip_like(21_000))
    created = _deliver(monitor, "created", temp).file_header
    assert created.after.signature == fh.ZIP
    os.replace(temp, target)
    move = _deliver(monitor, "moved", temp, destination=target).file_header
    assert (move.before.file_size, move.after.file_size) == (21_000, 21_000)  # the temp file's sample, not the old target's
    assert move.comparison == fh.SAME


def test_failed_and_vanished_reads(tmp_path):
    root = tmp_path.resolve()
    locked, gone = root / "locked.docx", root / "gone.docx"
    locked.write_bytes(_zip_like())
    gone.write_bytes(_zip_like())
    errors = []
    monitor = _HeaderMonitor(root, lambda event: None, errors.append)
    monitor._build_baseline()
    with mock.patch("ciphersentry.monitor.os.read", side_effect=PermissionError(13, "Permission denied")):
        failed = _deliver(monitor, "modified", locked)
    assert failed.file_header.after is None and failed.file_header.after_missing == "unreadable"
    assert failed.file_header.before.signature == fh.ZIP
    assert errors and "Permission denied" in errors[0]   # a read error is still reported
    errors.clear()
    gone.unlink()
    vanished = _deliver(monitor, "modified", gone)
    assert vanished.file_header.after_missing == "unreadable" and errors == []  # vanished stays silent


def test_partial_and_grown_reads_from_the_monitor_sample(tmp_path):
    root = tmp_path.resolve()
    path = root / "a.bin"
    path.write_bytes(_text_like(4096))
    monitor = _HeaderMonitor(root, lambda event: None)
    real_read = os.read
    with mock.patch("ciphersentry.monitor.os.read", side_effect=lambda fd, n: real_read(fd, n)[:312]):
        partial = monitor._sample(path)
    assert (partial.header, partial.header_examined, partial.size) == (fh.INDETERMINATE, 312, 4096)
    path.write_bytes(_text_like(100))
    with mock.patch("ciphersentry.monitor.os.read", side_effect=lambda fd, n: real_read(fd, n) + b"Q" * 200):
        grown = monitor._sample(path)
    assert (grown.header, grown.header_examined, grown.size) == (fh.INDETERMINATE, 300, 100)
    path.write_bytes(fh.ZIP_LOCAL_HEADER + _text_like(4092))
    with mock.patch("ciphersentry.monitor.os.read", side_effect=lambda fd, n: real_read(fd, n)[:10]):
        recognised = monitor._sample(path)
    assert (recognised.header, recognised.header_examined) == (fh.ZIP, 10)


def test_empty_file_then_written(tmp_path):
    root = tmp_path.resolve()
    monitor = _HeaderMonitor(root, lambda event: None)
    monitor._build_baseline()
    path = root / "new.docx"
    path.write_bytes(b"")
    first = _deliver(monitor, "created", path).file_header.to_dict()
    assert first["after"] == {"signature": fh.EMPTY, "bytes_examined": 0, "file_size": 0,
                              "coverage": fh.SIZE_MATCHED_SHORT}
    path.write_bytes(_zip_like())
    second = _deliver(monitor, "modified", path).file_header
    assert (second.before.signature, second.after.signature, second.comparison) == (fh.EMPTY, fh.ZIP, fh.DIFFERENT)


def test_switching_collection_mid_run_names_uncollected_sides(tmp_path):
    root = tmp_path.resolve()
    path = root / "a.docx"
    path.write_bytes(_zip_like())
    monitor = _NoHeaderMonitor(root, lambda event: None)
    monitor._build_baseline()            # header collection off for the baseline
    monitor.COLLECT_FILE_HEADER = True   # then switched on
    path.write_bytes(_ole_like())
    event = _deliver(monitor, "modified", path).file_header
    assert event.before is None and event.before_missing == "not_collected" and event.after.signature == fh.OLE
    monitor.COLLECT_FILE_HEADER = False  # switched off again: no field at all
    path.write_bytes(_pdf_like())
    assert _deliver(monitor, "modified", path).file_header is None
    # A current sample taken while collection was off (a race) is named, not guessed.
    on = _HeaderMonitor(root, lambda event: None)
    evidence = on._header_evidence(_Sample(4.0, 10, 1, None, "not_measured", fh.NONE_RECOGNISED, 10),
                                   _Sample(4.0, 10, 2), "modified")
    assert evidence.after is None and evidence.after_missing == "not_collected"


def test_header_preserving_modification_keeps_the_same_label_while_blocks_change(tmp_path):
    root = tmp_path.resolve()
    path = root / "a.docx"
    original = _zip_like(16_384)
    path.write_bytes(original)
    monitor = _HeaderMonitor(root, lambda event: None)
    monitor._build_baseline()
    path.write_bytes(original[:8192] + _noise(4096, 3) + original[12_288:])  # block 3 only
    event = _deliver(monitor, "modified", path)
    assert event.file_header.comparison == fh.SAME  # labels only; the content did change
    assert event.block_entropy.statuses() == ["unchanged", "unchanged", "changed", "unchanged"]


def test_baseline_limit_and_duplicate_suppression_are_unchanged(tmp_path):
    root = tmp_path.resolve()

    class Small(_HeaderMonitor):
        MAX_BASELINE_FILES = 2

    paths = [root / f"f{i}.docx" for i in range(3)]
    for path in paths:
        path.write_bytes(_zip_like())
    monitor = Small(root, lambda event: None)
    monitor._build_baseline()
    assert monitor.baseline_count == 2
    paths[2].write_bytes(_ole_like())
    assert _deliver(monitor, "modified", paths[2]).file_header.before_missing == "not_in_baseline"
    # An identical rewrite (same entropy, size and mtime) is still suppressed.
    stamp = paths[0].stat()
    paths[0].write_bytes(_zip_like())
    os.utime(paths[0], ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    # expected=0: the consumer has taken the item once the queue is empty, and
    # join() lets it finish processing it before the result is read.
    assert _deliver_many(monitor, [("modified", paths[0], HEALTHY_AGE)], 0) == []
    # A different header label alone never makes a notification an event.
    assert _same_state(_Sample(1.0, 10, 5, None, None, fh.ZIP, 10), _Sample(1.0, 10, 5, None, None, fh.OLE, 10))


def test_a_header_label_difference_alone_never_creates_an_event(tmp_path):
    """The consumer's duplicate decision ignores header labels, not just _same_state."""
    root = tmp_path.resolve()
    path = root / "a.docx"
    path.write_bytes(_zip_like())
    monitor = _HeaderMonitor(root, lambda event: None)
    monitor._build_baseline()
    stored = monitor._baseline[str(path)]
    assert stored.header == fh.ZIP
    # Same entropy, size and mtime as the file on disk; only the stored label differs.
    monitor._baseline[str(path)] = stored._replace(header=fh.OLE, header_examined=1024)
    assert _deliver_many(monitor, [("modified", path, HEALTHY_AGE)], 0) == []


@pytest.mark.parametrize("blocks_on", [True, False], ids=["blocks-deferred", "blocks-off"])
def test_header_is_collected_while_block_evidence_is_deferred_or_off(tmp_path, blocks_on):
    root = tmp_path.resolve()
    path = root / "a.docx"
    path.write_bytes(_zip_like())
    monitor = _HeaderMonitor(root, lambda event: None)
    monitor.COLLECT_BLOCK_ENTROPY = blocks_on
    monitor._build_baseline()
    path.write_bytes(_ole_like())
    event = _deliver(monitor, "modified", path, age=BACKLOG_AGE)
    assert event.file_header.after.signature == fh.OLE and event.file_header.comparison == fh.DIFFERENT
    if blocks_on:
        assert event.block_entropy.after_missing == "deferred_under_load"
        assert monitor.block_deferred_count == 1   # counted exactly as before
    else:
        assert event.block_entropy is None and monitor.block_deferred_count == 0


def test_live_watchdog_observations_carry_header_evidence(tmp_path):
    """Observational: live notification ordering and coalescing are not guaranteed.

    Only checks that whichever events arrive carry header evidence and that the
    written ZIP-style content is labelled in at least one of them.
    """
    root = tmp_path.resolve()
    events = []
    monitor = _HeaderMonitor(root, events.append)
    monitor.start()
    try:
        path = root / "live.docx"
        path.write_bytes(_zip_like())
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if any(e.path == str(path) and e.file_header.after is not None
                   and e.file_header.after.signature == fh.ZIP for e in list(events)):
                break
            time.sleep(0.05)
    finally:
        monitor.stop()
    assert events and all(isinstance(e.file_header, HeaderEvidence) for e in events)
    assert any(e.path == str(path) and e.file_header.after is not None
               and e.file_header.after.signature == fh.ZIP for e in events)


# --- no extra I/O (T29) -------------------------------------------------------

def _fixture_tree(root: Path) -> list[Path]:
    root.mkdir()
    (root / "sub").mkdir()
    spec = {"a.docx": _zip_like(), "b.doc": _ole_like(), "c.pdf": _pdf_like(), "d.txt": _text_like(70_000),
            "sub/e.bin": _noise(3000), "sub/empty.dat": b"", "sub/short.txt": b"abc"}
    for name, data in spec.items():
        (root / name).write_bytes(data)
    return sorted(root.rglob("*.*"))


def _instrumented(run):
    """Count the monitor's file opens, reads and metadata queries while ``run`` executes.

    A logical open is a call of the monitor's sampling opener (os.open on POSIX, CreateFileW on
    Windows), recorded as "open". A direct os.open is also recorded, as "os.open", so any extra open
    still appears. On Windows the handle-based path check is a metadata query, recorded as "final_path".
    """
    import ciphersentry.monitor as monitor_module
    calls = []
    real = {name: getattr(os, name) for name in ("open", "read", "fstat", "lstat")}

    def wrap(name):
        def call(*args, **kwargs):
            if name == "read":
                calls.append(("read", args[1]))
            elif name == "open":
                calls.append(("os.open", Path(args[0]).name))
            else:
                calls.append((name,))
            return real[name](*args, **kwargs)
        return call

    opener = monitor_module._open_sample_descriptor

    def logical_open(path):
        calls.append(("open", Path(path).name))
        return opener(path)

    patches = {"_open_sample_descriptor": logical_open}
    if hasattr(monitor_module, "_final_path_of_descriptor"):
        final_path = monitor_module._final_path_of_descriptor
        patches["_final_path_of_descriptor"] = lambda descriptor: calls.append(("final_path",)) or final_path(descriptor)
    with mock.patch.multiple("ciphersentry.monitor.os", **{name: wrap(name) for name in real}), \
            mock.patch.multiple(monitor_module, **patches):
        run()
    return calls


def test_header_collection_adds_no_file_opens_reads_or_metadata_queries(tmp_path):
    traces = {}
    for name, cls in (("off", _NoHeaderMonitor), ("on", _HeaderMonitor)):
        root = tmp_path / name
        files = [path.resolve() for path in _fixture_tree(root)]
        root = root.resolve()
        monitor = cls(root, lambda event: None)
        trace = {"baseline": _instrumented(monitor._build_baseline)}
        per_sample = []
        for path in files:
            calls = _instrumented(lambda: monitor._sample(path))
            assert [c for c in calls if c[0] == "open"] == [("open", path.name)]
            assert [c for c in calls if c[0] == "read"] == [("read", FolderMonitor.MAX_SAMPLE_BYTES)]
            per_sample.append(calls)
        trace["samples"] = per_sample
        for path in files:
            path.write_bytes(_ole_like())
        items = [("modified", path, HEALTHY_AGE) for path in files]
        delivered = []
        trace["events"] = _instrumented(lambda: delivered.extend(_deliver_many(monitor, items, len(files))))
        assert len(delivered) == len(files)
        assert all((e.file_header is not None) == (name == "on") for e in delivered)
        traces[name] = trace
    for phase in ("baseline", "samples", "events"):
        assert traces["on"][phase] == traces["off"][phase], phase
    assert sum(1 for c in traces["on"]["baseline"] if c[0] == "read") == 7


# --- persistence, export and replay (T22, T25) --------------------------------

def test_store_json_csv_export_and_ablation_replay_carry_valid_evidence(tmp_path):
    header = CATALOGUE[0]
    event = FileEvent(time.time(), str(tmp_path / "a.docx"), "modified", entropy_before=4.0, entropy_after=4.5,
                      file_header=header)
    store = EventStore(tmp_path / "evidence.sqlite3")
    try:
        store.record_event(event, RiskEngine().ingest(event))
        plain = replace(event, file_header=None)
        store.record_event(plain, RiskEngine().ingest(plain))
        store.export_json(tmp_path / "export.json")
        store.export_csv(tmp_path / "export.csv")
        recent = store.recent_events()
    finally:
        store.close()
    assert sorted(str(row.get("file_header")) for row in recent) == sorted([str(header.to_dict()), "None"])
    rows = json.loads((tmp_path / "export.json").read_text(encoding="utf-8"))["events"]
    assert rows[0]["file_header"] == header.to_dict() and "file_header" not in rows[1]
    with (tmp_path / "export.csv").open(newline="", encoding="utf-8") as handle:
        csv_rows = list(csv.DictReader(handle))
    assert json.loads(csv_rows[0]["event_json"])["file_header"] == header.to_dict()
    assert "file_header" not in json.loads(csv_rows[1]["event_json"])
    loaded = [ablation._event_from_row(row, index) for index, row in enumerate(rows, 1)]
    assert loaded[0].file_header == header and loaded[1].file_header is None
    # A reader that keeps only the legacy fields (older code) still loads the row.
    legacy = FileEvent(**{name: rows[0][name] for name in LEGACY_EVENT_KEYS})
    assert legacy == replace(loaded[0], file_header=None)
    rows[0]["file_header"]["comparison"] = fh.SAME
    with pytest.raises(ValueError, match="Event 1"):
        ablation._event_from_row(rows[0], 1)


def test_enriched_rows_differ_only_by_the_appended_header_field(tmp_path):
    """Claim 3: deterministic persistence comparison of the same event with and without evidence."""
    store = EventStore(tmp_path / "evidence.sqlite3")
    try:
        for header in CATALOGUE:
            event = FileEvent(1_700_000_000.25, str(tmp_path / "doc.docx"), "modified", entropy_before=3.9,
                              entropy_after=7.95, observed_at=1_700_000_000.25)
            store.record_event(event, RiskEngine().ingest(event))
            store.record_event(replace(event, file_header=header), RiskEngine().ingest(event))
        rows = [dict(row) for row in store._connection.execute("SELECT * FROM events ORDER BY id")]
    finally:
        store.close()
    for (plain, enriched), header in zip(zip(rows[::2], rows[1::2]), CATALOGUE):
        for column in plain:
            if column not in {"id", "event_json"}:
                assert plain[column] == enriched[column], column
        appended = ', "file_header": ' + json.dumps(header.to_dict(), ensure_ascii=False, allow_nan=False) + "}"
        assert enriched["event_json"] == plain["event_json"][:-1] + appended


def test_late_observation_is_stored_unscored_with_its_header_evidence(tmp_path):
    from PySide6.QtWidgets import QApplication
    from ciphersentry.controller import Controller
    QApplication.instance() or QApplication([])
    controller = Controller(tmp_path / "data")
    try:
        now = time.time()
        controller._ingest(FileEvent(now, str(tmp_path / "current.txt"), "modified"))
        late = FileEvent(now - 60, str(tmp_path / "late.docx"), "modified", file_header=CATALOGUE[0])
        controller._ingest(late)
        rows = controller.store.recent_events()
        stored = next(row for row in rows if row["path"].endswith("late.docx"))
        assert stored["level"] == "Unscored" and stored["file_header"] == CATALOGUE[0].to_dict()
        assert controller.late_observations == 1 and controller.store.recent_alerts() == []
    finally:
        controller.close()


# --- frozen scoring, response and fingerprint equivalence (T27, T28) ----------

@pytest.mark.parametrize("config", [RiskConfig(), RiskConfig(rules_version=RULES_EXPERIMENTAL)],
                         ids=["m3-v1", "m3b-v2-no-rules"])
def test_m3_pilot_replay_is_identical_with_and_without_header_evidence(config):
    """Claim 2: matched engines, clocks and policy; every assessment, response and snapshot equal."""
    records = [json.loads(Path(p).read_text(encoding="utf-8")) for p in sorted(glob.glob(str(PILOT / "runs" / "*.json")))]
    count = 0
    for record in records:
        plain_engine, header_engine = RiskEngine(config=config), RiskEngine(config=config)
        for index, observed in enumerate(record["observed_events"]):
            timestamp = 1_000_000.0 + observed["notification_wall_s"]
            event = FileEvent(timestamp=timestamp, path=observed["path"], operation=observed["operation"],
                              entropy_before=observed["entropy_before"], entropy_after=observed["entropy_after"],
                              source="folder", observed_at=timestamp)
            plain = plain_engine.ingest(event)
            enriched = header_engine.ingest(replace(event, file_header=CATALOGUE[count % len(CATALOGUE)]))
            assert enriched.to_dict() == plain.to_dict()
            assert (plain.level, plain.score) == (observed["level"], observed["score"])
            for mode in ("alert_only", "simulation"):
                assert evaluate_response(enriched, mode=mode).to_dict() == evaluate_response(plain, mode=mode).to_dict()
            if index % 25 == 0:
                assert ([a.to_dict() for a in header_engine.latest(timestamp)]
                        == [a.to_dict() for a in plain_engine.latest(timestamp)])
            count += 1
        assert plain_engine.expired_observations == header_engine.expired_observations
    assert count == 1278


def test_policy_fingerprint_is_unchanged():
    assert policy_sha256(evaluation_policy("m3-v1")["policy"]) == M3_POLICY_SHA256
    assert "file_header" not in json.dumps(RiskConfig().to_dict())


def test_header_evidence_alone_does_not_change_scores_alerts_or_responses(tmp_path):
    """Header evidence adds nothing; other indicators can still raise alerts on their own."""
    from PySide6.QtWidgets import QApplication
    from ciphersentry.controller import Controller
    QApplication.instance() or QApplication([])
    controller = Controller(tmp_path / "data")
    try:
        now = time.time()
        reference = RiskEngine(config=controller.engine.config)
        expected = []
        for index, header in enumerate(CATALOGUE[:3]):  # including ZIP -> compound file
            event = FileEvent(now + index * 0.1, str(tmp_path / f"f{index}.docx"), "modified")
            expected.append(reference.ingest(event).to_dict())
            controller._ingest(replace(event, file_header=header))
        rows = list(reversed(controller.store.recent_events()))
        assert [row["score"] for row in rows] == [item["score"] for item in expected]
        assert [row["assessment"]["signals"] for row in rows] == [item["signals"] for item in expected]
        assert {row["level"] for row in rows} == {"Low"} and controller.store.recent_alerts() == []
        assert all(row["response"] is None or not row["response"].get("allowed") for row in rows)
        assert not any(a["action"].startswith("worker_") for a in controller.store.recent_actions())
    finally:
        controller.close()


# --- lab worker boundary and attribution probe (T24 unit part, T30) -----------

def test_worker_event_boundary_accepts_absent_or_null_and_rejects_everything_else():
    lab_event = asdict(FileEvent(1.0, "C:\\lab\\a.txt", "modified", pid=4242, source="lab"))
    assert lab_event["file_header"] is None            # dataclass serialization adds a null field
    assert _worker_event_fields(lab_event) is lab_event
    legacy = {k: v for k, v in lab_event.items() if k != "file_header"}
    assert _worker_event_fields(legacy) is legacy
    for value in (CATALOGUE[0].to_dict(), {}, [], "evidence", False, 0):
        with pytest.raises(ValueError, match="file-header"):
            _worker_event_fields({**lab_event, "file_header": value})
    for payload in (["not", "an", "object"], None, "event", 7):
        with pytest.raises(ValueError, match="object"):
            _worker_event_fields(payload)


def test_probe_report_keeps_its_structure_when_events_carry_header_evidence(tmp_path, monkeypatch):
    carried = []

    class RecordingMonitor(_HeaderMonitor):
        def __init__(self, path, callback, on_error=None):
            def record(event):
                carried.append(event.file_header is not None)
                callback(event)
            super().__init__(path, record, on_error)

    monkeypatch.setattr(attribution_probe, "FolderMonitor", RecordingMonitor)
    output = tmp_path / "report.json"
    run_attribution_probe(output, files=2, workspace=tmp_path)
    assert carried and all(carried)
    written = json.loads(output.read_text(encoding="utf-8"))
    original_fields = {"timestamp", "path", "operation", "pid", "process_name", "entropy_before", "entropy_after",
                       "source", "process_context", "attribution", "observed_at", "received_monotonic"}
    assert written["format_version"] == 1
    assert written["observations"] and all(set(item) == original_fields for item in written["observations"])
