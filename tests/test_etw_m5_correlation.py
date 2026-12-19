"""M5: generalised scoped correlation, bounded probe state, and candidate process context.

Pure tests: no ETW session, no elevation. Process-context tests use the real
psutil only for this test process and a short-lived child it starts itself.
"""
from __future__ import annotations

import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import pytest

from ciphersentry.attribution import collect_process_context
from ciphersentry.engine import FileEvent
from ciphersentry.etw_evidence import parse_write
from ciphersentry.etw_process_context import (
    CandidateProcessContextCache, relation_to_event, validate_context,
)
from ciphersentry.etw_stream import EtwStreamSession
from ciphersentry.etw_watchdog_probe import MAX_DELAY_SAMPLES, MAX_PID_DIAGNOSTICS, EtwWatchdogProbe

ROOT = r"C:\Approved\Root"
DOC = ROOT + r"\projects\budget.xlsx"
T = datetime(2026, 12, 5, 8, 0, tzinfo=timezone.utc)


def etw(pid=22208, path=DOC, *, offset=0.0, seq=None):
    stamp = (T + timedelta(seconds=offset)).isoformat()
    event = parse_write({
        "kind": "Write", "event_time_utc": stamp, "callback_time_utc": stamp,
        "reported_pid": str(pid), "file_key": "0x0000000000000001",
        "file_object": "0x0000000000000002", "io_size": "21",
        "filename": path, "details": "no-reader-prior-key-candidate",
    })
    if seq is not None:
        from dataclasses import replace
        event = replace(event, session_id="a" * 32, seq=seq)
    return event


def folder(path=DOC, *, offset=0.0, operation="modified", source="folder"):
    return FileEvent(T.timestamp() + offset, path, operation, source=source, attribution="unavailable")


# --- generalised scope -----------------------------------------------------------

def test_ordinary_files_inside_the_approved_root_are_correlated():
    matches = []
    probe = EtwWatchdogProbe(ROOT, on_match=matches.append, monitor_session=3)
    probe.on_folder(folder(), received_at=10)
    probe.on_etw(etw(), received_at=10.2)
    probe.tick(received_at=13.6)
    assert len(matches) == 1
    match = matches[0]
    assert match.evidence.status == "single_unverified_pid"
    assert match.evidence.unverified_event_pids == (22208,)
    assert match.monitor_session == 3 and match.folder_ref == 1
    assert match.folder_timestamp == T.timestamp()
    assert match.evidence.verified_writer_pid is None
    assert match.evidence.containment_authorized is False


def test_out_of_scope_paths_are_counted_never_retained():
    probe = EtwWatchdogProbe(ROOT)
    probe.on_etw(etw(path=r"C:\Users\someone\AppData\private.db"), received_at=10)
    probe.on_etw(etw(path=ROOT + r"-sibling\x.txt"), received_at=10)
    probe.on_etw(etw(path=ROOT), received_at=10)  # the root itself is not a file
    probe.on_folder(folder(path=r"D:\elsewhere\x.txt"), received_at=10)
    assert probe.etw_events == 0
    assert probe.out_of_scope_etw_events == 3
    assert probe.out_of_scope_folder_events == 1
    assert probe.diagnostics()["etw_records_retained"] == 0


def test_two_writer_fixture_mode_keeps_the_original_filter():
    probe = EtwWatchdogProbe(ROOT, target="two_writer_fixture")
    probe.on_etw(etw(path=DOC), received_at=10)
    probe.on_etw(etw(path=ROOT + r"\writer-run-1-22208\etw-writer-test.txt"), received_at=10)
    assert probe.etw_events == 1
    with pytest.raises(ValueError):
        EtwWatchdogProbe(ROOT, target="everything")


def test_unsupported_operations_are_not_attributed_from_nearby_writes():
    matches = []
    probe = EtwWatchdogProbe(ROOT, on_match=matches.append, report_unmatched=True)
    probe.on_etw(etw(), received_at=10)
    for operation in ("deleted", "moved"):
        probe.on_folder(folder(operation=operation), received_at=10.1)
    probe.finish(received_at=10.2)
    assert matches == []
    assert probe.unsupported_operation_events == 2


def test_unmatched_notifications_can_be_reported_as_no_write_evidence():
    matches = []
    probe = EtwWatchdogProbe(ROOT, on_match=matches.append, report_unmatched=True)
    probe.on_folder(folder(), received_at=10)
    probe.tick(received_at=13.6)
    assert [m.evidence.status for m in matches] == ["no_write_evidence"]
    assert probe.not_matched == 1


def test_system_and_unknown_pids_never_become_candidates():
    matches = []
    probe = EtwWatchdogProbe(ROOT, on_match=matches.append)
    probe.on_etw(etw(pid=4), received_at=10)
    probe.on_etw(etw(pid=-1, offset=0.01), received_at=10)
    probe.on_etw(etw(pid=0, offset=0.02), received_at=10)
    probe.on_folder(folder(), received_at=10.1)
    probe.finish(received_at=10.2)
    evidence = matches[0].evidence
    assert evidence.status == "no_usable_pid"
    assert evidence.unverified_event_pids == ()
    assert evidence.system_pid4_writes == 1 and evidence.unknown_pid_writes == 2
    assert probe.unknown_pid_writes == 2


def test_delayed_etw_within_the_window_and_both_arrival_orders():
    first, second = [], []
    early = EtwWatchdogProbe(ROOT, on_match=first.append)
    early.on_etw(etw(offset=-1.5), received_at=10)          # ETW before watchdog
    early.on_folder(folder(), received_at=10.5)
    early.tick(received_at=14.1)
    late = EtwWatchdogProbe(ROOT, on_match=second.append)
    late.on_folder(folder(), received_at=10)                 # watchdog before ETW
    late.on_etw(etw(offset=1.9), received_at=12.0)
    late.tick(received_at=13.6)
    assert first[0].evidence.status == second[0].evidence.status == "single_unverified_pid"


# --- duplicate association is reported, not hidden -----------------------------------

def test_a_write_shared_by_two_notifications_is_reported_explicitly():
    matches = []
    probe = EtwWatchdogProbe(ROOT, on_match=matches.append)
    for seq in (1, 2, 3):
        probe.on_etw(etw(offset=0.1 * seq, seq=seq), received_at=10)
    probe.on_folder(folder(offset=0.1, operation="created"), received_at=10.1)
    probe.on_folder(folder(offset=0.3), received_at=10.3)
    probe.finish(received_at=10.4)
    assert [m.evidence.etw_refs for m in matches] == [(1, 2, 3), (1, 2, 3)]
    assert [m.evidence.shared_write_count for m in matches] == [0, 3]
    assert probe.shared_write_associations == 3


# --- integrity and session binding carried into each candidate -----------------------

def test_candidates_carry_stream_identity_provenance_and_gaps():
    stream = EtwStreamSession(ROOT, "test_fixture")
    matches = []
    probe = EtwWatchdogProbe(ROOT, on_match=matches.append, monitor_session=7, stream=stream)
    probe.on_folder(folder(), received_at=10)
    probe.finish(received_at=10.1)
    assert matches == []  # unmatched not reported by default
    probe.report_unmatched = True
    probe.on_folder(folder(offset=1), received_at=11)
    probe.finish(received_at=11.1)
    match = matches[0]
    assert match.provenance == "test_fixture"
    assert match.stream_state == "awaiting_start"
    assert "stream_not_started" in match.known_gaps
    assert match.kernel_loss_status == "unknown_until_session_end"


def test_capacity_eviction_marks_later_candidates_degraded():
    matches = []
    probe = EtwWatchdogProbe(ROOT, on_match=matches.append, max_events=2)
    probe.on_folder(folder(), received_at=10)
    for index in range(4):
        probe.on_etw(etw(path=ROOT + fr"\f{index}.txt"), received_at=10.1)
    probe.on_etw(etw(), received_at=10.2)
    probe.tick(received_at=13.6)
    assert probe.capacity_evicted == 3
    assert "etw_capacity_eviction" in matches[0].known_gaps


def test_discard_drops_pending_evidence_of_a_replaced_session():
    matches = []
    probe = EtwWatchdogProbe(ROOT, on_match=matches.append, report_unmatched=True)
    probe.on_folder(folder(), received_at=10)
    assert probe.discard() == 1
    probe.finish(received_at=10.1)
    assert matches == [] and probe.pending_evicted == 1


# --- bounded diagnostics -------------------------------------------------------------

def test_pid_and_delay_diagnostics_are_bounded_with_overflow_counts():
    probe = EtwWatchdogProbe(ROOT)
    for index in range(MAX_PID_DIAGNOSTICS + 10):
        probe.on_etw(etw(pid=1000 + index), received_at=10, wall_time=T)
    for _ in range(MAX_DELAY_SAMPLES):
        probe.on_etw(etw(pid=1000), received_at=10, wall_time=T)
    diagnostics = probe.diagnostics()
    assert len(probe.unique_reported_pids) == MAX_PID_DIAGNOSTICS
    assert probe.pid_diagnostics_overflow == 10
    assert len(probe.arrival_delay_ms) == MAX_DELAY_SAMPLES
    assert diagnostics["arrival_delay_samples_dropped"] == MAX_PID_DIAGNOSTICS + 10
    assert diagnostics["arrival_delay_count"] == MAX_PID_DIAGNOSTICS + 10 + MAX_DELAY_SAMPLES


# --- candidate process context -------------------------------------------------------

class FakeCollector:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def __call__(self, pid, **kwargs):
        self.calls.append((pid, kwargs))
        if isinstance(self.result, Exception):
            raise self.result
        return dict(self.result, pid=pid)


def _raw(create_time, **extra):
    raw = {"name": "writer.exe", "executable": r"C:\Tools\writer.exe", "parent_pid": 900,
           "create_time": create_time, "status": "available", "identity_verified": True,
           "missing": [], "collected_at": T.timestamp() + 0.5}
    raw.update(extra)
    return raw


def test_context_is_snapshotted_once_without_command_line_and_never_proves_identity():
    collector = FakeCollector(_raw(T.timestamp() - 60))
    cache = CandidateProcessContextCache(collector=collector)
    cache.prefetch(22208, T)
    cache.prefetch(22208, T + timedelta(seconds=1))
    assert collector.calls == [(22208, {"include_command_line": False})]
    context = cache.describe(22208, T)
    assert context["status"] == "available"
    assert context["metadata_identity_stable"] is True
    assert context["pid_relation_to_event"] == "created_before_event"
    assert context["event_time_identity"] == "not_established"
    assert context["snapshot_delay_ms"] == pytest.approx(500.0)
    assert "command" not in " ".join(context)
    validate_context(context, (22208,))


def test_process_created_after_the_event_is_flagged_as_pid_reuse():
    cache = CandidateProcessContextCache(collector=FakeCollector(_raw(T.timestamp() + 5)))
    cache.prefetch(22208, T)
    assert cache.describe(22208, T)["pid_relation_to_event"] == "created_after_event"
    assert relation_to_event(None, T) == "unknown"


def test_system_pids_cache_bounds_and_collector_failures():
    collector = FakeCollector(_raw(T.timestamp() - 1))
    cache = CandidateProcessContextCache(max_entries=1, collector=collector)
    cache.prefetch(4, T)
    cache.prefetch(0, T)
    assert collector.calls == []
    cache.prefetch(100, T)
    cache.prefetch(200, T)
    assert cache.cache_full_skips == 1
    assert cache.describe(200, T)["status"] == "not_collected_cache_full"
    failing = CandidateProcessContextCache(collector=FakeCollector(PermissionError("denied")))
    failing.prefetch(300, T)
    assert failing.describe(300, T)["status"] == "unavailable"


def test_user_profile_prefix_is_redacted_from_executable_paths():
    from pathlib import Path
    home = str(Path.home())
    cache = CandidateProcessContextCache(collector=FakeCollector(
        _raw(T.timestamp() - 1, executable=home + os.sep + "Apps" + os.sep + "tool.exe")))
    cache.prefetch(500, T)
    executable = cache.describe(500, T)["executable"]
    assert executable.startswith("%USERPROFILE%")
    assert home not in executable


def test_validate_context_refuses_identity_claims_and_foreign_pids():
    cache = CandidateProcessContextCache(collector=FakeCollector(_raw(T.timestamp() - 1)))
    cache.prefetch(22208, T)
    good = cache.describe(22208, T)
    with pytest.raises(ValueError, match="not an unverified candidate"):
        validate_context(good, (1234,))
    for change in ({"event_time_identity": "established"}, {"verified": True},
                   {"metadata_identity_stable": "yes"}, {"status": "trusted"}):
        bad = {**good, **change}
        with pytest.raises(ValueError):
            validate_context(bad, (22208,))


def test_real_psutil_metadata_for_this_process_without_command_line():
    context = collect_process_context(os.getpid(), include_command_line=False)
    assert context["status"] in {"available", "partial"}
    assert context["command_line_available"] is None
    assert "command_line" not in context["missing"]
    assert context["identity_verified"] is True  # metadata stability only


def test_real_exited_process_is_reported_unavailable():
    child = subprocess.Popen([sys.executable, "-c", "pass"])
    child.wait(timeout=30)
    cache = CandidateProcessContextCache()
    cache.prefetch(child.pid, datetime.now(timezone.utc))
    context = cache.describe(child.pid, datetime.now(timezone.utc))
    # The PID may already be reused by an unrelated process; either way the
    # snapshot must not claim event-time identity.
    assert context["event_time_identity"] == "not_established"
    if context["status"] in {"available", "partial"}:
        assert context["pid_relation_to_event"] in {"created_after_event", "created_before_event"}
    else:
        assert context["status"] in {"unavailable", "identity_changed"}


def test_probe_prefetches_context_and_attaches_it_to_candidates():
    collector = FakeCollector(_raw(T.timestamp() - 30))
    cache = CandidateProcessContextCache(collector=collector)
    matches = []
    probe = EtwWatchdogProbe(ROOT, on_match=matches.append, context_cache=cache)
    probe.on_etw(etw(pid=4), received_at=10)
    probe.on_etw(etw(pid=22208, offset=0.1), received_at=10)
    probe.on_etw(etw(pid=31337, offset=0.2), received_at=10)
    probe.on_folder(folder(), received_at=10.3)
    probe.finish(received_at=10.4)
    evidence = matches[0].evidence
    assert evidence.status == "multiple_unverified_pids"
    assert [c["pid"] for c in evidence.candidate_process_context] == [22208, 31337]
    assert {c["event_time_identity"] for c in evidence.candidate_process_context} == {"not_established"}
    assert sorted(pid for pid, _ in collector.calls) == [22208, 31337]  # never PID 4
