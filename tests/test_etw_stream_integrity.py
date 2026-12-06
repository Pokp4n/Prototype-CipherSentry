"""M5: schema-2 ETW stream framing, input bounds, provenance and integrity states.

Pure tests: no ETW session, no elevation, no file I/O.
"""
from __future__ import annotations

import io
import json
from datetime import datetime, timedelta, timezone

import pytest

from ciphersentry.etw_stream import (
    MAX_LINE_CHARS, EtwStreamSession, SessionEnd, SessionStart, iter_bounded_lines,
    parse_stream_line, parse_stream_record,
)

ROOT = r"C:\Approved\Root"
SID = "0123456789abcdef0123456789abcdef"
NOW = datetime(2026, 12, 5, 8, 0, tzinfo=timezone.utc)


def _clock():
    return NOW


def start(*, sid=SID, root=ROOT, mode="live", duration=45, started=NOW, **extra):
    record = {"schema": 2, "kind": "session_start", "session_id": sid, "collector": "LiveEtwStreamer",
              "collector_version": "m5.1", "mode": mode, "root": root,
              "duration_seconds": 0 if mode == "self_test" else duration,
              "operations": ["Write"], "started_utc": started.isoformat()}
    record.update(extra)
    return json.dumps(record)


def write(seq, *, sid=SID, pid=22208, path=ROOT + r"\docs\report.txt", **extra):
    stamp = (NOW + timedelta(milliseconds=seq)).isoformat()
    record = {"schema": 2, "kind": "Write", "session_id": sid, "seq": seq, "event_time_utc": stamp,
              "callback_time_utc": stamp, "reported_pid": pid, "file_key": "0x0000000000000001",
              "file_object": "0x0000000000000002", "io_size": 25, "filename": path,
              "details": "reader-prior-key-candidate"}
    record.update(extra)
    return json.dumps(record)


def end(*, sid=SID, status="completed", last=2, emitted=2, dropped=0, lost=0,
        source="TraceEventSession.EventsLost", failure=None, **extra):
    record = {"schema": 2, "kind": "session_end", "session_id": sid, "status": status,
              "last_write_seq": last, "writes_emitted": emitted, "queue_dropped": dropped,
              "total_write_callbacks": 100, "unnamed_write_callbacks": 40,
              "out_of_scope_write_callbacks": 58, "events_lost": lost, "events_lost_source": source,
              "name_cache_resets": 0, "failure": failure, "ended_utc": NOW.isoformat()}
    record.update(extra)
    return json.dumps(record)


def session(source_kind="live_pipe"):
    return EtwStreamSession(ROOT, source_kind, clock=_clock)


def feed_all(s, lines):
    for line in lines:
        s.feed(line)
    s.finish_eof()
    return s


# --- complete, healthy and lossy sessions ------------------------------------

def test_complete_live_session_reports_counts_but_never_verified_attribution():
    s = feed_all(session(), [start(), write(1), write(2), end()])
    status = s.status()
    assert status["state"] == "completed"
    assert status["provenance"] == "collector_reported_live"  # a claim, not verification
    assert status["writes_received"] == 2 and status["sequence_gaps"] == 0
    assert status["kernel_loss_status"] == "reported_zero"
    assert status["known_gaps"] == []
    assert "verified" not in json.dumps(status)


def test_zero_queue_drops_do_not_imply_zero_kernel_loss():
    s = session()
    s.feed(start())
    s.feed(write(1))
    assert s.queue_loss is False
    assert s.kernel_loss_status == "unknown_until_session_end"
    s.feed(end(last=1, emitted=1, lost=None, source="unavailable"))
    assert s.state == "completed"
    assert s.kernel_loss_status == "unavailable"  # never reported as zero


def test_queue_loss_is_detected_from_sequence_gaps_and_trailer():
    s = feed_all(session(), [start(), write(1), write(3), end(last=3, emitted=2, dropped=1)])
    assert s.state == "completed_with_loss"
    assert s.sequence_gaps == 1
    assert {"sequence_gap", "queue_loss"} <= set(s.known_gaps)


def test_trailing_dropped_records_are_reconciled_with_last_sequence():
    s = feed_all(session(), [start(), write(1), end(last=3, emitted=1, dropped=2)])
    assert s.state == "completed_with_loss"
    assert "queue_loss" in s.known_gaps


def test_kernel_event_loss_is_reported_not_invented():
    s = feed_all(session(), [start(), write(1), write(2), end(lost=7)])
    assert s.state == "completed_with_loss"
    assert s.kernel_loss_status == "reported_nonzero"
    assert s.status()["events_lost"] == 7
    assert "kernel_events_lost" in s.known_gaps


@pytest.mark.parametrize("status, state", [("failed", "collector_failed"), ("cancelled", "cancelled")])
def test_collector_failure_and_cancellation_are_distinct_states(status, state):
    failure = "TraceEventSession error" if status == "failed" else None
    s = feed_all(session(), [start(), write(1), write(2), end(status=status, failure=failure)])
    assert s.state == state
    assert f"stream_{state}" in s.known_gaps


def test_missing_trailer_is_incomplete_and_missing_start_is_no_session():
    s = feed_all(session(), [start(), write(1)])
    assert s.state == "incomplete"
    assert "stream_incomplete" in s.known_gaps
    empty = feed_all(session(), [])
    assert empty.state == "no_session_started"


def test_self_test_provenance_and_loss_semantics():
    s = feed_all(session(), [start(mode="self_test"), write(1), write(2, pid=4),
                            end(lost=None, source="not_applicable_self_test")])
    assert s.state == "completed"
    assert s.provenance == "synthetic_self_test"
    assert s.kernel_loss_status == "not_applicable"


@pytest.mark.parametrize("source_kind", ["replay_file", "test_fixture"])
def test_replayed_self_test_is_never_labelled_historical_or_live(source_kind):
    s = feed_all(session(source_kind), [start(mode="self_test"), write(1), write(2),
                                       end(lost=None, source="not_applicable_self_test")])
    assert s.provenance == "synthetic_self_test"


def test_self_test_cannot_claim_a_kernel_measurement():
    s = session()
    s.feed(start(mode="self_test"))
    with pytest.raises(ValueError, match="Self-test"):
        s.feed(end(last=0, emitted=0))
    assert s.state == "rejected"


# --- provenance: replay must not masquerade as live ----------------------------

def test_live_pipe_rejects_a_stale_session_start():
    s = session("live_pipe")
    with pytest.raises(ValueError, match="not current"):
        s.feed(start(started=NOW - timedelta(days=18)))
    assert s.state == "rejected"


def test_replay_file_accepts_old_capture_but_labels_it_historical():
    s = feed_all(session("replay_file"), [start(started=NOW - timedelta(days=18)), write(1), write(2), end()])
    assert s.state == "completed"
    assert s.provenance == "historical_replay"


def test_legacy_schema1_stream_is_accepted_with_unknown_integrity():
    legacy = {"schema": 1, "kind": "Write", "event_time_utc": NOW.isoformat(),
              "callback_time_utc": NOW.isoformat(), "reported_pid": 22208,
              "file_key": "0x1", "file_object": "0x2", "io_size": 3,
              "filename": ROOT + r"\a.txt", "details": "no-reader-prior-key-candidate"}
    s = feed_all(session(), [json.dumps(legacy)])
    assert s.state == "legacy_schema1_ended_unverified"
    assert s.provenance == "legacy_schema1_unframed"
    assert "integrity_unknown_legacy_schema" in s.known_gaps
    assert s.kernel_loss_status == "unavailable_legacy_schema"
    with pytest.raises(ValueError, match="after the stream ended"):
        s.feed(start())
    mixed = session()
    mixed.feed(json.dumps(legacy))
    with pytest.raises(ValueError, match="schema-1 stream"):
        mixed.feed(start())


# --- fail closed on hostile or inconsistent input ------------------------------

@pytest.mark.parametrize("lines, message", [
    ([start(root=r"C:\Other\Root")], "does not match"),
    ([start(), write(1, path=r"C:\Users\someone\secret.txt")], "outside its declared root"),
    ([start(), write(1, sid="f" * 32)], "different collector session"),
    ([write(1)], "before session_start"),
    ([start(), start()], "Duplicate session_start"),
    ([start(), write(2), write(2)], "Non-increasing"),
    ([start(), write(1), end(last=1, emitted=1), write(2)], "after the stream ended"),
    ([start(), write(1), end(last=1, emitted=2)], "write count"),
    ([start(), write(1), write(3), end(last=3, emitted=2, dropped=0)], "inconsistent|do not match"),
    ([start(), end(last=0, emitted=0, lost=None, source="TraceEventSession.EventsLost")], "events_lost"),
    ([start(), end(last=0, emitted=0, lost=3, source="unavailable")], "null"),
    ([start(), json.dumps({"schema": 3, "kind": "Write"})], "Unsupported ETW stream schema"),
    ([start(), json.dumps({"schema": 2, "kind": "ProcessStop"})], "Unsupported ETW record kind"),
    ([start(), write(1, reported_pid=True)], "integer"),
    ([start(), write(1, extra="x")], "unexpected fields"),
    ([start(operations=["Write", "Delete"])], "Only Write"),
    ([start(mode="live", duration=0)], "duration"),
    ([start(collector="OtherTool")], "Unknown ETW collector"),
    ([start(), "   "], "Blank"),
])
def test_invalid_records_reject_the_stream(lines, message):
    s = session()
    with pytest.raises(ValueError, match=message):
        for line in lines:
            s.feed(line)
    assert s.state == "rejected"
    with pytest.raises(ValueError, match="already rejected"):
        s.feed(write(9))


def test_duplicate_json_fields_are_rejected_before_use():
    duplicate = start()[:-1] + ', "root": "C:\\\\Other"}'
    with pytest.raises(ValueError, match="Duplicate"):
        parse_stream_record(duplicate)


def test_schema1_parser_still_rejects_schema2_records():
    with pytest.raises(ValueError):
        parse_stream_line(write(1))
    assert isinstance(parse_stream_record(start()), SessionStart)
    assert isinstance(parse_stream_record(end()), SessionEnd)


class _CountingReader(io.StringIO):
    def __init__(self, text):
        super().__init__(text)
        self.max_request = 0

    def readline(self, size=-1):
        self.max_request = max(self.max_request, size)
        return super().readline(size)


def test_oversized_line_is_refused_without_buffering_it():
    huge = "x" * (MAX_LINE_CHARS * 4) + "\n"
    reader = _CountingReader(start() + "\n" + huge)
    lines = iter_bounded_lines(reader)
    assert next(lines).startswith('{"schema": 2')
    with pytest.raises(ValueError, match="size limit"):
        next(lines)
    assert reader.max_request == MAX_LINE_CHARS + 1
    assert reader.tell() <= len(start()) + 1 + MAX_LINE_CHARS + 1  # rest never read


def test_mark_rejected_and_reader_failure_are_terminal():
    s = session()
    s.feed(start())
    s.reader_failed("OSError")
    assert s.state == "reader_failed"
    assert "stream_reader_failed" in s.known_gaps
    other = session()
    other.mark_rejected("oversize")
    assert other.state == "rejected"
