"""Read-only, incremental JSON Lines consumer for experimental ETW write evidence.

This module does not start ETW, modify files, call RiskEngine, resolve process
identities, or authorize containment. The event-header PID is not verified
attribution to the originating writer.

Stream schemas (see docs/ETW_EVIDENCE_INTEGRITY.md):

* **Schema 2 (M5, current).** ``session_start`` -> ``Write`` records carrying
  the session id and a per-session sequence number -> ``session_end`` trailer
  with the collector's queue-drop count and the kernel session loss counter
  (``TraceEventSession.EventsLost``) or an explicit "unavailable".
* **Schema 1 (historical, Stage 5.5E).** Unframed ``Write`` records only. Still
  accepted for existing captures and tests, but labelled
  ``legacy_schema1_unframed``: there is no way to tell a complete schema-1
  stream from a truncated one, so its integrity is reported as unknown.

Every record is bounded before decoding, validated strictly and rejected
(fail closed) on any error. Zero queue drops never means zero kernel losses.
"""
from __future__ import annotations

import argparse
import json
import ntpath
import re
import sys
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Callable, Iterator, TextIO

from .etw_evidence import EtwWriteEvidence, _utc_timestamp, is_within_root, parse_write

SCHEMA_VERSION = 1  # Historical schema-1 Write record (kept for compatibility).
CURRENT_SCHEMA = 2
SUPPORTED_SCHEMAS = frozenset({1, 2})
MAX_LINE_CHARS = 65536
MAX_ROOT_CHARS = 1024
MAX_DURATION_SECONDS = 600
MAX_COUNTER = 2**53  # Bound counters to exactly representable JSON integers.
WRITE_FIELDS = frozenset({
    "schema", "kind", "event_time_utc", "callback_time_utc", "reported_pid",
    "file_key", "file_object", "io_size", "filename", "details",
})
WRITE_FIELDS_V2 = WRITE_FIELDS | {"session_id", "seq"}
START_FIELDS_V2 = frozenset({
    "schema", "kind", "session_id", "collector", "collector_version", "mode", "root",
    "duration_seconds", "operations", "started_utc",
})
END_FIELDS_V2 = frozenset({
    "schema", "kind", "session_id", "status", "last_write_seq", "writes_emitted", "queue_dropped",
    "total_write_callbacks", "unnamed_write_callbacks", "out_of_scope_write_callbacks",
    "events_lost", "events_lost_source", "name_cache_resets", "failure", "ended_utc",
})
SESSION_ID = re.compile(r"^[0-9a-f]{32}$")
VERSION_TEXT = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
END_STATUSES = frozenset({"completed", "cancelled", "failed"})
LOSS_SOURCES = frozenset({"TraceEventSession.EventsLost", "unavailable", "not_applicable_self_test"})

# Where the caller obtained the stream. Provenance is derived from this AND the
# collector's own mode claim; neither is independent proof of a live capture.
SOURCE_KINDS = frozenset({"live_pipe", "replay_file", "test_fixture"})
# A live pipe must start with a *current* session_start. An older one means a
# saved capture is being replayed and must be labelled as a replay instead.
LIVE_START_MAX_SKEW_SECONDS = 120.0


@dataclass(frozen=True)
class StreamSummary:
    write_events_received: int
    named_writes_in_root: int
    system_pid_writes_in_root: int
    non_system_pid_writes_in_root: int
    reader_prior_candidates_in_root: int


@dataclass(frozen=True)
class SessionStart:
    session_id: str
    collector: str
    collector_version: str
    mode: str
    root: str
    duration_seconds: int
    started_utc: datetime


@dataclass(frozen=True)
class SessionEnd:
    session_id: str
    status: str
    last_write_seq: int
    writes_emitted: int
    queue_dropped: int
    total_write_callbacks: int
    unnamed_write_callbacks: int
    out_of_scope_write_callbacks: int
    events_lost: int | None
    events_lost_source: str
    name_cache_resets: int
    failure: str | None
    ended_utc: datetime


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON field: {key}")
        result[key] = value
    return result


def _decode(line: str) -> dict:
    if not isinstance(line, str):
        raise ValueError("ETW JSONL record must be text")
    if len(line) > MAX_LINE_CHARS:
        raise ValueError("ETW JSONL record exceeds size limit")
    try:
        record = json.loads(line, object_pairs_hook=_unique_object)
    except (json.JSONDecodeError, TypeError, RecursionError) as exc:
        raise ValueError("Invalid ETW JSONL record") from exc
    if not isinstance(record, dict):
        raise ValueError("ETW JSONL record must be an object")
    return record


def _counter(record: dict, name: str, *, minimum: int = 0) -> int:
    value = record[name]
    if type(value) is not int or not minimum <= value <= MAX_COUNTER:
        raise ValueError(f"{name} must be a bounded non-negative JSON integer")
    return value


def _session_id(record: dict) -> str:
    value = record["session_id"]
    if not isinstance(value, str) or not SESSION_ID.fullmatch(value):
        raise ValueError("session_id must be 32 lowercase hexadecimal characters")
    return value


def _write_from_record(record: dict) -> EtwWriteEvidence:
    if record["kind"] != "Write":
        raise ValueError("Only Write evidence is accepted")
    for name in ("reported_pid", "io_size"):
        if type(record[name]) is not int:
            raise ValueError(f"{name} must be a JSON integer")
    for name in ("event_time_utc", "callback_time_utc", "file_key", "file_object", "details"):
        if not isinstance(record[name], str):
            raise ValueError(f"{name} must be a string")
    if record["filename"] is not None and not isinstance(record["filename"], str):
        raise ValueError("filename must be a string or null")
    row = {key: (str(record[key]) if key in {"reported_pid", "io_size"} else record[key])
           for key in WRITE_FIELDS if key != "schema"}
    return parse_write(row)


def parse_stream_line(line: str) -> EtwWriteEvidence:
    """Strictly validate one historical schema-1 Write record. Fail closed.

    Kept unchanged for existing schema-1 captures; use ``parse_stream_record``
    or ``EtwStreamSession`` for schema-2 framed streams.
    """
    record = _decode(line)
    if set(record) != WRITE_FIELDS:
        raise ValueError("ETW JSONL record has missing or unexpected fields")
    if type(record["schema"]) is not int or record["schema"] != SCHEMA_VERSION:
        raise ValueError("Unsupported ETW stream schema")
    return _write_from_record(record)


def parse_stream_record(line: str) -> EtwWriteEvidence | SessionStart | SessionEnd:
    """Validate one schema-1 Write or schema-2 start/Write/end record. Fail closed."""
    record = _decode(line)
    schema = record.get("schema")
    if type(schema) is not int or schema not in SUPPORTED_SCHEMAS:
        raise ValueError("Unsupported ETW stream schema")
    if schema == 1:
        return parse_stream_line(line)
    kind = record.get("kind")
    if kind == "Write":
        if set(record) != WRITE_FIELDS_V2:
            raise ValueError("ETW Write record has missing or unexpected fields")
        session = _session_id(record)
        seq = _counter(record, "seq", minimum=1)
        return replace(_write_from_record(record), session_id=session, seq=seq)
    if kind == "session_start":
        if set(record) != START_FIELDS_V2:
            raise ValueError("ETW session_start record has missing or unexpected fields")
        if record["collector"] != "LiveEtwStreamer":
            raise ValueError("Unknown ETW collector")
        version = record["collector_version"]
        if not isinstance(version, str) or not VERSION_TEXT.fullmatch(version):
            raise ValueError("Invalid collector_version")
        mode = record["mode"]
        if mode not in {"live", "self_test"}:
            raise ValueError("Invalid collector mode")
        root = record["root"]
        if (not isinstance(root, str) or not root or len(root) > MAX_ROOT_CHARS or "\x00" in root
                or not ntpath.isabs(root) or root.startswith("\\\\")):
            raise ValueError("session root must be an absolute local Windows path")
        duration = record["duration_seconds"]
        allowed = range(0, 1) if mode == "self_test" else range(1, MAX_DURATION_SECONDS + 1)
        if type(duration) is not int or duration not in allowed:
            raise ValueError("Invalid duration_seconds for the collector mode")
        if record["operations"] != ["Write"]:
            raise ValueError("Only Write operations are supported by this collector")
        if not isinstance(record["started_utc"], str):
            raise ValueError("started_utc must be a string")
        return SessionStart(_session_id(record), "LiveEtwStreamer", version, mode,
                            root, duration, _utc_timestamp(record["started_utc"]))
    if kind == "session_end":
        if set(record) != END_FIELDS_V2:
            raise ValueError("ETW session_end record has missing or unexpected fields")
        status = record["status"]
        if status not in END_STATUSES:
            raise ValueError("Invalid session status")
        lost = record["events_lost"]
        source = record["events_lost_source"]
        if source not in LOSS_SOURCES:
            raise ValueError("Invalid events_lost_source")
        if source == "TraceEventSession.EventsLost":
            if type(lost) is not int or not 0 <= lost <= MAX_COUNTER:
                raise ValueError("events_lost must be a bounded non-negative integer")
        elif lost is not None:
            raise ValueError("events_lost must be null when the loss counter is unavailable")
        failure = record["failure"]
        if failure is not None and (not isinstance(failure, str) or not 0 < len(failure) <= 256
                                    or not failure.isprintable()):
            raise ValueError("failure must be null or short printable text")
        if not isinstance(record["ended_utc"], str):
            raise ValueError("ended_utc must be a string")
        return SessionEnd(
            _session_id(record), status, _counter(record, "last_write_seq"),
            _counter(record, "writes_emitted"), _counter(record, "queue_dropped"),
            _counter(record, "total_write_callbacks"), _counter(record, "unnamed_write_callbacks"),
            _counter(record, "out_of_scope_write_callbacks"), lost, source,
            _counter(record, "name_cache_resets"), failure, _utc_timestamp(record["ended_utc"]),
        )
    raise ValueError("Unsupported ETW record kind")


def iter_bounded_lines(source: TextIO, max_chars: int = MAX_LINE_CHARS) -> Iterator[str]:
    """Yield lines without ever buffering more than ``max_chars + 1`` characters.

    An oversized line raises ValueError *before* the rest of it is read, so a
    hostile or broken producer cannot make the reader retain an unbounded line.
    A final line without a newline is yielded (the caller decides if EOF there
    is acceptable; ``EtwStreamSession`` treats a missing trailer as incomplete).
    """
    if type(max_chars) is not int or not 1 <= max_chars <= MAX_LINE_CHARS:
        raise ValueError("max_chars out of range")
    while True:
        line = source.readline(max_chars + 1)
        if not line:
            return
        if len(line) > max_chars and not line.endswith("\n"):
            raise ValueError("ETW JSONL record exceeds size limit")
        yield line


# Integrity states (docs/ETW_EVIDENCE_INTEGRITY.md). They describe the
# telemetry stream only; they never describe who wrote a file.
AWAITING_START = "awaiting_start"
ACTIVE = "active"
LEGACY_ACTIVE = "legacy_schema1_unframed"
COMPLETED = "completed"
COMPLETED_WITH_LOSS = "completed_with_loss"
CANCELLED = "cancelled"
COLLECTOR_FAILED = "collector_failed"
INCOMPLETE = "incomplete"
NO_SESSION = "no_session_started"
REJECTED = "rejected"
READER_FAILED = "reader_failed"
LEGACY_ENDED = "legacy_schema1_ended_unverified"
FINAL_STATES = frozenset({COMPLETED, COMPLETED_WITH_LOSS, CANCELLED, COLLECTOR_FAILED,
                          INCOMPLETE, NO_SESSION, REJECTED, READER_FAILED, LEGACY_ENDED})


@dataclass
class EtwStreamSession:
    """Track one collector stream's lifecycle and integrity, fail closed.

    ``expected_root`` is the approved monitoring root of the consumer; a
    collector session for any other root is rejected. ``source_kind`` records
    how the stream was obtained (live pipe, replay file, or test fixture).
    """

    expected_root: str
    source_kind: str = "live_pipe"
    state: str = AWAITING_START
    start: SessionStart | None = None
    end: SessionEnd | None = None
    schema: int | None = None
    writes_received: int = 0
    writes_in_root: int = 0
    last_seq: int = 0
    sequence_gaps: int = 0
    reason: str = ""
    clock: Callable[[], datetime] = field(default=lambda: datetime.now(timezone.utc), repr=False)
    _root: str = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.expected_root, str) or not ntpath.isabs(self.expected_root):
            raise ValueError("expected_root must be an absolute Windows path")
        if self.source_kind not in SOURCE_KINDS:
            raise ValueError("Unknown stream source kind")
        self._root = ntpath.normcase(ntpath.normpath(self.expected_root))

    # -- derived descriptions ------------------------------------------------
    @property
    def session_id(self) -> str | None:
        return self.start.session_id if self.start else None

    @property
    def provenance(self) -> str:
        """How much the consumer can say about the stream's origin (never 'verified')."""
        if self.schema == 1:
            return "legacy_schema1_unframed"
        if self.start is not None and self.start.mode == "self_test":
            # Synthetic stays synthetic however it is delivered (pipe, file or fixture).
            return "synthetic_self_test"
        if self.source_kind == "replay_file":
            return "historical_replay"
        if self.source_kind == "test_fixture":
            return "test_fixture"
        if self.start is None:
            return "unknown"
        return "synthetic_self_test" if self.start.mode == "self_test" else "collector_reported_live"

    @property
    def queue_loss(self) -> bool:
        return self.sequence_gaps > 0 or bool(self.end and self.end.queue_dropped)

    @property
    def kernel_loss_status(self) -> str:
        """Kernel/provider loss is known only from the trailer, if at all."""
        if self.schema == 1:
            return "unavailable_legacy_schema"
        if self.end is None:
            return "unknown_until_session_end"
        if self.end.events_lost is None:
            return "unavailable" if self.end.events_lost_source == "unavailable" else "not_applicable"
        return "reported_zero" if self.end.events_lost == 0 else "reported_nonzero"

    @property
    def known_gaps(self) -> tuple[str, ...]:
        gaps = []
        if self.sequence_gaps:
            gaps.append("sequence_gap")
        if self.end and self.end.queue_dropped:
            gaps.append("queue_loss")
        if self.end and self.end.events_lost:
            gaps.append("kernel_events_lost")
        if self.state in {INCOMPLETE, REJECTED, READER_FAILED, COLLECTOR_FAILED, CANCELLED, NO_SESSION}:
            gaps.append(f"stream_{self.state}")
        if self.state == AWAITING_START:
            gaps.append("stream_not_started")
        if self.schema == 1:
            gaps.append("integrity_unknown_legacy_schema")
        return tuple(gaps)

    def status(self) -> dict:
        """A JSON-serializable integrity snapshot for the audit trail."""
        end = self.end
        return {
            "state": self.state,
            "provenance": self.provenance,
            "session_id": self.session_id,
            "schema": self.schema,
            "collector_version": self.start.collector_version if self.start else None,
            "mode": self.start.mode if self.start else None,
            "duration_seconds": self.start.duration_seconds if self.start else None,
            "writes_received": self.writes_received,
            "writes_in_root": self.writes_in_root,
            "last_seq": self.last_seq,
            "sequence_gaps": self.sequence_gaps,
            "queue_dropped": end.queue_dropped if end else None,
            "events_lost": end.events_lost if end else None,
            "events_lost_source": end.events_lost_source if end else None,
            "kernel_loss_status": self.kernel_loss_status,
            "unnamed_write_callbacks": end.unnamed_write_callbacks if end else None,
            "out_of_scope_write_callbacks": end.out_of_scope_write_callbacks if end else None,
            "name_cache_resets": end.name_cache_resets if end else None,
            "collector_status": end.status if end else None,
            "known_gaps": list(self.known_gaps),
            "reason": self.reason[:300],
        }

    # -- lifecycle -----------------------------------------------------------
    def _reject(self, reason: str) -> None:
        self.state = REJECTED
        self.reason = reason
        raise ValueError(reason)

    def feed(self, line: str) -> EtwWriteEvidence | SessionStart | SessionEnd:
        """Validate one record in order; returns it. Raises (and rejects) on error."""
        if self.state in FINAL_STATES:
            if self.state == REJECTED:
                raise ValueError("ETW stream already rejected: " + self.reason)
            self._reject("Record received after the stream ended")
        if not line.strip():
            self._reject("Blank ETW JSONL record")
        try:
            record = parse_stream_record(line)
        except ValueError as exc:
            self._reject(f"Invalid ETW record: {exc}")
        if isinstance(record, EtwWriteEvidence) and record.session_id is None:
            # Schema-1 historical stream: unframed, integrity unknown.
            if self.schema == 2:
                self._reject("Schema-1 record inside a schema-2 session")
            self.schema = 1
            self.state = LEGACY_ACTIVE
            return self._accept_write(record)
        if self.schema == 1:
            self._reject("Schema-2 record inside a schema-1 stream")
        self.schema = 2
        if isinstance(record, SessionStart):
            if self.state != AWAITING_START:
                self._reject("Duplicate session_start")
            if ntpath.normcase(ntpath.normpath(record.root)) != self._root:
                self._reject("Collector root does not match the approved monitoring root")
            if self.source_kind == "live_pipe":
                skew = abs((self.clock() - record.started_utc).total_seconds())
                if skew > LIVE_START_MAX_SKEW_SECONDS:
                    self._reject("session_start is not current; replay saved captures in replay mode")
            self.start = record
            self.state = ACTIVE
            return record
        if self.state != ACTIVE or self.start is None:
            self._reject("Record before session_start")
        if record.session_id != self.start.session_id:
            self._reject("Record from a different collector session")
        if isinstance(record, SessionEnd):
            self._finish_with_trailer(record)
            return record
        if record.seq <= self.last_seq:
            self._reject("Non-increasing ETW sequence number")
        self.sequence_gaps += record.seq - self.last_seq - 1
        self.last_seq = record.seq
        if not is_within_root(record.filename, self._root):
            self._reject("Collector emitted a write outside its declared root")
        return self._accept_write(record)

    def _accept_write(self, record: EtwWriteEvidence) -> EtwWriteEvidence:
        self.writes_received += 1
        if is_within_root(record.filename, self._root):
            self.writes_in_root += 1
        return record

    def _finish_with_trailer(self, end: SessionEnd) -> None:
        if end.last_write_seq < self.last_seq:
            self._reject("Trailer sequence is lower than records received")
        if end.writes_emitted != self.writes_received:
            self._reject("Trailer write count does not match records received")
        if end.last_write_seq != end.writes_emitted + end.queue_dropped:
            self._reject("Trailer counts are inconsistent")
        if self.sequence_gaps + (end.last_write_seq - self.last_seq) != end.queue_dropped:
            self._reject("Sequence gaps do not match the reported queue drops")
        if self.start and self.start.mode == "self_test" and end.events_lost_source != "not_applicable_self_test":
            self._reject("Self-test trailer must not claim a kernel loss measurement")
        if self.start and self.start.mode == "live" and end.events_lost_source == "not_applicable_self_test":
            self._reject("Live trailer cannot use the self-test loss source")
        self.end = end
        if end.status == "failed":
            self.state = COLLECTOR_FAILED
            self.reason = end.failure or "collector reported failure"
        elif end.status == "cancelled":
            self.state = CANCELLED
        elif end.queue_dropped or end.events_lost:
            self.state = COMPLETED_WITH_LOSS
        else:
            self.state = COMPLETED

    def finish_eof(self) -> None:
        """Record end of input. A missing trailer is an incomplete capture."""
        if self.state == AWAITING_START:
            self.state = NO_SESSION
            self.reason = "Input ended before any collector session started"
        elif self.state == ACTIVE:
            self.state = INCOMPLETE
            self.reason = "Input ended without a session_end trailer"
        elif self.state == LEGACY_ACTIVE:
            # Historical schema 1 cannot distinguish completion from truncation.
            self.state = LEGACY_ENDED
            self.reason = "Schema-1 stream ended; completeness cannot be determined"

    def mark_rejected(self, reason: str) -> None:
        """Reject the stream for a reason detected outside ``feed`` (e.g. oversize)."""
        if self.state not in FINAL_STATES:
            self.state = REJECTED
            self.reason = reason[:300]

    def reader_failed(self, reason: str) -> None:
        if self.state not in FINAL_STATES:
            self.state = READER_FAILED
            self.reason = reason[:300]


def consume_stream(source: TextIO, root: str, *, show_first: int = 5,
                   output: TextIO | None = None) -> StreamSummary:
    """Process JSONL incrementally, counting scoped observations only.

    Accepts schema-1 and schema-2 streams. A malformed record is an error, and
    the calling process should not use an incomplete summary for decisions.
    """
    if output is None:
        output = sys.stdout
    if not isinstance(root, str) or not ntpath.isabs(root):
        raise ValueError("Monitored root must be an absolute Windows path")
    if type(show_first) is not int or show_first < 0 or show_first > 50:
        raise ValueError("show_first must be an integer between 0 and 50")
    normalized_root = ntpath.normcase(ntpath.normpath(root))
    total = scoped = system = nonsystem = candidates = shown = 0
    seen_schema: int | None = None
    lines = iter_bounded_lines(source)
    line_number = 0
    while True:
        line_number += 1
        try:
            line = next(lines, None)
            if line is None:
                break
            if not line.strip():
                raise ValueError("Blank ETW JSONL record")
            event = parse_stream_record(line)
            if not isinstance(event, EtwWriteEvidence):
                seen_schema = 2
                continue
            schema = 1 if event.session_id is None else 2
            if seen_schema is not None and schema != seen_schema:
                raise ValueError("Mixed ETW stream schemas")
            seen_schema = schema
        except ValueError as exc:
            raise ValueError(f"Invalid ETW JSONL line {line_number}: {exc}") from exc
        total += 1
        if not is_within_root(event.filename, normalized_root):
            continue
        scoped += 1
        system += int(event.reported_pid == 4)
        nonsystem += int(event.process_attribution == "unverified_event_pid")
        candidates += int(event.reader_prior_key_candidate)
        if shown < show_first:
            shown += 1
            print(f"[LIVE observation {scoped}] filename={ntpath.basename(event.filename or '')!r} "
                  f"reported_pid={event.reported_pid} ({event.process_attribution}); "
                  f"callback_delay_ms={event.callback_delay_ms:.2f}",
                  file=output, flush=True)
    return StreamSummary(total, scoped, system, nonsystem, candidates)


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only ETW JSONL evidence receiver")
    parser.add_argument("--root", required=True, help="Monitored absolute Windows root")
    parser.add_argument("--show-first", type=int, default=5, help="Show first N in-scope observations (0-50)")
    args = parser.parse_args()
    print("=== CipherSentry: ETW evidence receiver (read-only) ===", flush=True)
    try:
        summary = consume_stream(sys.stdin, args.root, show_first=args.show_first)
    except (ValueError, UnicodeError, OSError) as exc:
        print(f"ETW stream rejected: {exc}", file=sys.stderr)
        return 2
    print("\n=== ETW Receiver Summary ===")
    print(f"Write records received: {summary.write_events_received}")
    print(f"Named writes in monitored root: {summary.named_writes_in_root}")
    print(f"System PID 4 writes in root: {summary.system_pid_writes_in_root}")
    print(f"Non-system event PIDs in root (UNVERIFIED): {summary.non_system_pid_writes_in_root}")
    print(f"Reader-prior FileKey candidates in root: {summary.reader_prior_candidates_in_root}")
    print("Risk scoring: NOT CONNECTED. Containment: DISABLED for ETW evidence.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
