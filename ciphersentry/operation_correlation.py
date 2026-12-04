"""Operation and replacement correlation evidence (M3B Step 2). Unscored except by one opt-in experimental rule.

Watchdog reports path-level notifications. For a move it reports both the
source and the destination path, but before Step 2 an event kept only the
destination. This module keeps the observed relationships, bounded and
explicitly labelled:

- ``move_source`` is a **direct observation**: the move notification itself
  named that source path.
- ``history`` and ``destination.history`` are **inferred associations**: earlier
  events of this monitoring session for the same lexical path string, chained
  while consecutive observations are no more than ``window_seconds`` apart.
  Equal path strings are not proof of the same physical file, the same writer
  or a causal link.
- ``destination.cached_sample`` is the monitor's cached sample of the move
  destination (from the baseline or an earlier event). It is reported
  separately and never replaces the event's before/after entropy. A cached
  sample does not prove that the destination existed at the instant of the move.

No association is made from temporal adjacency alone: different paths are
related only by an explicit move notification. Related operations are not
suspicious in themselves (applications save documents by writing a temporary
file and moving it over the original). A missing history is unknown evidence,
never evidence of benign or malicious activity. Nothing here contributes to a
risk score, an alert, a response or containment. The only reader that scores it
is the opt-in m3b-v2 rule operations-related-paths-v1 in ciphersentry/engine.py
(M3B Step 3B), never m3-v1. It performs no file I/O.
See docs/OPERATION_CORRELATION_EVIDENCE.md.
"""
from __future__ import annotations

import math
from collections import OrderedDict
from dataclasses import dataclass

FORMAT = "operation-correlation-v1"
COLLECTOR = "folder-monitor"
OPERATIONS = frozenset({"created", "modified", "deleted", "moved"})

# Why a history side is absent.
NOT_OBSERVED = "not-observed"  # no record for the path in this session (or removed by the capacity limit)
EXPIRED = "expired"            # the last observation is older than the window
OUT_OF_ORDER = "out-of-order"  # the record is newer than this observation (clock step or reordering)
HISTORY_MISSING = frozenset({NOT_OBSERVED, EXPIRED, OUT_OF_ORDER})

# Computed, never supplied.
MOVE_ONTO_OBSERVED = "move-onto-previously-observed-path"
MOVE_WITHOUT_STATE = "move-to-path-without-observed-state"
REPEAT = "repeat-observation-of-path"
NO_RECENT = "no-recent-observation-of-path"
RELATIONSHIPS = frozenset({MOVE_ONTO_OBSERVED, MOVE_WITHOUT_STATE, REPEAT, NO_RECENT})

MIN_WINDOW_SECONDS, MAX_WINDOW_SECONDS = 0.1, 300.0  # the RiskConfig window range
MAX_PATH_CHARS = 32_767           # Windows extended-length path limit
MAX_OBSERVATIONS = 1_000_000      # per-path counter saturates here
MAX_AGE_SECONDS = 1e9
MAX_FILE_SIZE = 2**63 - 1
AGE_DECIMALS = 3                  # ages are stored in milliseconds of precision
_AGE_TOLERANCE = 0.5 * 10 ** -AGE_DECIMALS


def _number(value) -> bool:
    return type(value) in (int, float) and math.isfinite(value)


def _check_path(value, name: str) -> None:
    if type(value) is not str or not value or len(value) > MAX_PATH_CHARS or "\x00" in value:
        raise ValueError(f"operation_correlation {name} must be a nonempty path string without NUL")


def _exact(value, keys: set, name: str) -> dict:
    if not isinstance(value, dict) or set(value) != keys:
        raise ValueError(f"operation_correlation {name} must be an object with exactly its fields")
    return value


@dataclass(frozen=True, slots=True)
class PathHistory:
    """Earlier emitted observations of one lexical path, chained within the window."""

    first_operation: str
    last_operation: str
    observations: int
    first_age_seconds: float
    last_age_seconds: float
    arrived_by_move_from: str | None = None

    def __post_init__(self):
        for name in ("first_operation", "last_operation"):
            value = getattr(self, name)
            if type(value) is not str or value not in OPERATIONS:
                raise ValueError(f"operation_correlation history.{name} is not a known operation")
        if type(self.observations) is not int or not 1 <= self.observations <= MAX_OBSERVATIONS:
            raise ValueError("operation_correlation history.observations is out of range")
        for name in ("first_age_seconds", "last_age_seconds"):
            value = getattr(self, name)
            if not _number(value) or not 0 <= value <= MAX_AGE_SECONDS:
                raise ValueError(f"operation_correlation history.{name} must be a finite nonnegative number")
        if self.last_age_seconds > self.first_age_seconds:
            raise ValueError("operation_correlation history: the last observation cannot be older than the first")
        if self.observations == 1 and (self.first_operation != self.last_operation
                                       or self.first_age_seconds != self.last_age_seconds):
            raise ValueError("operation_correlation history: one observation has one operation and one age")
        if self.arrived_by_move_from is not None:
            _check_path(self.arrived_by_move_from, "history.arrived_by_move_from")
            if self.first_operation != "moved":
                raise ValueError("operation_correlation history: only a move can bring a path in from another path")

    def to_dict(self) -> dict:
        return {"first_operation": self.first_operation, "last_operation": self.last_operation,
                "observations": self.observations, "first_age_seconds": self.first_age_seconds,
                "last_age_seconds": self.last_age_seconds, "arrived_by_move_from": self.arrived_by_move_from}

    @classmethod
    def from_dict(cls, value, name: str) -> "PathHistory":
        data = _exact(value, {"first_operation", "last_operation", "observations", "first_age_seconds",
                              "last_age_seconds", "arrived_by_move_from"}, name)
        return cls(**data)


@dataclass(frozen=True, slots=True)
class CachedSample:
    """The monitor's cached whole-sample entropy and size for a move destination."""

    entropy: float
    file_size: int

    def __post_init__(self):
        if not _number(self.entropy) or not 0 <= self.entropy <= 8:
            raise ValueError("operation_correlation cached_sample.entropy must be between 0 and 8")
        if type(self.file_size) is not int or not 0 <= self.file_size <= MAX_FILE_SIZE:
            raise ValueError("operation_correlation cached_sample.file_size must be a nonnegative integer")

    def to_dict(self) -> dict:
        return {"entropy": self.entropy, "file_size": self.file_size}

    @classmethod
    def from_dict(cls, value) -> "CachedSample":
        return cls(**_exact(value, {"entropy", "file_size"}, "destination.cached_sample"))


def _check_history_pair(history, missing, name: str) -> None:
    if history is not None and not isinstance(history, PathHistory):
        raise ValueError(f"operation_correlation {name} must be a path history or null")
    if (history is None) == (missing is None):
        raise ValueError(f"operation_correlation {name} needs either a history or a missing reason")
    if missing is not None and (type(missing) is not str or missing not in HISTORY_MISSING):
        raise ValueError(f"Unknown operation_correlation {name}_missing reason")


@dataclass(frozen=True, slots=True)
class DestinationState:
    """What the monitor knew about a move destination path before the move."""

    cached_sample: CachedSample | None
    history: PathHistory | None
    history_missing: str | None = None

    def __post_init__(self):
        if self.cached_sample is not None and not isinstance(self.cached_sample, CachedSample):
            raise ValueError("operation_correlation destination.cached_sample must be a cached sample or null")
        _check_history_pair(self.history, self.history_missing, "destination.history")

    @property
    def previously_observed(self) -> bool:
        return self.cached_sample is not None or self.history is not None

    def to_dict(self) -> dict:
        return {"cached_sample": self.cached_sample.to_dict() if self.cached_sample is not None else None,
                "history": self.history.to_dict() if self.history is not None else None,
                "history_missing": self.history_missing}

    @classmethod
    def from_dict(cls, value) -> "DestinationState":
        data = _exact(value, {"cached_sample", "history", "history_missing"}, "destination")
        return cls(None if data["cached_sample"] is None else CachedSample.from_dict(data["cached_sample"]),
                   None if data["history"] is None else PathHistory.from_dict(data["history"], "destination.history"),
                   data["history_missing"])


@dataclass(frozen=True, slots=True)
class OperationCorrelation:
    """Operation-correlation evidence for one event. Immutable; ``relationship`` is computed.

    ``history`` describes the path the operation acted on: the event path, or
    for a move its source path. ``move_source`` and ``destination`` are present
    exactly for moves.
    """

    window_seconds: float
    move_source: str | None
    history: PathHistory | None
    history_missing: str | None = None
    destination: DestinationState | None = None

    def __post_init__(self):
        if not _number(self.window_seconds) or not MIN_WINDOW_SECONDS <= self.window_seconds <= MAX_WINDOW_SECONDS:
            raise ValueError("operation_correlation window_seconds must be between 0.1 and 300")
        if (self.move_source is None) != (self.destination is None):
            raise ValueError("operation_correlation move_source and destination are present together, for moves only")
        if self.move_source is not None:
            _check_path(self.move_source, "move_source")
        if self.destination is not None and not isinstance(self.destination, DestinationState):
            raise ValueError("operation_correlation destination must be a destination state or null")
        _check_history_pair(self.history, self.history_missing, "history")
        histories = [self.history] + ([self.destination.history] if self.destination is not None else [])
        for history in histories:
            if history is not None and history.last_age_seconds > self.window_seconds + _AGE_TOLERANCE:
                raise ValueError("operation_correlation history is older than its window")

    @property
    def relationship(self) -> str:
        if self.destination is not None:
            return MOVE_ONTO_OBSERVED if self.destination.previously_observed else MOVE_WITHOUT_STATE
        return REPEAT if self.history is not None else NO_RECENT

    def to_dict(self) -> dict:
        return {"format": FORMAT, "collector": COLLECTOR, "window_seconds": self.window_seconds,
                "move_source": self.move_source,
                "history": self.history.to_dict() if self.history is not None else None,
                "history_missing": self.history_missing,
                "destination": self.destination.to_dict() if self.destination is not None else None,
                "relationship": self.relationship}

    @classmethod
    def from_dict(cls, value) -> "OperationCorrelation":
        """Load untrusted evidence (exports, IPC). Strict: refuses anything inconsistent.

        A valid ``collector`` value is a provenance claim in the data, not proof
        of where the evidence came from.
        """
        data = _exact(value, {"format", "collector", "window_seconds", "move_source", "history",
                              "history_missing", "destination", "relationship"}, "evidence")
        if type(data["format"]) is not str or data["format"] != FORMAT:
            raise ValueError("Unsupported operation_correlation format")
        if type(data["collector"]) is not str or data["collector"] != COLLECTOR:
            raise ValueError("Unrecognised operation_correlation collector")
        evidence = cls(
            data["window_seconds"], data["move_source"],
            None if data["history"] is None else PathHistory.from_dict(data["history"], "history"),
            data["history_missing"],
            None if data["destination"] is None else DestinationState.from_dict(data["destination"]))
        if type(data["relationship"]) is not str or data["relationship"] != evidence.relationship:
            raise ValueError("operation_correlation relationship does not match its fields")
        return evidence


def _age(seconds: float) -> float:
    return round(min(max(0.0, seconds), MAX_AGE_SECONDS), AGE_DECIMALS)


class _Record:
    __slots__ = ("first_operation", "last_operation", "observations", "first_at", "last_at", "moved_from")

    def __init__(self, operation: str, at: float, moved_from: str | None = None):
        self.first_operation = self.last_operation = operation
        self.observations = 1
        self.first_at = self.last_at = at
        self.moved_from = moved_from


class CorrelationTracker:
    """Bounded per-path history of emitted observations for one monitoring session.

    At most ``capacity`` paths are kept, least recently updated first out.
    Removing a record whose last observation is still inside the window is
    counted in ``evicted`` (its later events then report ``not-observed``). Not
    thread-safe: used only by the monitor's consumer thread. No file I/O.
    """

    def __init__(self, window_seconds: float, capacity: int):
        if not _number(window_seconds) or not MIN_WINDOW_SECONDS <= window_seconds <= MAX_WINDOW_SECONDS:
            raise ValueError("Correlation window must be between 0.1 and 300 seconds")
        if type(capacity) is not int or capacity < 1:
            raise ValueError("Correlation capacity must be a positive integer")
        self.window_seconds = float(window_seconds)
        self.capacity = capacity
        self.evicted = 0
        self._records: OrderedDict[str, _Record] = OrderedDict()

    def __len__(self) -> int:
        return len(self._records)

    def _history(self, path: str, at: float) -> tuple[PathHistory | None, str | None]:
        record = self._records.get(path)
        if record is None:
            return None, NOT_OBSERVED
        if record.last_at > at:
            return None, OUT_OF_ORDER
        if at - record.last_at > self.window_seconds:
            return None, EXPIRED
        return PathHistory(record.first_operation, record.last_operation, record.observations,
                           _age(at - record.first_at), _age(at - record.last_at), record.moved_from), None

    def _record(self, path: str, operation: str, at: float, missing: str | None) -> None:
        if missing == OUT_OF_ORDER:
            return  # never rewrite a newer record with an older observation
        record = self._records.get(path)
        if missing is None and record is not None:
            record.last_operation = operation
            record.last_at = at
            record.observations = min(record.observations + 1, MAX_OBSERVATIONS)
        else:
            self._records[path] = _Record(operation, at)
        self._records.move_to_end(path)

    def _bound(self, at: float) -> None:
        while len(self._records) > self.capacity:
            _, record = self._records.popitem(last=False)
            if at - record.last_at <= self.window_seconds:
                self.evicted += 1

    def observe(self, operation: str, path: str, observed_at: float, *, move_source: str | None = None,
                destination_cached: tuple[float, int] | None = None) -> OperationCorrelation:
        """Evidence for one emitted event, then record it. ``move_source`` is given for moves only."""
        if operation not in OPERATIONS:
            raise ValueError("Unknown operation")
        moved = operation == "moved"
        if moved != (move_source is not None):
            raise ValueError("A move source is given exactly for moves")
        subject = move_source if moved else path
        history, missing = self._history(subject, observed_at)
        destination = None
        if moved:
            target_history, target_missing = self._history(path, observed_at)
            cached = CachedSample(*destination_cached) if destination_cached is not None else None
            destination = DestinationState(cached, target_history, target_missing)
        evidence = OperationCorrelation(self.window_seconds, move_source, history, missing, destination)
        self._record(subject, operation, observed_at, missing)
        if moved:
            # The destination path now names what arrived by the move; its earlier
            # history was reported above in ``destination`` and is not carried on.
            self._records[path] = _Record("moved", observed_at, move_source if move_source != path else None)
            self._records.move_to_end(path)
        self._bound(observed_at)
        return evidence
