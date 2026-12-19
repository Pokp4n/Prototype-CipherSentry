"""Configurable behavioural scoring. Numerical rules are development placeholders.

Scores are not malware probabilities. This module never controls a process: a
separate response policy must revalidate identity, provenance and permissions.
"""
from __future__ import annotations

import hashlib
import json
import math
import time
from bisect import bisect_left, bisect_right
from collections import Counter, deque
from copy import deepcopy
from dataclasses import asdict, dataclass, field, fields, replace
from functools import lru_cache
from pathlib import PurePosixPath, PureWindowsPath
from types import MappingProxyType
from typing import Mapping

from .block_entropy import BlockEvidence
from .chi_square import P_THRESHOLD as CHI_P_THRESHOLD, ChiSquareEvidence
from .file_header import HeaderEvidence
from .operation_correlation import OperationCorrelation

INDICATORS = ("frequency", "entropy", "operations", "spread", "context")
DEFAULT_WEIGHTS = {"frequency": 30, "entropy": 35, "operations": 25, "spread": 10, "context": 0}
INDICATOR_NAMES = {"frequency": "File modification frequency", "entropy": "Entropy change",
                   "operations": "Repeated operations", "spread": "Directory spread", "context": "Process context"}
# Level for an observation that arrived after its evidence window closed. It was
# never scored, so it must not be presented as a genuine Low assessment.
UNSCORED_LEVEL = "Unscored"

# Detection-rule versions. "m3-v1" is the rule set evaluated in the Milestone 3
# pilot and must never change behaviour. "m3b-v2" is the experimental container
# for M3B rules: it differs from m3-v1 only in the rules named in
# ``experimental_rules``, so each rule can be enabled, disabled and compared on
# its own. See docs/DETECTION_RULE_VERSIONS.md.
RULES_BASELINE = "m3-v1"
RULES_EXPERIMENTAL = "m3b-v2"
RULE_VERSIONS = MappingProxyType({
    RULES_BASELINE: "Milestone 3 baseline rules, evaluated in the M3 pilot. Frozen.",
    RULES_EXPERIMENTAL: "Experimental M3B rules. Identical to m3-v1 except for the rules in experimental_rules.",
})
# Name -> description of each opt-in experimental rule (M3B Step 3B). A rule is
# read only under m3b-v2 when it is named in experimental_rules; with no rule
# named, m3b-v2 scores exactly like m3-v1. Experimental rules are for alert-only
# evaluation: an assessment made with any of them is never eligible for a process
# action. See docs/DETECTION_RULE_VERSIONS.md.
RULE_CHI_SQUARE_TRANSITION = "entropy-chi-square-transition-v1"
RULE_RELATED_PATHS = "operations-related-paths-v1"
EXPERIMENTAL_RULES: Mapping[str, str] = MappingProxyType({
    RULE_CHI_SQUARE_TRANSITION:
        "Entropy indicator: also count distinct paths whose folder-monitor chi-square evidence moves from "
        "uniformity rejected (p <= 0.01) to not rejected (p > 0.01); the union with the Shannon paths uses "
        "the existing tiers and weight.",
    RULE_RELATED_PATHS:
        "Repeated-operations indicator: also count distinct paths whose current change is corroborated by an "
        "earlier change of the same path in the window (folder-monitor operation-correlation evidence); the "
        "greater of the original and related-path fractions is used.",
})


@dataclass(frozen=True)
class RiskConfig:
    """Immutable development policy; disabled indicators are not renormalized.

    Serialization is canonical and backward compatible: the rule-version fields
    are omitted for m3-v1, so every m3-v1 dictionary (settings, stored
    assessments, the M3 evaluation fingerprint) is unchanged from Milestone 3.
    """
    window_seconds: float = 10.0
    uncertain_threshold: int = 40
    high_threshold: int = 75
    weights: Mapping[str, int] = field(default_factory=lambda: DEFAULT_WEIGHTS.copy())
    enabled_indicators: tuple[str, ...] = INDICATORS
    rules_version: str = RULES_BASELINE
    experimental_rules: tuple[str, ...] = ()

    def __post_init__(self):
        if (isinstance(self.window_seconds, bool) or not isinstance(self.window_seconds, (int, float))
                or not math.isfinite(self.window_seconds) or not .1 <= self.window_seconds <= 300):
            raise ValueError("window_seconds must be finite and between 0.1 and 300")
        for name in ("uncertain_threshold", "high_threshold"):
            if type(getattr(self, name)) is not int or not 1 <= getattr(self, name) <= 100:
                raise ValueError(f"{name} must be an integer from 1 to 100")
        if self.uncertain_threshold >= self.high_threshold:
            raise ValueError("uncertain_threshold must be lower than high_threshold")
        if not isinstance(self.weights, Mapping) or set(self.weights) != set(INDICATORS):
            raise ValueError("weights must contain exactly frequency, entropy, operations, spread and context")
        if any(type(value) is not int or not 0 <= value <= 100 for value in self.weights.values()):
            raise ValueError("Each weight must be an integer from 0 to 100")
        if sum(self.weights.values()) > 100:
            raise ValueError("The sum of indicator weights must not exceed 100")
        if (not isinstance(self.enabled_indicators, (tuple, list))
                or any(not isinstance(item, str) or item not in INDICATORS for item in self.enabled_indicators)
                or len(set(self.enabled_indicators)) != len(self.enabled_indicators)):
            raise ValueError("enabled_indicators must contain unique known indicator names")
        if type(self.rules_version) is not str or self.rules_version not in RULE_VERSIONS:
            raise ValueError(f"rules_version must be one of: {', '.join(RULE_VERSIONS)}")
        if (not isinstance(self.experimental_rules, (tuple, list))
                or any(type(item) is not str or item not in EXPERIMENTAL_RULES for item in self.experimental_rules)
                or len(set(self.experimental_rules)) != len(self.experimental_rules)):
            raise ValueError("experimental_rules must contain unique, implemented experimental rule names")
        if self.experimental_rules and self.rules_version != RULES_EXPERIMENTAL:
            raise ValueError(f"experimental_rules require rules_version {RULES_EXPERIMENTAL}")
        object.__setattr__(self, "window_seconds", float(self.window_seconds))
        object.__setattr__(self, "weights", MappingProxyType(dict(self.weights)))
        object.__setattr__(self, "enabled_indicators", tuple(self.enabled_indicators))
        # Sorted so that equal rule sets have one serialization and fingerprint.
        object.__setattr__(self, "experimental_rules", tuple(sorted(self.experimental_rules)))

    def uses_rule(self, name: str) -> bool:
        """Whether an experimental rule is active. Always False under m3-v1."""
        return name in self.experimental_rules

    def to_dict(self) -> dict:
        data = {"window_seconds": self.window_seconds, "uncertain_threshold": self.uncertain_threshold,
                "high_threshold": self.high_threshold, "weights": dict(self.weights),
                "enabled_indicators": list(self.enabled_indicators)}
        if self.rules_version != RULES_BASELINE:
            data["rules_version"] = self.rules_version
            data["experimental_rules"] = list(self.experimental_rules)
        return data

    @classmethod
    def from_dict(cls, value: dict) -> "RiskConfig":
        """Load a configuration; dictionaries without rule fields are m3-v1."""
        if not isinstance(value, dict):
            raise ValueError("Risk configuration must be a JSON object")
        allowed = {"window_seconds", "uncertain_threshold", "high_threshold", "weights", "enabled_indicators",
                   "rules_version", "experimental_rules"}
        if set(value) - allowed:
            raise ValueError("Unknown risk configuration fields")
        return cls(**value)


def policy_fingerprint(config: "RiskConfig") -> str:
    """SHA-256 of the canonical risk configuration (same as scripts.eval_workloads.policy_sha256)."""
    return hashlib.sha256(json.dumps(config.to_dict(), sort_keys=True).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class DetectionPolicy:
    """A named, selectable detection policy. ``experimental`` policies are alert-only."""
    name: str
    config: RiskConfig
    fingerprint: str
    experimental: bool
    description: str


# M6-C: named detection policies the application can select. Policy A is the
# frozen default. Policy D is the M3B Step 3C freeze candidate (chi-square
# transition rule only, m3-v1 weights, window and thresholds). Because it uses an
# experimental rule, every Policy D assessment is ineligible for any process
# action in every response mode (engine eligibility and response.py both refuse).
# The fingerprints are pinned here and checked when the module loads.
POLICY_DEFAULT = "A"
POLICY_D = "D"
DETECTION_POLICIES: Mapping[str, DetectionPolicy] = MappingProxyType({
    POLICY_DEFAULT: DetectionPolicy(
        POLICY_DEFAULT, RiskConfig(),
        "dce51df451e15491ee075618bfe0c09c9268f8f8343686ce9102477f85d6bc97", False,
        "Policy A: frozen m3-v1 rules, the M3 pilot policy and application default."),
    POLICY_D: DetectionPolicy(
        POLICY_D, RiskConfig(rules_version=RULES_EXPERIMENTAL, experimental_rules=(RULE_CHI_SQUARE_TRANSITION,)),
        "77cb2e13bbc8c45924dfe04e321bb39bd79c30d71e97ce384aab9cac141e48a9", True,
        "Policy D (experimental, alert-only): m3b-v2 with only entropy-chi-square-transition-v1 and the m3-v1 "
        "weights, window and thresholds. Improved affected-file qualification on NapierOne pairs; no improved "
        "workload-level detection was shown. Cannot authorize any process action."),
})
for _policy in DETECTION_POLICIES.values():
    if policy_fingerprint(_policy.config) != _policy.fingerprint or _policy.experimental != bool(_policy.config.experimental_rules):
        raise RuntimeError(f"Detection policy {_policy.name} does not match its frozen fingerprint")
del _policy


def detection_policy_name(config: RiskConfig) -> str | None:
    """Name of the registered policy equal to ``config``, or None for a custom configuration."""
    for policy in DETECTION_POLICIES.values():
        if policy.config == config:
            return policy.name
    return None


def action_eligible_policy_name(config: RiskConfig) -> str | None:
    """Name of the registered, non-experimental policy exactly equal to ``config``, else None.

    ESR-1B: only such a policy (today Policy A) can make an assessment eligible for a
    lab process action. Custom, reduced, re-weighted, re-thresholded, unregistered
    rule-version and experimental configurations still score and alert, but are
    alert-only. Registration is decided by configuration equality, never by a name
    or fingerprint string supplied with the evidence.
    """
    if not isinstance(config, RiskConfig) or config.experimental_rules:
        return None
    for policy in DETECTION_POLICIES.values():
        if not policy.experimental and not policy.config.experimental_rules and policy.config == config:
            return policy.name
    return None


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    return -sum((count / len(data)) * math.log2(count / len(data)) for count in Counter(data).values())


@dataclass(frozen=True)
class FileEvent:
    timestamp: float
    path: str
    operation: str
    pid: int | None = None
    process_name: str = "Unattributed activity"
    entropy_before: float | None = None
    entropy_after: float | None = None
    source: str = "folder"
    process_context: dict | None = None
    attribution: str = "unavailable"
    observed_at: float | None = None
    # Optional block-level entropy evidence (M3B Step 1). It is recorded and
    # exported but never read by the scoring code. Dictionaries from exports or
    # IPC are validated strictly; invalid evidence is refused, not repaired.
    block_entropy: BlockEvidence | None = None
    # Optional file-header signature evidence (M3B Step 1b, file-header-v1).
    # Recorded and exported, never read by the scoring code; validated strictly.
    file_header: HeaderEvidence | None = None
    # Optional operation-correlation evidence (M3B Step 2, operation-correlation-v1):
    # the observed move source and bounded same-path history. Recorded and
    # exported; read for scoring only by the opt-in m3b-v2 rule
    # operations-related-paths-v1 (never by m3-v1); validated strictly.
    operation_correlation: OperationCorrelation | None = None
    # Optional Pearson chi-square evidence of the sampled bytes (M3B Step 3A,
    # chi-square-v1). Recorded and exported; read for scoring only by the opt-in
    # m3b-v2 rule entropy-chi-square-transition-v1 (never by m3-v1); validated
    # strictly (the statistic must fit its sample, the p-values must match the
    # statistic).
    chi_square: ChiSquareEvidence | None = None

    def __post_init__(self):
        if isinstance(self.block_entropy, dict):
            object.__setattr__(self, "block_entropy", BlockEvidence.from_dict(self.block_entropy))
        elif self.block_entropy is not None and not isinstance(self.block_entropy, BlockEvidence):
            raise ValueError("block_entropy must be block-entropy evidence, an evidence object, or null")
        if isinstance(self.file_header, dict):
            object.__setattr__(self, "file_header", HeaderEvidence.from_dict(self.file_header))
        elif self.file_header is not None and not isinstance(self.file_header, HeaderEvidence):
            raise ValueError("file_header must be file-header evidence, an evidence object, or null")
        if isinstance(self.operation_correlation, dict):
            object.__setattr__(self, "operation_correlation", OperationCorrelation.from_dict(self.operation_correlation))
        elif self.operation_correlation is not None and not isinstance(self.operation_correlation, OperationCorrelation):
            raise ValueError("operation_correlation must be operation-correlation evidence, an evidence object, or null")
        if self.operation_correlation is not None and (
                (self.operation == "moved") != (self.operation_correlation.move_source is not None)):
            raise ValueError("operation_correlation names a move source exactly for move events")
        if isinstance(self.chi_square, dict):
            object.__setattr__(self, "chi_square", ChiSquareEvidence.from_dict(self.chi_square))
        elif self.chi_square is not None and not isinstance(self.chi_square, ChiSquareEvidence):
            raise ValueError("chi_square must be chi-square evidence, an evidence object, or null")

    def to_dict(self) -> dict:
        # Events without supplementary evidence serialize exactly as before
        # Step 1; each evidence field is appended only when present.
        data = {item.name: deepcopy(getattr(self, item.name)) for item in fields(self)
                if item.name not in {"block_entropy", "file_header", "operation_correlation", "chi_square"}}
        if self.block_entropy is not None:
            data["block_entropy"] = self.block_entropy.to_dict()
        if self.file_header is not None:
            data["file_header"] = self.file_header.to_dict()
        if self.operation_correlation is not None:
            data["operation_correlation"] = self.operation_correlation.to_dict()
        if self.chi_square is not None:
            data["chi_square"] = self.chi_square.to_dict()
        return data


@dataclass(frozen=True)
class Signal:
    name: str
    value: str
    points: int
    explanation: str
    maximum: int = 0
    available: bool = True

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Assessment:
    key: str
    score: int
    level: str
    signals: list[Signal]
    event_count: int
    files_count: int
    directories_count: int
    process_name: str
    pid: int | None
    first_seen: float
    last_seen: float
    eligible_for_containment: bool
    features: dict = field(default_factory=dict)
    missing_evidence: list[str] = field(default_factory=list)
    attribution: str = "unavailable"
    response_reason: str = "No response safety decision has been made."
    config: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


# Bounded in-memory cache for _path_parts (M4 Step 3A). Every assessment re-parses the
# path of each event in its window, so the same strings are parsed repeatedly. The function
# is purely lexical (no filesystem access) and returns an immutable tuple of strings, so a
# cached result is identical to a recomputed one. Keys are the exact path strings; least
# recently used entries are evicted beyond the bound. This is an engineering parameter,
# not a detection rule, and holds no filesystem state or security decision.
PATH_PARTS_CACHE_SIZE = 4096


@lru_cache(maxsize=PATH_PARTS_CACHE_SIZE, typed=True)
def _path_parts(path: str) -> tuple[str, str, str]:
    windows = "\\" in path or (len(path) > 1 and path[1] == ":")
    parsed = (PureWindowsPath if windows else PurePosixPath)(path)
    return (str(parsed).casefold() if windows else str(parsed),
            str(parsed.parent).casefold() if windows else str(parsed.parent), parsed.suffix.casefold())


def _chi_square_transitions(events: list[FileEvent], paths: list[tuple[str, str, str]]) -> dict:
    """Distinct paths with a valid chi-square transition (rule entropy-chi-square-transition-v1).

    Only folder-monitor observations count: lab-worker events cannot carry this
    evidence, and the rule never accepts it from any other source. The decision
    uses the validated measurement objects (their computed comparison and
    p-values), not a supplied label. A short read on either side gives no credit
    in this first version. Missing, deferred and below-minimum measurements are
    unknown evidence and are reported, never treated as benign or as a transition.
    """
    qualifying: set[str] = set()
    unavailable: Counter = Counter()
    by_length: Counter = Counter()
    by_operation: Counter = Counter()
    folder = with_evidence = comparable = short_read = 0
    for event, path in zip(events, paths):
        if event.source != "folder":
            continue
        folder += 1
        evidence = event.chi_square
        if evidence is None:
            unavailable["no chi-square evidence"] += 1
            continue
        with_evidence += 1
        before, after = evidence.before, evidence.after
        # The same decision as the computed comparison (ChiSquareEvidence.comparison),
        # read once from the validated sides: a side's p-value is None exactly when
        # its sample is below the minimum, and "rejected" means p <= 0.01.
        if before is None or after is None:          # NOT_COMPARABLE_MISSING
            for side, reason in (("before", evidence.before_missing), ("after", evidence.after_missing)):
                if reason is not None:
                    unavailable[f"{side} {reason}"] += 1
            continue
        if before.p_value is None or after.p_value is None:   # NOT_COMPARABLE_BELOW_MINIMUM
            unavailable["below the 1,280-byte minimum"] += 1
            continue
        comparable += 1
        if not before.p_value <= CHI_P_THRESHOLD < after.p_value:   # not "rejected-to-not-rejected"
            continue
        if before.short_read or after.short_read:
            short_read += 1
            continue
        by_length["equal-length" if before.sample_bytes == after.sample_bytes else "different-length"] += 1
        by_operation[event.operation.casefold()] += 1
        qualifying.add(path[0])
    return {"paths": qualifying, "folder_observations": folder, "with_evidence": with_evidence,
            "comparable": comparable, "short_read_excluded": short_read, "unavailable": dict(unavailable),
            "transitions_by_sample_length": dict(by_length), "transitions_by_operation": dict(by_operation)}


_RELATED_EARLIER = frozenset({"modified", "moved"})
_RELATED_CURRENT = frozenset({"modified", "deleted", "moved"})
# Correlation ages are stored to the millisecond (operation_correlation.AGE_DECIMALS).
_RELATED_AGE_TOLERANCE = 0.0005 + 1e-6


def _related_paths(events: list[FileEvent], paths: list[tuple[str, str, str]], window: float) -> dict:
    """Distinct paths with a corroborated related change (rule operations-related-paths-v1).

    A current folder-monitor modification or deletion qualifies when its
    operation-correlation history says the same path was last modified or moved
    within the window, and that earlier observation is present in this
    assessment's group and window at the stated age. A current move qualifies
    when, in addition, its destination was previously observed and the earlier
    change is of its source. Creations never qualify, adjacency alone never
    qualifies, and missing, expired, out-of-order or uncorroborated history gives
    no credit. Event timestamps and correlation ages share one clock (the
    monitor's notification time); an event whose ``observed_at`` differs from its
    timestamp is not compared. Each target path counts once.
    """
    operations = [event.operation.casefold() for event in events]
    earlier: dict[tuple[str, str], tuple[list[float], list[int]]] = {}
    for position, (event, path, operation) in enumerate(zip(events, paths, operations)):
        if event.source == "folder" and operation in _RELATED_EARLIER:
            stamps, positions = earlier.setdefault((path[0], operation), ([], []))
            stamps.append(event.timestamp)  # events are sorted by timestamp
            positions.append(position)
    qualifying: set[str] = set()
    excluded: Counter = Counter()
    patterns: Counter = Counter()
    candidates = with_evidence = duplicates = 0
    for position, (event, path, operation) in enumerate(zip(events, paths, operations)):
        if event.source != "folder" or operation not in _RELATED_CURRENT:
            continue
        candidates += 1
        evidence = event.operation_correlation
        if evidence is None:
            excluded["no operation-correlation evidence"] += 1
            continue
        with_evidence += 1
        if event.observed_at is not None and event.observed_at != event.timestamp:
            excluded["timestamp differs from the correlation clock"] += 1
            continue
        history = evidence.history
        if history is None:
            excluded[f"history {evidence.history_missing}"] += 1
            continue
        if history.last_operation not in _RELATED_EARLIER:
            excluded[f"earlier operation was {history.last_operation}"] += 1
            continue
        if history.last_age_seconds > window:
            excluded["earlier change outside the window"] += 1
            continue
        if operation == "moved":
            if not evidence.destination.previously_observed:
                excluded["move destination not previously observed"] += 1
                continue
            subject = _path_parts(evidence.move_source)[0]
        else:
            subject = path[0]
        stamps, positions = earlier.get((subject, history.last_operation), ((), ()))
        expected = event.timestamp - history.last_age_seconds
        low = bisect_left(stamps, expected - _RELATED_AGE_TOLERANCE)
        high = bisect_right(stamps, min(expected + _RELATED_AGE_TOLERANCE, event.timestamp))
        if not any(positions[index] < position for index in range(low, high)):
            excluded["earlier change not corroborated in this window"] += 1
            continue
        if path[0] in qualifying:
            duplicates += 1
            continue
        qualifying.add(path[0])
        patterns[f"{history.last_operation} then {operation}"] += 1
    return {"paths": qualifying, "candidates": candidates, "with_evidence": with_evidence,
            "duplicate_targets": duplicates, "excluded": dict(excluded), "patterns": dict(patterns)}


def _stable_lab_identity(event: FileEvent) -> float | None:
    """Check supplied cooperative provenance; this is not OS identity validation."""
    context = event.process_context or {}
    if (event.source != "lab" or event.attribution != "cooperative_lab" or type(event.pid) is not int
            or event.pid <= 0 or type(context.get("pid")) is not int or context.get("pid") != event.pid
            or context.get("identity_verified") is not True):
        return None
    started = context.get("create_time", context.get("start_time"))
    if isinstance(started, bool) or not isinstance(started, (int, float)) or not math.isfinite(started) or started <= 0:
        return None
    return float(started)


class RiskEngine:
    """Five-indicator research baseline with bounded, expiring event history."""
    MAX_EVENTS_PER_GROUP = 10_000
    MAX_GROUPS = 128
    SUSPICIOUS_SUFFIXES = frozenset({".locked-demo", ".locked", ".encrypted", ".cipher", ".crypt", ".enc"})

    def __init__(self, window_seconds: float = 10.0, containment_threshold: int = 75, config: RiskConfig | None = None):
        self.config = config if config is not None else RiskConfig(window_seconds=window_seconds, high_threshold=containment_threshold)
        if not isinstance(self.config, RiskConfig):
            raise ValueError("config must be a RiskConfig")
        self._history: dict[str, deque[FileEvent]] = {}
        self._watermark: float | None = None
        # Observations that arrived after the evidence window and were not scored.
        self.expired_observations = 0
        # ESR-1B: (config object, action-eligible policy name) for the configuration
        # last checked. Keyed by identity, so any replacement of ``config`` (configure,
        # the threshold alias or direct assignment) is re-checked before use.
        self._policy_check: tuple[RiskConfig | None, str | None] = (None, None)

    def _action_eligible_policy(self) -> str | None:
        config, name = self._policy_check
        if config is not self.config:
            name = action_eligible_policy_name(self.config)
            self._policy_check = (self.config, name)
        return name

    @property
    def window_seconds(self) -> float:
        return self.config.window_seconds

    @property
    def containment_threshold(self) -> int:
        """Compatibility alias for the high-risk threshold, not action permission."""
        return self.config.high_threshold

    @containment_threshold.setter
    def containment_threshold(self, value: int):
        self.config = replace(self.config, high_threshold=value)

    def configure(self, config: RiskConfig):
        if not isinstance(config, RiskConfig):
            raise ValueError("config must be a RiskConfig")
        self.config = config
        self.reset()

    @staticmethod
    def _key(event: FileEvent) -> str:
        identity = _stable_lab_identity(event)
        if identity is not None:
            return f"lab:{event.pid}:{identity:.6f}"
        return "folder:unattributed" if event.source == "folder" else "lab:unattributed"

    def reset(self):
        self._history.clear()
        self._watermark = None
        self.expired_observations = 0

    def forget_process(self, pid: int):
        for key in list(self._history):
            if key == f"lab:{pid}" or key.startswith(f"lab:{pid}:"):
                del self._history[key]

    def ingest(self, event: FileEvent) -> Assessment:
        if isinstance(event.timestamp, bool) or not isinstance(event.timestamp, (float, int)) or not math.isfinite(event.timestamp):
            raise ValueError("event timestamp must be finite")
        if event.process_context is not None and not isinstance(event.process_context, dict):
            raise ValueError("process_context must be an object when present")
        if not isinstance(event.path, str) or not event.path.strip():
            raise ValueError("event path must be a nonempty string")
        if not isinstance(event.operation, str) or not event.operation.strip():
            raise ValueError("event operation must be a nonempty string")
        self._watermark = max(event.timestamp, self._watermark if self._watermark is not None else event.timestamp)
        key = self._key(event)
        if event.timestamp < self._watermark - self.window_seconds:
            # An already-expired delayed observation must not resurrect evidence.
            # It is reported as unscored: returning the remaining group's score
            # would attribute evidence to an event that did not contribute to it.
            self.expired_observations += 1
            remaining = [e for e in self._history.get(key, ()) if e.timestamp >= self._watermark - self.window_seconds]
            if remaining:
                self._history[key] = deque(remaining, maxlen=self.MAX_EVENTS_PER_GROUP)
            else:
                self._history.pop(key, None)
            return self._expired_assessment(key, event)
        if key not in self._history and len(self._history) >= self.MAX_GROUPS:
            oldest = min(self._history, key=lambda k: max(e.timestamp for e in self._history[k]))
            del self._history[oldest]
        history = self._history.setdefault(key, deque(maxlen=self.MAX_EVENTS_PER_GROUP))
        history.append(event)
        history = deque((e for e in history if e.timestamp >= self._watermark - self.window_seconds), maxlen=self.MAX_EVENTS_PER_GROUP)
        self._history[key] = history
        return self._assess(key, list(history))

    def latest(self, now: float | None = None) -> list[Assessment]:
        current = time.time() if now is None else now
        if isinstance(current, bool) or not isinstance(current, (float, int)) or not math.isfinite(current):
            raise ValueError("now must be finite")
        self._watermark = max(current, self._watermark if self._watermark is not None else current)
        current = self._watermark
        results = []
        for key in list(self._history):
            history = deque((e for e in self._history[key] if e.timestamp >= current - self.window_seconds), maxlen=self.MAX_EVENTS_PER_GROUP)
            if not history:
                del self._history[key]
                continue
            self._history[key] = history
            results.append(self._assess(key, list(history)))
        return sorted(results, key=lambda a: (a.score, a.last_seen), reverse=True)

    def _expired_assessment(self, key: str, event: FileEvent) -> Assessment:
        reason = ("The observation predates the active evidence window; it cannot revive an expired risk assessment. "
                  "It is stored as unscored evidence, not as a Low-risk result.")
        signals = [Signal(INDICATOR_NAMES[name], "Not scored", 0, reason,
                          self.config.weights[name], False) for name in INDICATORS]
        features = {"window_seconds": self.window_seconds, "modification_count": 0,
                    "modification_rate": 0.0, "unique_modified_files": 0, "unique_modified_rate": 0.0,
                    "combined_lab_rewrites": 0, "operation_counts": {}, "operation_transitions": {},
                    "entropy_comparable_count": 0, "entropy_rise_files": 0, "modified_directories": 0,
                    "rename_suffix_files": 0, "process_context": {}, "contributing_families": 0,
                    "unscored": True, "late_by_seconds": round(self._watermark - self.window_seconds - event.timestamp, 3)}
        return Assessment(key, 0, UNSCORED_LEVEL, signals, 0, 0, 0, "Late observation (not scored)", None,
                          event.timestamp, event.timestamp, False, features, [reason],
                          "unavailable", reason, self.config.to_dict())

    def _signal(self, key, name, value, fraction, explanation, available=True) -> Signal:
        enabled = key in self.config.enabled_indicators
        maximum = self.config.weights[key]
        points = round(maximum * fraction) if enabled and available else 0
        if not enabled:
            explanation += " Disabled by the selected ablation policy; points are excluded without renormalizing other indicators."
        return Signal(name, value, points, explanation, maximum, available)

    def _assess(self, key: str, events: list[FileEvent]) -> Assessment:
        events.sort(key=lambda e: e.timestamp)
        newest = events[-1]
        attributed = _stable_lab_identity(newest) is not None
        paths = [_path_parts(event.path) for event in events]
        changes = []
        combined = 0
        for event, path in zip(events, paths):
            # The lab reports a measured rewrite+rename; an ordinary move alone
            # does not establish a write operation.
            lab_rewrite = (_stable_lab_identity(event) is not None
                           and event.operation.casefold() in {"moved", "renamed"}
                           and event.entropy_before is not None and event.entropy_after is not None)
            if event.operation.casefold() in {"modified", "write", "written"} or lab_rewrite:
                changes.append((event, path))
                combined += int(lab_rewrite)
        unique_modified = len({path[0] for _, path in changes})
        modified_dirs = len({path[1] for _, path in changes})
        modification_rate, unique_rate = len(changes) / self.window_seconds, unique_modified / self.window_seconds
        frequency_fraction = 1.0 if unique_rate >= 1.6 else .72 if unique_rate >= .8 else .32 if unique_rate >= .4 else 0
        if unique_modified < 4:
            frequency_fraction = 0
        frequency = self._signal("frequency", "File modification frequency",
            f"{modification_rate:.2f} changes/s; {unique_rate:.2f} unique files/s", frequency_fraction,
            f"{len(changes)} modification observations affected {unique_modified} distinct paths in {self.window_seconds:g}s. "
            "Repeated writes to one file are counted separately from distinct files. Notifications are not exact OS write-call counts. "
            f"{combined} cooperative lab observations combine a measured rewrite and rename. Activity alone cannot establish maliciousness.")

        def valid_entropy(value):
            return not isinstance(value, bool) and isinstance(value, (float, int)) and math.isfinite(value) and 0 <= value <= 8
        comparable = [event for event in events if valid_entropy(event.entropy_before) and valid_entropy(event.entropy_after)]
        rises = {_path_parts(event.path)[0] for event in comparable if event.entropy_after >= 7.0 and event.entropy_after - event.entropy_before >= 1.0}
        rise_count = len(rises)
        entropy_value = f"{rise_count} rises / {len(comparable)} sampled observations"
        entropy_fraction = 1.0 if rise_count >= 3 else .67 if rise_count == 2 else .25 if rise_count else 0
        entropy_text = (f"{rise_count} distinct paths rose by at least 1 bit/byte to at least 7 bits/byte. "
            f"{len(events) - len(comparable)} observations lack comparable samples. Missing samples are unknown evidence. "
            "Compression and legitimate encryption can produce similar changes; partial modifications may be missed.")
        entropy_available = bool(comparable)
        # Experimental rules (m3b-v2 only). Each block runs only when its rule is
        # named; otherwise every value above and below is the m3-v1 value.
        experimental: dict = {}
        experimental_missing: list[str] = []
        if self.config.uses_rule(RULE_CHI_SQUARE_TRANSITION):
            chi = _chi_square_transitions(events, paths)
            chi_paths = chi.pop("paths")
            qualifying = rises | chi_paths
            both = len(rises & chi_paths)
            total = len(qualifying)
            entropy_value = (f"{total} qualifying paths ({rise_count - both} Shannon only, {len(chi_paths) - both} "
                             f"chi-square only, {both} both) / {len(comparable)} sampled observations")
            entropy_fraction = 1.0 if total >= 3 else .67 if total == 2 else .25 if total else 0
            entropy_text += (
                f" Experimental rule {RULE_CHI_SQUARE_TRANSITION} (an adaptation of Davies et al., 2022): "
                f"{len(chi_paths)} distinct paths moved from chi-square uniformity rejected (p ≤ 0.01) to not rejected "
                f"(p > 0.01) in folder-monitor evidence, {both} of them also meeting the Shannon condition; each path counts once. "
                f"{chi['folder_observations'] - chi['comparable']} of {chi['folder_observations']} folder observations had no "
                "comparable chi-square measurement and are scored from Shannon evidence alone. Short reads give no credit. "
                "A path-associated transition does not prove that the same physical file was rewritten, and "
                "uniform-like content can be legitimate (compression, authorized encryption).")
            entropy_available = entropy_available or chi["comparable"] > 0
            experimental[RULE_CHI_SQUARE_TRANSITION] = {
                "shannon_paths": rise_count, "chi_square_paths": len(chi_paths), "both": both,
                "shannon_only": rise_count - both, "chi_square_only": len(chi_paths) - both, "qualifying_paths": total,
                **chi}
            if chi["folder_observations"] and not chi["with_evidence"]:
                experimental_missing.append(
                    f"Rule {RULE_CHI_SQUARE_TRANSITION} is selected, but no folder observation in this window carries "
                    "chi-square evidence (collection may be off); entropy is scored from Shannon evidence alone. "
                    "Missing chi-square evidence is unknown, not benign.")
            elif chi["folder_observations"] > chi["comparable"]:
                reasons = "; ".join(f"{name}: {count}" for name, count in sorted(chi["unavailable"].items()))
                experimental_missing.append(
                    f"Comparable chi-square evidence is unavailable for {chi['folder_observations'] - chi['comparable']} "
                    f"of {chi['folder_observations']} folder observations ({reasons}); those are scored from Shannon "
                    "evidence alone.")
        entropy = self._signal("entropy", "Entropy change", entropy_value, entropy_fraction, entropy_text, entropy_available)
        operation_counts = Counter(event.operation.casefold() for event in events)
        transitions = Counter(f"{a.operation.casefold()} → {b.operation.casefold()}" for a, b in zip(events, events[1:]))
        changing = {name: count for name, count in operation_counts.items() if name in {"modified", "write", "written", "moved", "renamed", "deleted"}}
        repeated_operation, repeats = max(changing.items(), key=lambda item: item[1], default=("changes", 0))
        rename_count = len({part[0] for event, part in zip(events, paths) if event.operation.casefold() in {"moved", "renamed"} and part[2] in self.SUSPICIOUS_SUFFIXES})
        operations_value = f"{repeats} repeated {repeated_operation}"
        operations_fraction = 1.0 if repeats >= 6 else .5 if repeats >= 3 else 0
        operations_text = (f"Observed operation counts: {dict(operation_counts)}. {len(transitions)} adjacent transition types were measured; "
            "no fixed Read → Write → Rename sequence is required. "
            f"{rename_count} paths ended in demonstration watch-list suffixes; this adds no separate points. "
            "Adjacency in a collected stream is not proof of a causal sequence.")
        if self.config.uses_rule(RULE_RELATED_PATHS):
            related = _related_paths(events, paths, self.window_seconds)
            related_count = len(related.pop("paths"))
            related_fraction = 1.0 if related_count >= 6 else .5 if related_count >= 3 else 0
            original_fraction = operations_fraction
            operations_fraction = max(original_fraction, related_fraction)
            operations_value = f"{repeats} repeated {repeated_operation}; {related_count} related paths"
            operations_text += (
                f" Experimental rule {RULE_RELATED_PATHS}: {related_count} distinct paths had a current change corroborated "
                "by an earlier modification or move of the same path (for a move onto a previously observed path, of its "
                "source) inside this window. The greater of the original and related-path fractions is used; they are "
                "not added. Saving, synchronisation, backups and bulk file management also produce related operations; "
                "they do not prove encryption or a single writer.")
            experimental[RULE_RELATED_PATHS] = {
                "original_repeats": repeats, "original_fraction": original_fraction, "related_paths": related_count,
                "related_fraction": related_fraction, "applied_fraction": operations_fraction, **related}
            if related["candidates"] and not related["with_evidence"]:
                experimental_missing.append(
                    f"Rule {RULE_RELATED_PATHS} is selected, but no folder change observation in this window carries "
                    "operation-correlation evidence; the original repeated-operation count is used.")
        pattern = self._signal("operations", "Repeated operations", operations_value, operations_fraction, operations_text)
        spread = self._signal("spread", "Directory spread", f"{modified_dirs} modified-file directories",
            1.0 if modified_dirs >= 3 else .5 if modified_dirs == 2 else 0,
            f"Modification observations span {modified_dirs} distinct immediate parent directories. "
            "Nested parents each count once; ancestors are not added. Backups can spread widely. "
            "Directory spread is supporting evidence and is not required for high risk.")
        context = dict(newest.process_context or {})
        if "create_time" not in context and "start_time" in context:
            context["create_time"] = context["start_time"]
        signature = context.get("signature_status", "not_checked")
        process_signal = self._signal("context", "Process context",
            f"PID {newest.pid}; signature {signature}" if attributed else "Writer identity unavailable", 0,
            "Attribution identifies the writer; metadata only describes that process. "
            + (f"Cooperative lab PID {newest.pid}, start time {context.get('create_time')}, executable {context.get('executable', 'unavailable')}. " if attributed else "The collector has not established a stable writer identity. ")
            + "Signature validation is not implemented. Names, familiarity, signatures and missing metadata do not establish safety or maliciousness. "
            "No contextual risk rule has been validated, so this indicator currently contributes zero points regardless of its configured weight.", attributed)
        missing = []
        if len(comparable) < len(events):
            missing.append(f"Comparable before/after entropy is unavailable for {len(events) - len(comparable)} of {len(events)} observations.")
        if not attributed:
            missing.append("Stable process attribution is unavailable; activity may combine multiple writers.")
        if attributed:
            metadata_missing = context.get("missing", [])
            metadata_errors = context.get("errors", [])
            if isinstance(metadata_missing, list):
                missing.extend(f"Process metadata unavailable: {name}." for name in metadata_missing if isinstance(name, str))
            if isinstance(metadata_errors, list):
                missing.extend(f"Process metadata collection: {message}" for message in metadata_errors if isinstance(message, str))
        missing.append("Digital signature validation is not implemented.")
        missing.append("The folder collector does not observe read calls or exact per-process writes; notification completeness is not guaranteed." if newest.source == "folder" else "Lab telemetry is cooperative simulation instrumentation, not an independent Windows process-attribution collector.")
        missing.extend(experimental_missing)
        signals = [frequency, entropy, pattern, spread, process_signal]
        score = sum(signal.points for signal in signals)
        contributing = sum(signal.points > 0 for signal in signals)
        level = "High" if score >= self.config.high_threshold else "Uncertain" if score >= self.config.uncertain_threshold else "Low"
        # Experimental policies are for alert-only evaluation: never eligible. ESR-1B:
        # neither is any configuration that is not exactly a registered standard policy.
        registered_standard = self._action_eligible_policy() is not None
        eligible = (attributed and level == "High" and contributing >= 3 and not self.config.experimental_rules
                    and registered_standard)
        if not attributed:
            reason = "Alert-only: reliable writer attribution is unavailable. No process action is authorized."
        elif level != "High":
            reason = ("Continue monitoring" if level == "Low" else "Gather more evidence and reassess") + "; the high-risk threshold has not been met."
        elif self.config.experimental_rules:
            reason = ("Alert-only: experimental scoring rules are enabled; experimental policies cannot authorize "
                      "any process action.")
        elif contributing < 3:
            reason = "Alert only: fewer than three indicator families contribute; a high score alone cannot authorize containment."
        elif not registered_standard:
            reason = ("Alert-only: this assessment used a custom or unregistered detection configuration; only a "
                      "registered standard detection policy can authorize a lab process action.")
        else:
            reason = "Candidate for a separate safety review only; response mode and live registered-child identity must be checked before any action."
        features = {"window_seconds": self.window_seconds, "modification_count": len(changes),
                    "modification_rate": modification_rate, "unique_modified_files": unique_modified,
                    "unique_modified_rate": unique_rate, "combined_lab_rewrites": combined,
                    "operation_counts": dict(operation_counts), "operation_transitions": dict(transitions),
                    "entropy_comparable_count": len(comparable), "entropy_rise_files": rise_count,
                    "modified_directories": modified_dirs, "rename_suffix_files": rename_count,
                    "process_context": context if attributed else {}, "contributing_families": contributing}
        if experimental:
            features["experimental_rules"] = experimental
        return Assessment(key, score, level, signals, len(events), len({path[0] for path in paths}), modified_dirs,
            newest.process_name if attributed else "Unattributed file activity", newest.pid if attributed else None,
            events[0].timestamp, newest.timestamp, eligible, features, missing,
            "cooperative_lab" if attributed else "unavailable", reason, self.config.to_dict())
