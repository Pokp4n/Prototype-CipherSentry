"""Pearson chi-square byte-distribution evidence (M3B Step 3A). Unscored except by one opt-in experimental rule.

The folder monitor already reads at most the first 64 KiB of a file. This module
tests whether the byte values of that same sample are consistent with a uniform
distribution over the 256 possible values, as a measurement beside the existing
Shannon entropy value. It performs no file I/O of its own.

Method (Pearson goodness-of-fit against the uniform distribution):
- count all 256 byte values, including values that do not occur;
- expected count E = N / 256 for every value, where N is the sample length;
- statistic = sum((observed - E) ** 2 / E), computed exactly from integer counts
  as (256 * sum(observed ** 2) - N ** 2) / N;
- 255 degrees of freedom;
- p = P(X >= statistic) for X ~ chi-square(255): the upper tail (survival
  probability), not the lower-tail cumulative probability.

The research reference is Davies, Macfarlane and Buchanan (2022), "Comparison of
entropy calculation methods for ransomware encrypted file identification",
Entropy 24(10):1503, which uses "p greater than 0.01" (their Table 3) for whole
files. CipherSentry adapts the statistic to its bounded monitoring sample; it
does not reproduce that paper's algorithm, data or results. ``p > 0.01`` here
only means the uniform hypothesis is not rejected at the 1% level for the
measured bytes. Encrypted, compressed and other random-like content all produce
such samples; the label says nothing about why content is uniform-like.

Applicability: a sample needs at least 1,280 bytes (an expected count of at
least five per byte value). This is a project guardrail, not a value prescribed
by Paper 23. Shorter samples are recorded as below the minimum, never measured.

Numerics: the upper tail is the regularized upper incomplete gamma function
Q(127.5, statistic / 2), computed in log space (series below a + 1, Lentz
continued fraction above). ``log10_p_value`` stays finite when ``p_value``
underflows to 0.0, so an underflowed probability is a measurement, not a gap.
The implementation is checked against SciPy and mpmath (see
docs/CHI_SQUARE_EVIDENCE.md); it uses only the standard library.

Nothing here contributes to a risk score, an alert or a response decision. The
only reader that scores it is the opt-in m3b-v2 rule
entropy-chi-square-transition-v1 in ciphersentry/engine.py (M3B Step 3B), never
m3-v1. No raw bytes or byte histograms are kept.
"""
from __future__ import annotations

import math
from collections import Counter
from fractions import Fraction

FORMAT = "chi-square-v1"
COLLECTOR = "folder-monitor"
CATEGORIES = 256
DEGREES_OF_FREEDOM = CATEGORIES - 1
MIN_SAMPLE_BYTES = 5 * CATEGORIES          # project guardrail: expected count >= 5 per value
P_THRESHOLD = 0.01                         # Paper 23 Table 3; strict: p > 0.01
MAX_SAMPLE_BYTES = 64 * 1024               # FolderMonitor.MAX_SAMPLE_BYTES
# st_size is a signed 64-bit value; anything larger in imported evidence is invalid.
MAX_FILE_SIZE = 2**63 - 1

MEASURED = "measured"
BELOW_MINIMUM = "below-minimum-sample"
STATUSES = frozenset({MEASURED, BELOW_MINIMUM})

# Outcome of the test for one measured sample.
REJECTED = "uniformity-rejected"           # p <= 0.01
NOT_REJECTED = "uniformity-not-rejected"   # p > 0.01
UNIFORMITY = frozenset({REJECTED, NOT_REJECTED})

# Why a side has no observation.
BEFORE_MISSING = frozenset({
    "not_in_baseline",       # no stored sample for the source path (new file, baseline limit, unreadable earlier)
    "not_collected",         # a stored sample exists but chi-square collection was off when it was taken
    "deferred_under_load",   # the stored sample was taken while the monitor was backlogged
})
AFTER_MISSING = frozenset({
    "deleted",               # delete notification: the file is not read
    "unreadable",            # vanished, not a regular file, or the read failed
    "not_collected",
    "deferred_under_load",   # sampled while the monitor was backlogged; Shannon entropy only
})
# A missing side is unknown evidence, never evidence of suspicious (or benign) activity.

NOT_COMPARABLE_MISSING = "not-comparable-missing"
NOT_COMPARABLE_BELOW_MINIMUM = "not-comparable-below-minimum"
COMPARISONS = frozenset({f"{a}-to-{b}" for a in ("rejected", "not-rejected") for b in ("rejected", "not-rejected")}
                        | {NOT_COMPARABLE_MISSING, NOT_COMPARABLE_BELOW_MINIMUM})

_A = DEGREES_OF_FREEDOM / 2
_LGAMMA_A = math.lgamma(_A)
_LN10 = math.log(10.0)
_EPS = 1e-17
_TINY = 1e-300
_MAX_ITERATIONS = 10_000
# Imported p-values must agree with the value recomputed from the statistic to
# this relative tolerance (a different platform's libm may differ in the last bits).
_TOLERANCE = 1e-9


def byte_counts(data: bytes) -> list[int]:
    """Occurrences of each of the 256 byte values, zeros included."""
    counts = [0] * CATEGORIES
    for value, count in Counter(data).items():
        counts[value] = count
    return counts


def statistic(counts) -> float:
    """Pearson statistic against the uniform distribution, from 256 integer counts.

    Computed exactly in integers and rounded once: (256 * sum(c**2) - N**2) / N.
    """
    counts = list(counts)
    if len(counts) != CATEGORIES or any(type(c) is not int or c < 0 for c in counts):
        raise ValueError("counts must be 256 nonnegative integers")
    total = sum(counts)
    if total == 0:
        raise ValueError("the sample is empty")
    return (CATEGORIES * sum(c * c for c in counts) - total * total) / total


def log_upper_tail(value: float) -> float:
    """Natural log of P(X >= value) for X ~ chi-square(255). Finite for every finite value."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        raise ValueError("the statistic must be a finite nonnegative number")
    x = value / 2.0
    if x == 0.0:
        return 0.0
    log_prefix = -x + _A * math.log(x) - _LGAMMA_A
    if x < _A + 1.0:
        # Series for the lower tail P(a, x); here Q = 1 - P is at least about 0.47.
        term = total = 1.0 / _A
        denominator = _A
        for _ in range(_MAX_ITERATIONS):
            denominator += 1.0
            term *= x / denominator
            total += term
            if term < total * _EPS:
                return math.log1p(-total * math.exp(log_prefix))
    else:
        # Continued fraction for Q(a, x) (modified Lentz).
        b = x + 1.0 - _A
        c = 1.0 / _TINY
        d = 1.0 / b
        h = d
        for i in range(1, _MAX_ITERATIONS):
            an = -i * (i - _A)
            b += 2.0
            d = an * d + b
            if abs(d) < _TINY:
                d = _TINY
            c = b + an / c
            if abs(c) < _TINY:
                c = _TINY
            d = 1.0 / d
            delta = d * c
            h *= delta
            if abs(delta - 1.0) < _EPS * 4:
                return log_prefix + math.log(h)
    raise ArithmeticError("chi-square upper tail did not converge")  # not reached for finite input


def upper_tail(value: float) -> tuple[float, float]:
    """``(p, log10_p)`` for P(X >= value), X ~ chi-square(255). ``p`` may underflow to 0.0."""
    log_q = log_upper_tail(value)
    return math.exp(log_q), log_q / _LN10


def uniformity(p_value: float) -> str:
    """The candidate condition, strictly: p > 0.01 is "not rejected"; p == 0.01 is rejected."""
    return NOT_REJECTED if p_value > P_THRESHOLD else REJECTED


def _is_int(value) -> bool:
    return type(value) is int


def _is_number(value) -> bool:
    return type(value) in {int, float} and math.isfinite(value)


def _check_statistic(value, sample_bytes: int, name: str) -> None:
    """The statistic must be one that integer counts of ``sample_bytes`` bytes can produce."""
    if not _is_number(value) or not 0 <= value <= DEGREES_OF_FREEDOM * sample_bytes:
        raise ValueError(f"chi_square {name}.statistic is out of range")
    n = sample_bytes
    squares = round((Fraction(value) * n + n * n) / CATEGORIES)   # sum of squared counts
    if (not -(-n * n // CATEGORIES) <= squares <= n * n or squares % 2 != n % 2
            or (CATEGORIES * squares - n * n) / n != value):
        raise ValueError(f"chi_square {name}.statistic is not possible for its sample length")


class ChiSquareSide:
    """The chi-square observation of one sample. Immutable.

    ``sample_bytes`` bytes from the start of the file were measured; ``file_size``
    is the size the monitor's ``fstat`` reported just before the read. The result
    describes the sample, not the whole file.
    """

    __slots__ = ("sample_bytes", "file_size", "statistic", "p_value", "log10_p_value")

    def __init__(self, sample_bytes: int, file_size: int, statistic: float | None,
                 p_value: float | None, log10_p_value: float | None):
        if not _is_int(sample_bytes) or not 0 <= sample_bytes <= MAX_SAMPLE_BYTES:
            raise ValueError(f"chi_square sample_bytes must be an integer from 0 to {MAX_SAMPLE_BYTES}")
        if not _is_int(file_size) or not 0 <= file_size <= MAX_FILE_SIZE:
            raise ValueError("chi_square file_size must be a nonnegative integer")
        if sample_bytes < MIN_SAMPLE_BYTES:
            if (statistic, p_value, log10_p_value) != (None, None, None):
                raise ValueError("chi_square: a sample below the minimum length has no measurement")
        else:
            _check_statistic(statistic, sample_bytes, "side")
            if not _is_number(log10_p_value) or log10_p_value > 0:
                raise ValueError("chi_square log10_p_value must be a finite number at most 0")
            expected = log_upper_tail(statistic) / _LN10
            if abs(log10_p_value - expected) > _TOLERANCE * max(1.0, abs(expected)):
                raise ValueError("chi_square log10_p_value does not match its statistic")
            if not _is_number(p_value) or not 0 <= p_value <= 1:
                raise ValueError("chi_square p_value must be a number from 0 to 1")
            if not math.isclose(p_value, math.exp(log10_p_value * _LN10), rel_tol=_TOLERANCE, abs_tol=1e-300):
                raise ValueError("chi_square p_value does not match log10_p_value")
            statistic, p_value, log10_p_value = float(statistic), float(p_value), float(log10_p_value)
        for name, value in (("sample_bytes", sample_bytes), ("file_size", file_size), ("statistic", statistic),
                            ("p_value", p_value), ("log10_p_value", log10_p_value)):
            object.__setattr__(self, name, value)

    def __setattr__(self, name, value):
        raise AttributeError("ChiSquareSide is immutable")

    def __delattr__(self, name):
        raise AttributeError("ChiSquareSide is immutable")

    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self  # immutable

    def __eq__(self, other):
        if not isinstance(other, ChiSquareSide):
            return NotImplemented
        return self.to_dict() == other.to_dict()

    __hash__ = None

    @property
    def status(self) -> str:
        return MEASURED if self.sample_bytes >= MIN_SAMPLE_BYTES else BELOW_MINIMUM

    @property
    def short_read(self) -> bool:
        """Fewer bytes were read than the observed size allows (the file changed during sampling)."""
        return self.sample_bytes < min(self.file_size, MAX_SAMPLE_BYTES)

    @property
    def uniformity(self) -> str | None:
        return None if self.p_value is None else uniformity(self.p_value)

    def to_dict(self) -> dict:
        return {"status": self.status, "sample_bytes": self.sample_bytes, "file_size": self.file_size,
                "short_read": self.short_read, "statistic": self.statistic, "p_value": self.p_value,
                "log10_p_value": self.log10_p_value, "uniformity": self.uniformity}

    @classmethod
    def from_dict(cls, value, name: str) -> "ChiSquareSide":
        if not isinstance(value, dict) or set(value) != {"status", "sample_bytes", "file_size", "short_read",
                                                         "statistic", "p_value", "log10_p_value", "uniformity"}:
            raise ValueError(f"chi_square {name} must be null or an object with exactly the side fields")
        side = cls(value["sample_bytes"], value["file_size"], value["statistic"], value["p_value"],
                   value["log10_p_value"])
        for key in ("status", "short_read", "uniformity"):
            stored, derived = value[key], getattr(side, key)
            if type(stored) is not type(derived) or stored != derived:
                raise ValueError(f"chi_square {name}.{key} does not match its measurement")
        return side


def measure_counts(counts, file_size: int) -> ChiSquareSide:
    """A side from the 256 byte counts of a monitor sample (no I/O)."""
    counts = list(counts)
    sample_bytes = sum(counts) if len(counts) == CATEGORIES else -1
    if sample_bytes < MIN_SAMPLE_BYTES:
        if sample_bytes < 0 or any(type(c) is not int or c < 0 for c in counts):
            raise ValueError("counts must be 256 nonnegative integers")
        return ChiSquareSide(sample_bytes, file_size, None, None, None)
    value = statistic(counts)
    p_value, log10_p_value = upper_tail(value)
    return ChiSquareSide(sample_bytes, file_size, value, p_value, log10_p_value)


def measure_sample(data: bytes, file_size: int) -> ChiSquareSide:
    """A side from sampled bytes (no I/O). The bytes are not kept."""
    if not isinstance(data, (bytes, bytearray)) or len(data) > MAX_SAMPLE_BYTES:
        raise ValueError("data must be bytes of at most 64 KiB")
    return measure_counts(byte_counts(data), file_size)


def _comparison(before: ChiSquareSide | None, after: ChiSquareSide | None) -> str:
    if before is None or after is None:
        return NOT_COMPARABLE_MISSING
    if before.uniformity is None or after.uniformity is None:
        return NOT_COMPARABLE_BELOW_MINIMUM
    return f"{before.uniformity.removeprefix('uniformity-')}-to-{after.uniformity.removeprefix('uniformity-')}"


class ChiSquareEvidence:
    """Before/after chi-square observations for one event. Immutable.

    The comparison is computed, never supplied. "Before" is the monitor's stored
    sample of the source path and "after" its current sample of the event path;
    they are not proven to be the same physical file. ``sample_lengths_equal``
    says whether both measured samples have the same length (a different length
    means the two tests saw different amounts of content).
    """

    __slots__ = ("before", "before_missing", "after", "after_missing")

    def __init__(self, before: ChiSquareSide | None, after: ChiSquareSide | None, *,
                 before_missing: str | None = None, after_missing: str | None = None):
        for side in (before, after):
            if side is not None and not isinstance(side, ChiSquareSide):
                raise ValueError("chi_square sides must be chi-square observations or null")
        if (before is None) != (before_missing is not None) or (after is None) != (after_missing is not None):
            raise ValueError("Each chi_square side needs either an observation or a missing reason")
        if before_missing is not None and (type(before_missing) is not str or before_missing not in BEFORE_MISSING):
            raise ValueError("Unknown chi_square before_missing reason")
        if after_missing is not None and (type(after_missing) is not str or after_missing not in AFTER_MISSING):
            raise ValueError("Unknown chi_square after_missing reason")
        for name, value in (("before", before), ("before_missing", before_missing),
                            ("after", after), ("after_missing", after_missing)):
            object.__setattr__(self, name, value)

    def __setattr__(self, name, value):
        raise AttributeError("ChiSquareEvidence is immutable")

    def __delattr__(self, name):
        raise AttributeError("ChiSquareEvidence is immutable")

    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self  # immutable

    def __eq__(self, other):
        if not isinstance(other, ChiSquareEvidence):
            return NotImplemented
        return self.to_dict() == other.to_dict()

    __hash__ = None

    @property
    def comparison(self) -> str:
        return _comparison(self.before, self.after)

    @property
    def sample_lengths_equal(self) -> bool | None:
        if self.comparison in {NOT_COMPARABLE_MISSING, NOT_COMPARABLE_BELOW_MINIMUM}:
            return None
        return self.before.sample_bytes == self.after.sample_bytes

    def to_dict(self) -> dict:
        return {
            "format": FORMAT, "collector": COLLECTOR,
            "degrees_of_freedom": DEGREES_OF_FREEDOM, "minimum_sample_bytes": MIN_SAMPLE_BYTES,
            "p_threshold": P_THRESHOLD,
            "before": self.before.to_dict() if self.before is not None else None,
            "before_missing": self.before_missing,
            "after": self.after.to_dict() if self.after is not None else None,
            "after_missing": self.after_missing,
            "comparison": self.comparison,
            "sample_lengths_equal": self.sample_lengths_equal,
        }

    @classmethod
    def from_dict(cls, value) -> "ChiSquareEvidence":
        """Load untrusted evidence (exports, IPC). Strict: refuses anything inconsistent.

        The statistic must be achievable for its sample length and the p-values
        must match it. A valid ``collector`` value is a provenance claim in the
        data, not proof of where the evidence came from.
        """
        if not isinstance(value, dict) or set(value) != {"format", "collector", "degrees_of_freedom",
                                                         "minimum_sample_bytes", "p_threshold", "before",
                                                         "before_missing", "after", "after_missing", "comparison",
                                                         "sample_lengths_equal"}:
            raise ValueError("chi_square must be an object with exactly the chi-square-v1 fields")
        if type(value["format"]) is not str or value["format"] != FORMAT:
            raise ValueError("Unsupported chi_square format")
        if type(value["collector"]) is not str or value["collector"] != COLLECTOR:
            raise ValueError("Unrecognised chi_square collector")
        if (not _is_int(value["degrees_of_freedom"]) or value["degrees_of_freedom"] != DEGREES_OF_FREEDOM
                or not _is_int(value["minimum_sample_bytes"]) or value["minimum_sample_bytes"] != MIN_SAMPLE_BYTES
                or type(value["p_threshold"]) is not float or value["p_threshold"] != P_THRESHOLD):
            raise ValueError("Unsupported chi_square method parameters")
        before = None if value["before"] is None else ChiSquareSide.from_dict(value["before"], "before")
        after = None if value["after"] is None else ChiSquareSide.from_dict(value["after"], "after")
        evidence = cls(before, after, before_missing=value["before_missing"], after_missing=value["after_missing"])
        if type(value["comparison"]) is not str or value["comparison"] != evidence.comparison:
            raise ValueError("chi_square comparison does not match its sides")
        equal = value["sample_lengths_equal"]
        if type(equal) is not type(evidence.sample_lengths_equal) or equal != evidence.sample_lengths_equal:
            raise ValueError("chi_square sample_lengths_equal does not match its sides")
        return evidence


def chi_square_evidence(before: ChiSquareSide | None, after: ChiSquareSide | None, operation: str, *,
                        before_unmeasured: str | None = None, after_unmeasured: str | None = None,
                        ) -> ChiSquareEvidence:
    """Combine the stored and current observations for one event, naming any gap.

    ``*_unmeasured`` gives the reason when a file sample exists but has no
    chi-square observation ("not_collected" or "deferred_under_load"). Without
    it, a missing before side is ``not_in_baseline`` and a missing after side is
    ``deleted`` or ``unreadable``.
    """
    before_missing = None if before is not None else (before_unmeasured or "not_in_baseline")
    if after is not None:
        after_missing = None
    elif after_unmeasured is not None:
        after_missing = after_unmeasured
    else:
        after_missing = "deleted" if operation == "deleted" else "unreadable"
    return ChiSquareEvidence(before, after, before_missing=before_missing, after_missing=after_missing)
