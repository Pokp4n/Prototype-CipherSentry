"""File-header signature evidence (M3B Step 1b). Evidence only: never scored.

The folder monitor already reads at most the first 64 KiB of a file. This module
looks at the first 1,024 of those bytes for four fixed byte patterns, the same
patterns, boundaries and precedence as the M3C NapierOne research evaluator
(R5 Step 1C ``member_integrity.py``). It performs no file I/O of its own.

A label names the bytes that were observed, nothing more:
- ``zip-local-header-at-0`` does not mean a valid ZIP, DOCX or XLSX file;
- ``ole-cfb-signature-at-0`` does not mean a password-protected document;
- ``pdf-header-*`` does not mean a valid PDF;
- ``none-recognised`` means none of the four patterns is in the examined bytes.
No archive is parsed, nothing is decompressed, and no raw bytes, contents or
entry names are kept. Nothing here contributes to a risk score, an alert or a
response decision. See docs/FILE_HEADER_EVIDENCE.md.

The sample is live, not an atomic snapshot: ``file_size`` is the size reported
by the monitor's existing ``fstat`` call, and the file may change between that
call and the read. Coverage records how the examined byte count relates to that
observed size; it never claims the whole file was verified.
"""
from __future__ import annotations

FORMAT = "file-header-v1"
COLLECTOR = "folder-monitor"
WINDOW_BYTES = 1024
# st_size is a signed 64-bit value; anything larger in imported evidence is invalid.
MAX_FILE_SIZE = 2**63 - 1

ZIP_LOCAL_HEADER = b"PK\x03\x04"
OLE_CFB_SIGNATURE = bytes.fromhex("d0cf11e0a1b11ae1")
PDF_HEADER = b"%PDF-"

ZIP = "zip-local-header-at-0"
OLE = "ole-cfb-signature-at-0"
PDF_AT_0 = "pdf-header-at-0"
PDF_WITHIN = "pdf-header-within-1024"
NONE_RECOGNISED = "none-recognised"
EMPTY = "empty"
INDETERMINATE = "indeterminate"

# Fewest examined bytes that can hold each recognised pattern. A PDF header
# found after offset 0 needs at least one byte before it plus its 5 bytes.
MIN_BYTES = {ZIP: 4, OLE: 8, PDF_AT_0: 5, PDF_WITHIN: 6}
RECOGNISED = frozenset(MIN_BYTES)
LABELS = frozenset(RECOGNISED | {NONE_RECOGNISED, EMPTY, INDETERMINATE})

# Documented correspondence with the M3C research labels (R5 Step 1C). The
# research input was always a complete member prefix, so it had no
# indeterminate state and did not separate empty members from unrecognised ones.
RESEARCH_LABELS = {
    ZIP: "zip-container",
    OLE: "ole-compound-file",
    PDF_AT_0: "pdf-header-at-0",
    PDF_WITHIN: "pdf-header-within-1024",
    NONE_RECOGNISED: "unrecognised",
    EMPTY: "unrecognised",
    INDETERMINATE: None,
}

# How the examined bytes relate to the observed (fstat) size.
FIRST_1024 = "first-1024"                         # 1,024 bytes were examined
SIZE_MATCHED_SHORT = "size-matched-short-sample"  # fewer, equal to the observed size
SIZE_DISCREPANCY = "size-discrepancy"             # fewer, different from the observed size
COVERAGES = frozenset({FIRST_1024, SIZE_MATCHED_SHORT, SIZE_DISCREPANCY})

# Why a side has no observation.
BEFORE_MISSING = frozenset({
    "not_in_baseline",  # no stored sample for the source path (new file, baseline limit, unreadable earlier)
    "not_collected",    # a stored sample exists but header collection was off when it was taken
})
AFTER_MISSING = frozenset({
    "deleted",          # delete notification: the file is not read
    "unreadable",       # vanished, not a regular file, or the read failed
    "not_collected",
})
# A missing side is unknown evidence, never evidence of suspicious (or benign) activity.

SAME = "same-label"
DIFFERENT = "different-label"
NOT_COMPARABLE_MISSING = "not-comparable-missing"
NOT_COMPARABLE_INDETERMINATE = "not-comparable-indeterminate"
COMPARISONS = frozenset({SAME, DIFFERENT, NOT_COMPARABLE_MISSING, NOT_COMPARABLE_INDETERMINATE})

# Shared int objects for examined counts, so stored samples add no int objects.
_COUNTS = tuple(range(WINDOW_BYTES + 1))


def coverage_for(bytes_examined: int, file_size: int) -> str:
    """Coverage derived from the examined byte count and the observed size."""
    if bytes_examined == WINDOW_BYTES:
        return FIRST_1024
    return SIZE_MATCHED_SHORT if bytes_examined == file_size else SIZE_DISCREPANCY


def classify(data: bytes, file_size: int) -> tuple[str, int]:
    """Label the first 1,024 bytes of an existing sample. Pure; no I/O.

    ``data`` is the bytes the monitor already read; ``file_size`` its fstat size.
    Returns ``(label, bytes_examined)``. A recognised pattern is reported even
    from an incomplete sample; a nonmatching sample is only ``none-recognised``
    when its byte count is consistent with the observed size.
    """
    window = data[:WINDOW_BYTES]
    examined = len(window)
    if window[:4] == ZIP_LOCAL_HEADER:
        label = ZIP
    elif window[:8] == OLE_CFB_SIGNATURE:
        label = OLE
    elif window[:5] == PDF_HEADER:
        label = PDF_AT_0
    elif window.find(PDF_HEADER, 1) != -1:  # all 5 bytes inside the window: start offset 1..1019
        label = PDF_WITHIN
    elif coverage_for(examined, file_size) == SIZE_DISCREPANCY:
        label = INDETERMINATE
    elif examined == 0:
        label = EMPTY
    else:
        label = NONE_RECOGNISED
    return label, _COUNTS[examined]


def _is_int(value) -> bool:
    return type(value) is int


def _check_side(signature, bytes_examined, file_size, name: str) -> None:
    if type(signature) is not str or signature not in LABELS:
        raise ValueError(f"file_header {name}.signature is not a known label")
    if not _is_int(bytes_examined) or not 0 <= bytes_examined <= WINDOW_BYTES:
        raise ValueError(f"file_header {name}.bytes_examined must be an integer from 0 to {WINDOW_BYTES}")
    if not _is_int(file_size) or not 0 <= file_size <= MAX_FILE_SIZE:
        raise ValueError(f"file_header {name}.file_size must be a nonnegative integer")
    coverage = coverage_for(bytes_examined, file_size)
    if signature in RECOGNISED:
        if bytes_examined < MIN_BYTES[signature]:
            raise ValueError(f"file_header {name}: {signature} needs at least {MIN_BYTES[signature]} examined bytes")
    elif signature == EMPTY:
        if bytes_examined != 0 or file_size != 0:
            raise ValueError(f"file_header {name}: empty needs zero examined bytes and an observed size of zero")
    elif signature == NONE_RECOGNISED:
        if bytes_examined == 0 or coverage == SIZE_DISCREPANCY:
            raise ValueError(f"file_header {name}: none-recognised needs examined bytes consistent with the observed size")
    elif coverage != SIZE_DISCREPANCY:  # indeterminate
        raise ValueError(f"file_header {name}: indeterminate is only valid for a size-discrepant sample")


class HeaderSide:
    """The header observation for one side of an event. Immutable."""

    __slots__ = ("signature", "bytes_examined", "file_size")

    def __init__(self, signature: str, bytes_examined: int, file_size: int):
        _check_side(signature, bytes_examined, file_size, "side")
        object.__setattr__(self, "signature", signature)
        object.__setattr__(self, "bytes_examined", bytes_examined)
        object.__setattr__(self, "file_size", file_size)

    def __setattr__(self, name, value):
        raise AttributeError("HeaderSide is immutable")

    def __delattr__(self, name):
        raise AttributeError("HeaderSide is immutable")

    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self  # immutable

    def __eq__(self, other):
        if not isinstance(other, HeaderSide):
            return NotImplemented
        return (self.signature, self.bytes_examined, self.file_size) == (
            other.signature, other.bytes_examined, other.file_size)

    __hash__ = None

    @property
    def coverage(self) -> str:
        return coverage_for(self.bytes_examined, self.file_size)

    def to_dict(self) -> dict:
        return {"signature": self.signature, "bytes_examined": self.bytes_examined,
                "file_size": self.file_size, "coverage": self.coverage}

    @classmethod
    def from_dict(cls, value, name: str) -> "HeaderSide":
        if not isinstance(value, dict) or set(value) != {"signature", "bytes_examined", "file_size", "coverage"}:
            raise ValueError(f"file_header {name} must be null or an object with exactly the side fields")
        _check_side(value["signature"], value["bytes_examined"], value["file_size"], name)
        side = cls(value["signature"], value["bytes_examined"], value["file_size"])
        if type(value["coverage"]) is not str or value["coverage"] != side.coverage:
            raise ValueError(f"file_header {name}.coverage does not match its byte count and observed size")
        return side


def _comparison(before: HeaderSide | None, after: HeaderSide | None) -> str:
    if before is None or after is None:
        return NOT_COMPARABLE_MISSING
    if INDETERMINATE in (before.signature, after.signature):
        return NOT_COMPARABLE_INDETERMINATE
    return SAME if before.signature == after.signature else DIFFERENT


class HeaderEvidence:
    """Before/after header observations for one event. Immutable.

    The comparison is computed, never supplied. ``same-label`` means the two
    labels are equal; it does not mean the bytes, content or format are the
    same. The two sides are not proven to be the same physical file.
    """

    __slots__ = ("before", "before_missing", "after", "after_missing")

    def __init__(self, before: HeaderSide | None, after: HeaderSide | None, *,
                 before_missing: str | None = None, after_missing: str | None = None):
        for side in (before, after):
            if side is not None and not isinstance(side, HeaderSide):
                raise ValueError("file_header sides must be header observations or null")
        if (before is None) != (before_missing is not None) or (after is None) != (after_missing is not None):
            raise ValueError("Each file_header side needs either an observation or a missing reason")
        if before_missing is not None and (type(before_missing) is not str or before_missing not in BEFORE_MISSING):
            raise ValueError("Unknown file_header before_missing reason")
        if after_missing is not None and (type(after_missing) is not str or after_missing not in AFTER_MISSING):
            raise ValueError("Unknown file_header after_missing reason")
        for name, value in (("before", before), ("before_missing", before_missing),
                            ("after", after), ("after_missing", after_missing)):
            object.__setattr__(self, name, value)

    def __setattr__(self, name, value):
        raise AttributeError("HeaderEvidence is immutable")

    def __delattr__(self, name):
        raise AttributeError("HeaderEvidence is immutable")

    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self  # immutable

    def __eq__(self, other):
        if not isinstance(other, HeaderEvidence):
            return NotImplemented
        return self.to_dict() == other.to_dict()

    __hash__ = None

    @property
    def comparison(self) -> str:
        return _comparison(self.before, self.after)

    def to_dict(self) -> dict:
        return {
            "format": FORMAT, "collector": COLLECTOR,
            "before": self.before.to_dict() if self.before is not None else None,
            "before_missing": self.before_missing,
            "after": self.after.to_dict() if self.after is not None else None,
            "after_missing": self.after_missing,
            "comparison": self.comparison,
        }

    @classmethod
    def from_dict(cls, value) -> "HeaderEvidence":
        """Load untrusted evidence (exports, IPC). Strict: refuses anything inconsistent.

        A valid ``collector`` value is a provenance claim in the data, not proof
        of where the evidence came from.
        """
        if not isinstance(value, dict) or set(value) != {"format", "collector", "before", "before_missing",
                                                         "after", "after_missing", "comparison"}:
            raise ValueError("file_header must be an object with exactly the file-header-v1 fields")
        if value["format"] != FORMAT or type(value["format"]) is not str:
            raise ValueError("Unsupported file_header format")
        if value["collector"] != COLLECTOR or type(value["collector"]) is not str:
            raise ValueError("Unrecognised file_header collector")
        before = None if value["before"] is None else HeaderSide.from_dict(value["before"], "before")
        after = None if value["after"] is None else HeaderSide.from_dict(value["after"], "after")
        evidence = cls(before, after, before_missing=value["before_missing"], after_missing=value["after_missing"])
        if type(value["comparison"]) is not str or value["comparison"] != evidence.comparison:
            raise ValueError("file_header comparison does not match its sides")
        return evidence


def header_side(signature: str | None, bytes_examined: int | None, file_size: int) -> HeaderSide | None:
    """A side from a monitor sample's stored label, or None if none was collected."""
    if signature is None:
        return None
    return HeaderSide(signature, bytes_examined, file_size)


def header_evidence(before: HeaderSide | None, after: HeaderSide | None, operation: str, *,
                    before_sampled: bool = False, after_sampled: bool = False) -> HeaderEvidence:
    """Combine the stored and current observations for one event, naming any gap.

    ``*_sampled`` says a file sample exists for that side even though it has no
    header observation (collection was off when it was taken): the side is then
    ``not_collected``. Without a sample, a missing before side is
    ``not_in_baseline`` and a missing after side is ``deleted`` or ``unreadable``.
    """
    if before is not None:
        before_missing = None
    else:
        before_missing = "not_collected" if before_sampled else "not_in_baseline"
    if after is not None:
        after_missing = None
    elif after_sampled:
        after_missing = "not_collected"
    else:
        after_missing = "deleted" if operation == "deleted" else "unreadable"
    return HeaderEvidence(before, after, before_missing=before_missing, after_missing=after_missing)
