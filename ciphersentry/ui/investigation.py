"""Read-only Investigation formatter for one stored record (M7-C.1).

A pure function of an already-stored record: an event from ``EventStore._event_dict``
or an alert from ``EventStore._alert_dict``, plus (for events only) the result of
the existing bounded ETW audit lookup ``EventStore.recent_etw_candidates``. There
is no Qt, database, clock, file access, randomness or network here.

Boundaries (M7-C.1 owner decisions OD-1..OD-10):

* Nothing is re-scored, re-measured or re-read. Every value comes from the record
  or from the supported lookup; absent values are reported as not recorded,
  never filled in, and a mismatched points total is reported, never corrected.
* Event and alert identities are separate (``Event #n`` / ``Alert #n``). Alerts are
  assessment-only: no alert-to-event association is inferred (OD-2).
* The Behaviour Timeline is the recorded operation-correlation summary only; no
  timestamped sequence rows are produced (OD-1).
* ETW candidates are linked only by an exact integer ``folder_event_id`` within the
  bounded lookup, are always unverified, and never score or authorise (OD-9).
* The Response Audit is the stored snapshot; later actions are not matched by
  process ID or time (OD-5).
* Chi-square evidence recorded under a policy that does not score it is shown and
  labelled not scored (OD-8). Educational examples are not part of a record (OD-3).
"""
from __future__ import annotations

from dataclasses import dataclass

from ..engine import RULE_CHI_SQUARE_TRANSITION, UNSCORED_LEVEL
from .explanations import bounded
from .history import (
    ACTION_TEXT, ALERT_TITLE_OTHER, ALERT_TITLES, ITEM_LIMIT, LEGACY_LEVEL, NOT_RECORDED, OUTCOME_TEXT, SOURCE_SHORT,
    TEXT_LIMIT, UNAVAILABLE, AlertView, RecordedSignal, _int, _missing, _number, _source_kind, _window_summary,
    config_rows, display_path, display_text, filename, format_time, level_tone, policy_rows, policy_short,
    recorded_signals, response_rows, writer_text, yes_no,
)

EVENT = "event"
ALERT = "alert"
KINDS = (EVENT, ALERT)
ETW_LOOKUP_LIMIT = 100        # OD-9: the existing latest-100 ETW audit lookup
MAX_CANDIDATES_SHOWN = 10
MAX_BLOCKS = 16
SECTION_KEYS = ("risk", "file", "timeline", "process", "response")
SECTION_TITLES = {"risk": "Risk Breakdown", "file": "File Intelligence", "timeline": "Behaviour Timeline",
                  "process": "Process Intelligence", "response": "Response Audit"}

# --- Fixed wording -----------------------------------------------------------------
EYEBROW = "SELECTED HISTORICAL RECORD"
EMPTY_TITLE = "No record selected"
EMPTY_BODY = ("Choose an event in File Activity or an alert in Security Alerts, then use Open in Investigation. "
              "Investigation shows stored records only; the live assessment stays on the Overview.")
READ_ONLY_NOTE = ("Read-only. Values are shown exactly as recorded; nothing is re-scored, re-measured or re-read, "
                  "and no process action is available here.")
ORIGINAL_RECORD = "View original record"
TECHNICAL_ALERT_HEADING = "Original stored alert record"
NOT_RECORDED_EVIDENCE = "Not recorded (the collector was not enabled for this record, or the record predates it)"
ALERT_NOT_LINKED = ("This alert records the window-level assessment. Alerts are not linked to a single file "
                    "observation, so no file evidence is shown for it.")
ALERT_NO_TIMELINE = ("This alert records the window-level assessment. Alerts are not linked to a single file "
                     "observation, so no same-path summary is shown for it.")
LAB_NO_SUPPLEMENTARY = ("Not available for lab workload records: the lab worker reports cooperative telemetry only, "
                        "and the folder monitor's supplementary samples were not collected.")
LAB_NO_TIMELINE = ("Not available for lab workload records: they carry no operation-correlation evidence.")
SCORE_NOTE = "Heuristic points out of 100, not a probability."
CONTEXT_NOTE = ("Process context is descriptive only and contributes 0 points under Policies A and D; it is never "
                "an independent fifth score.")
CONFIG_NOTE = "Thresholds, window and weights are read from this record, not from the current settings."
SHANNON_SCOPE = {"folder": "Bits per byte (0–8), sampled from at most the first 64 KiB by the folder monitor; "
                           "not a whole-file measurement.",
                 "lab": "Bits per byte (0–8), reported by the Simulation Lab worker's cooperative telemetry."}
SHANNON_SCOPE_UNKNOWN = "Bits per byte (0–8); measurement scope not recorded."
BLOCK_NOTE = ("4 KiB blocks, up to 16 (the first 64 KiB). Each block's status is the stored comparison; equal "
              "entropy values do not mean unchanged content. Colours are a visual aid only.")
HEADER_NOTE = ("First 1,024 bytes only. A label names the bytes observed, not a valid file format; nothing is "
               "parsed or decompressed.")
CHI_NOTE = ("Pearson chi-square with 255 degrees of freedom, upper-tail p. p > 0.01 means uniformity not rejected; "
            "p ≤ 0.01 means rejected. Samples under 1,280 bytes are not tested. This is not a probability of "
            "encryption: compressed and other random-like content can also look uniform.")
TIMELINE_NOTE = ("Recorded summary only: same lexical path, bounded window. No timestamped sequence is stored, so "
                 "this is not an attack reconstruction and does not establish a common writer, file identity or "
                 "causality.")
DESTINATION_NOTE = ("A cached destination sample may come from the baseline taken when monitoring started; it does "
                    "not prove the destination existed at the moment of the move.")
WRITER_NOTE = "Folder notifications do not identify the writing process."
ETW_NOTE = ("ETW candidates are separate audit records. A reported process ID is unverified even when only one "
            "candidate exists. ETW evidence never changes a score and never authorises a process action.")
ETW_FIXED = "No verified writer · No containment authority · Not scored"
ALERT_NO_ETW = "Alerts are not linked to folder observations, so no ETW association is shown."
ETW_NOT_LOOKED_UP = "ETW audit records were not looked up for this view."
RELEASE_NOTE = ("Release and later lab actions are separate audit records. This snapshot shows the state when the "
                "decision was recorded and is never updated; later actions are not matched to it.")
PERMISSION_NOTE = ("Permission is not an attempt, and an attempt is not success. \"Not attempted\" is different "
                   "from an attempt that failed.")
NO_ACTION_NOTE = "Investigation performs no process action and does not change any record."
ELIGIBILITY_NOTE = "Eligibility is recorded for review only; it is not authorisation."

MISSING_REASONS = {
    "not_in_baseline": "Not in the baseline (new file, baseline limit reached, or unreadable earlier)",
    "not_measured": "Not measured (block collection was off when sampled)",
    "not_collected": "Not collected (collection was off when sampled)",
    "deferred_under_load": "Deferred under load (monitor backlog); not measured",
    "deleted": "File deleted; not read",
    "unreadable": "Unreadable when sampled",
}
HEADER_LABELS = {
    "zip-local-header-at-0": "ZIP local-file header at byte 0",
    "ole-cfb-signature-at-0": "OLE compound-file signature at byte 0",
    "pdf-header-at-0": "PDF header at byte 0",
    "pdf-header-within-1024": "PDF header within the first 1,024 bytes",
    "none-recognised": "No recognised signature",
    "empty": "Empty (0 bytes read)",
    "indeterminate": "Indeterminate",
}
HEADER_COVERAGE = {
    "first-1024": "1,024 bytes examined",
    "size-matched-short-sample": "fewer than 1,024 bytes, equal to the observed size",
    "size-discrepancy": "fewer than 1,024 bytes, different from the observed size",
}
HEADER_COMPARISON = {
    "same-label": "Same label before and after",
    "different-label": "Different label before and after",
    "not-comparable-missing": "Not comparable: one side was not observed",
    "not-comparable-indeterminate": "Not comparable: one side is indeterminate",
}
CHI_UNIFORMITY = {"uniformity-rejected": "uniformity rejected (p ≤ 0.01)",
                  "uniformity-not-rejected": "uniformity not rejected (p > 0.01)"}
CHI_COMPARISON = {
    "not-comparable-missing": "Not comparable: one side was not observed",
    "not-comparable-below-minimum": "Not comparable: a sample was under the 1,280-byte minimum",
}
HISTORY_MISSING = {
    "not-observed": "No earlier observation of this path in this monitoring session (or it left the bounded cache)",
    "expired": "The earlier observation is older than the correlation window",
    "out-of-order": "The earlier record is newer than this observation (clock step or reordering); not used",
}
RELATIONSHIPS = {
    "move-onto-previously-observed-path": "The move's destination path had observed state before the move. This "
                                          "does not prove the same file was replaced.",
    "move-to-path-without-observed-state": "The move's destination path had no observed state before the move.",
    "repeat-observation-of-path": "This path was observed earlier within the correlation window.",
    "no-recent-observation-of-path": "No earlier observation of this path within the correlation window.",
}
CHECK_LABELS = {
    "simulation_mode": "Simulation mode",
    "high_risk": "High risk",
    "corroborating_evidence": "Corroborating evidence (three or more families)",
    "cooperative_lab_attribution": "Cooperative lab attribution",
    "stable_process_context": "Stable process context",
    "essential_process_excluded": "Essential-process exclusion",
    "managed_identity_revalidated": "Managed identity revalidated",
    "worker_running": "Worker running",
    "worker_not_released": "Worker not released",
    "worker_not_already_suspended": "Worker not already suspended",
    "standard_detection_policy": "Standard detection policy",
    "registered_detection_policy": "Registered detection policy",
}
RESPONSE_PILLS = {"alert_only": ("ALERT-ONLY", "info"), "suspend_lab": ("LAB RESPONSE DECISION", "warning"),
                  "monitor": ("MONITORING ONLY", "neutral"), "none": ("NO RESPONSE DECISION", "neutral")}


# --- View objects --------------------------------------------------------------------
@dataclass(frozen=True)
class Group:
    """One card inside a section. ``detail`` groups are collapsed until opened."""
    title: str
    status: str = ""
    tone: str = "neutral"
    rows: tuple[tuple[str, str], ...] = ()
    notes: tuple[str, ...] = ()
    signals: tuple[RecordedSignal, ...] = ()
    cards: tuple[tuple[str, str], ...] = ()        # compact recorded counts
    blocks: tuple[str, ...] | None = None          # stored per-block statuses (never synthesised)
    detail: bool = False


@dataclass(frozen=True)
class Section:
    key: str
    title: str
    summary: str
    groups: tuple[Group, ...] = ()
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class InvestigationView:
    kind: str
    record_id: int | None
    identity: str
    title: str
    meta: str
    score_text: str
    level_text: str
    tone: str
    recorded_time: str
    context: tuple[tuple[str, str], ...]
    limitations: tuple[str, ...]
    sections: tuple[Section, ...]

    def section(self, key: str) -> Section:
        return next(section for section in self.sections if section.key == key)


# --- Small helpers ---------------------------------------------------------------------
def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _text(value, home=None, limit: int = ITEM_LIMIT) -> str:
    return bounded(display_text(str(value), home), limit)


def _count(value) -> str:
    number = _int(value)
    return f"{number:,}" if number is not None else NOT_RECORDED


def _seconds(value) -> str:
    number = _number(value)
    return f"{number:.3f} s" if number is not None else NOT_RECORDED


def _missing_reason(value) -> str:
    if not isinstance(value, str):
        return NOT_RECORDED
    return MISSING_REASONS.get(value, f"Recorded reason: {bounded(value, 80)}")


def _identity(kind: str, record_id) -> str:
    prefix = "Event" if kind == EVENT else "Alert"
    return f"{prefix} #{record_id}" if record_id is not None else f"{prefix} (identifier not recorded)"


def _level_text(level: str) -> str:
    if level == UNSCORED_LEVEL:
        return "Unscored"
    if level == LEGACY_LEVEL:
        return "Elevated (legacy level)"
    return level or NOT_RECORDED


def _policy_name(response) -> str | None:
    policy = _dict(_dict(response).get("policy"))
    name = policy.get("name")
    return name if isinstance(name, str) and name else None


# --- Risk Breakdown --------------------------------------------------------------------
def _risk(assessment: dict, level: str, score, home) -> Section:
    signals = recorded_signals(assessment)
    unscored = level == UNSCORED_LEVEL
    features = _dict(assessment.get("features"))
    config = _dict(assessment.get("config"))
    level_text = _level_text(level)
    if unscored:
        late = _number(features.get("late_by_seconds"))
        if late is None:
            late_text = "late by an unrecorded interval"
        elif late > 0:
            late_text = f"late by {late:.3f} s"
        else:   # shown as recorded, but not presented as a lateness
            late_text = f"recorded lateness {late:.3f} s is not positive; shown as recorded"
        summary = (f"Unscored. This observation arrived after its evidence window had closed ({late_text}) and was "
                   "stored without a score; no indicator was scored.")
    else:
        contributing = sum(1 for signal in signals if signal.points and signal.points > 0)
        summary = (f"Recorded score {score if score is not None else NOT_RECORDED} out of 100 ({level_text}). "
                   f"{contributing} of {len(signals)} recorded indicators contributed points. {SCORE_NOTE}")
    groups = [Group("Recorded indicators", f"{len(signals)} recorded" if signals else NOT_RECORDED,
                    "info" if signals else "neutral", signals=signals,
                    notes=() if signals else ("No indicator was recorded in this record.",))]
    if unscored:
        total_rows = (("Recorded score", "— (Unscored; stored numerically as 0)"),
                      ("Sum of recorded points", "Not applicable (not scored)"))
        total_status, total_tone = "Unscored", "neutral"
    else:
        points = [signal.points for signal in signals]
        if not signals or any(value is None for value in points):
            total_rows = (("Sum of recorded points", "Not computed: points were not recorded for every indicator"),
                          ("Recorded score", f"{score} / 100" if score is not None else NOT_RECORDED))
            total_status, total_tone = NOT_RECORDED, "neutral"
        else:
            total = sum(points)
            equal = score is not None and total == score
            total_rows = (("Sum of recorded points", f"{total} / 100"),
                          ("Recorded score", f"{score} / 100" if score is not None else NOT_RECORDED),
                          ("Check", "Equal to the recorded score" if equal else
                           "Differs from the recorded score; both are shown as recorded and nothing is corrected"))
            total_status, total_tone = ("Equals recorded score", "info") if equal else ("Differs", "warning")
    groups.append(Group("Total", total_status, total_tone, total_rows))
    groups.append(Group("Recorded configuration", "From this record", "info" if config else "neutral",
                        tuple(config_rows(config)), (CONFIG_NOTE,)))
    rules = features.get("experimental_rules")
    if isinstance(rules, dict) and rules:
        rows = []
        for name, detail in list(rules.items())[:4]:
            values = [f"{key.replace('_', ' ')} {value}" for key, value in _dict(detail).items()
                      if isinstance(key, str) and (isinstance(value, (int, float, str)) or value is None)
                      and not isinstance(value, bool)][:8]
            rows.append((_text(name, home, 80), bounded(" · ".join(values) or NOT_RECORDED, TEXT_LIMIT)))
        groups.append(Group("Experimental rule credit", "Alert-only rule", "warning", tuple(rows),
                            ("Recorded by an experimental, alert-only policy; shown as recorded.",), detail=True))
    elif config.get("experimental_rules"):
        groups.append(Group("Experimental rule credit", NOT_RECORDED, "neutral",
                            (("Rule detail", NOT_RECORDED),)))
    return Section("risk", SECTION_TITLES["risk"], summary, tuple(groups), (CONTEXT_NOTE, READ_ONLY_NOTE))


# --- File Intelligence -----------------------------------------------------------------
def _side_size(side: dict) -> str:
    sample, size = _int(side.get("sample_bytes")), _int(side.get("file_size"))
    if sample is not None and size is not None:
        text = f"{sample:,} of {size:,} bytes sampled"
    elif sample is not None:
        text = f"{sample:,} bytes sampled · file size not recorded"
    else:
        text = "sample size not recorded"
    if side.get("short_read") is True:
        text += " · short read"
    return text


def _shannon(record: dict, kind: str) -> Group:
    before, after = _number(record.get("entropy_before")), _number(record.get("entropy_after"))
    rows = [("Before", f"{before:.2f} / 8 bits/byte" if before is not None else "Not measured"),
            ("After", f"{after:.2f} / 8 bits/byte" if after is not None else "Not measured")]
    if before is not None and after is not None:
        rows.append(("Change", f"{after - before:+.2f} bits/byte"))
    else:
        rows.append(("Change", "Not comparable (a side was not measured)"))
    status = "Recorded" if before is not None or after is not None else "Not measured"
    return Group("Shannon entropy", status, "info" if status == "Recorded" else "neutral", tuple(rows),
                 (SHANNON_SCOPE.get(kind, SHANNON_SCOPE_UNKNOWN),))


def _blocks(value) -> list[Group]:
    if not isinstance(value, dict):
        return [Group("Block entropy", NOT_RECORDED, "neutral", notes=(NOT_RECORDED_EVIDENCE,))]
    before, after = _dict(value.get("before")), _dict(value.get("after"))
    rows = [("Before sample", _side_size(before) if before else _missing_reason(value.get("before_missing"))),
            ("After sample", _side_size(after) if after else _missing_reason(value.get("after_missing")))]
    raw = value.get("blocks")
    statuses = None
    if isinstance(raw, list) and 0 < len(raw) <= MAX_BLOCKS and all(isinstance(item, str) for item in raw):
        statuses = tuple(raw)
    summary = _dict(value.get("summary"))
    if statuses is not None:
        counts = [f"{name.replace('_', ' ')} {_count(summary.get(name))}"
                  for name in ("changed", "unchanged", "length_changed", "before_only", "after_only")]
        rows.append(("Block statuses", " · ".join(counts)))
        rise = _number(summary.get("max_rise"))
        rows.append(("Largest rise among changed blocks",
                     f"{rise:+.3f} bits/byte" if rise is not None else "None (no changed block)"))
        changed = sum(item == "changed" for item in statuses)
        status, tone = f"{changed} of {len(statuses)} blocks changed", "info"
    else:
        rows.append(("Block statuses", "Not comparable (a side was not measured)"))
        status, tone = "Partial", "warning" if "deferred_under_load" in (value.get("before_missing"),
                                                                        value.get("after_missing")) else "neutral"
    groups = [Group("Block entropy", status, tone, tuple(rows), (BLOCK_NOTE,), blocks=statuses)]
    if statuses is not None:
        before_values = before.get("entropy") if isinstance(before.get("entropy"), list) else []
        after_values = after.get("entropy") if isinstance(after.get("entropy"), list) else []
        detail = []
        for index, state in enumerate(statuses):
            def at(values):
                number = _number(values[index]) if index < len(values) else None
                return f"{number:.2f}" if number is not None else "—"
            detail.append((f"Block {index + 1} ({index * 4}–{index * 4 + 4} KiB)",
                           f"{state.replace('_', ' ')} · {at(before_values)} → {at(after_values)} bits/byte"))
        groups.append(Group("Per-block stored values", f"{len(statuses)} blocks", "neutral", tuple(detail),
                            ("Text equivalent of the block strip.",), detail=True))
    return groups


def _header(value) -> Group:
    if not isinstance(value, dict):
        return Group("File header", NOT_RECORDED, "neutral", notes=(NOT_RECORDED_EVIDENCE,))

    def side(data, missing):
        data = _dict(data)
        if not data:
            return _missing_reason(missing)
        label = data.get("signature")
        shown = HEADER_LABELS.get(label, f"Recorded label: {bounded(str(label), 60)}")
        coverage = HEADER_COVERAGE.get(data.get("coverage"), NOT_RECORDED)
        return f"{shown} · {coverage}"

    comparison = value.get("comparison")
    rows = (("Before", side(value.get("before"), value.get("before_missing"))),
            ("After", side(value.get("after"), value.get("after_missing"))),
            ("Comparison", HEADER_COMPARISON.get(comparison, NOT_RECORDED)))
    return Group("File header", HEADER_COMPARISON.get(comparison, NOT_RECORDED).split(":")[0], "info", rows,
                 (HEADER_NOTE,))


def _p_text(side: dict) -> str:
    p_value, log10 = _number(side.get("p_value")), _number(side.get("log10_p_value"))
    if p_value is not None and p_value > 0:
        return f"p = {p_value:.3g}"
    if log10 is not None:
        return f"p ≈ 10^{log10:.1f} (from the recorded log10 p; p underflows to 0)"
    return "p not recorded"


def _chi(value, response, config) -> Group:
    rules = config.get("experimental_rules") if isinstance(config.get("experimental_rules"), (list, tuple)) else ()
    if not isinstance(value, dict):
        return Group("Chi-square uniformity", NOT_RECORDED, "neutral", notes=(NOT_RECORDED_EVIDENCE,))

    def side(data, missing):
        data = _dict(data)
        if not data:
            return _missing_reason(missing)
        if data.get("status") == "below-minimum-sample":
            return f"Below the 1,280-byte minimum ({_count(data.get('sample_bytes'))} bytes); not tested"
        statistic = _number(data.get("statistic"))
        return (f"χ² {statistic:.1f}" if statistic is not None else "χ² not recorded") + \
               f" · {_p_text(data)} · {_side_size(data)} · " + \
               CHI_UNIFORMITY.get(data.get("uniformity"), "uniformity not recorded")

    comparison = value.get("comparison")
    if isinstance(comparison, str) and comparison in CHI_COMPARISON:
        compared = CHI_COMPARISON[comparison]
    elif isinstance(comparison, str) and comparison.count("-to-") == 1:
        first, second = comparison.split("-to-")
        compared = f"Before {first.replace('-', ' ')} → after {second.replace('-', ' ')}"
    else:
        compared = NOT_RECORDED
    equal = value.get("sample_lengths_equal")
    rows = (("Before", side(value.get("before"), value.get("before_missing"))),
            ("After", side(value.get("after"), value.get("after_missing"))),
            ("Comparison", compared),
            ("Sample lengths equal", yes_no(equal) if isinstance(equal, bool) else NOT_RECORDED))
    if RULE_CHI_SQUARE_TRANSITION in rules:
        status, tone = "Read by an experimental rule", "warning"
        scoring = (f"Read by the experimental rule {RULE_CHI_SQUARE_TRANSITION} as part of the entropy family "
                   "only; that policy is alert-only.")
    else:
        name = _policy_name(response)
        status, tone = "Not scored", "neutral"
        scoring = ("Recorded; not scored under the recorded policy"
                   + (f" (Policy {name})." if name else "."))
    return Group("Chi-square uniformity", status, tone, rows + (("Scoring", scoring),), (CHI_NOTE,))


def _file(kind: str, record: dict, assessment: dict) -> Section:
    if kind == ALERT:
        return Section("file", SECTION_TITLES["file"], ALERT_NOT_LINKED)
    source = record.get("source") if record.get("source") in SOURCE_SHORT else ""
    shannon = _shannon(record, source)
    if source == "lab":
        groups = (shannon, Group("Supplementary evidence", UNAVAILABLE, "neutral", notes=(LAB_NO_SUPPLEMENTARY,)))
        return Section("file", SECTION_TITLES["file"], "Lab workload record: Shannon entropy only. "
                       + LAB_NO_SUPPLEMENTARY, groups)
    response = record.get("response")
    config = _dict(assessment.get("config"))
    groups = [shannon, *_blocks(record.get("block_entropy")), _header(record.get("file_header")),
              _chi(record.get("chi_square"), response, config)]
    recorded = [name for key, name in (("block_entropy", "block entropy"), ("file_header", "file header"),
                                       ("chi_square", "chi-square")) if isinstance(record.get(key), dict)]
    summary = (f"Shannon entropy {shannon.status.lower()}. Supplementary evidence recorded: "
               + (", ".join(recorded) if recorded else "none") + ". Stored observations only; the file is not "
               "read again.")
    return Section("file", SECTION_TITLES["file"], summary, tuple(groups))


# --- Behaviour Timeline ----------------------------------------------------------------
def _history_rows(history, missing, home) -> tuple[tuple[str, str], ...]:
    history = _dict(history)
    if not history:
        return (("Earlier observations", HISTORY_MISSING.get(missing, NOT_RECORDED)),)
    rows = [("Earlier observations", _count(history.get("observations"))),
            ("First", f"{history.get('first_operation', NOT_RECORDED)} · {_seconds(history.get('first_age_seconds'))}"
                      " before this observation"),
            ("Last", f"{history.get('last_operation', NOT_RECORDED)} · {_seconds(history.get('last_age_seconds'))}"
                     " before this observation")]
    moved = history.get("arrived_by_move_from")
    rows.append(("Arrived by a move from", _text(display_path(moved, home), home) if isinstance(moved, str)
                 else "No (not recorded as a move)"))
    return tuple(rows)


def _timeline(kind: str, record: dict, home) -> Section:
    title = SECTION_TITLES["timeline"]
    if kind == ALERT:
        return Section("timeline", title, ALERT_NO_TIMELINE)
    if record.get("source") == "lab":
        return Section("timeline", title, LAB_NO_TIMELINE)
    operation = str(record.get("operation") or NOT_RECORDED)
    correlation = record.get("operation_correlation")
    direct = [("Recorded operation", operation), ("Recorded time", format_time(record.get("timestamp")))]
    oc = _dict(correlation)
    if operation == "moved":
        source = oc.get("move_source")
        direct.append(("Move source", _text(display_path(source, home), home) if isinstance(source, str)
                       else NOT_RECORDED))
    groups = [Group("This observation", "Direct", "info", tuple(direct),
                    ("Reported by the folder notification for this record.",))]
    if not isinstance(correlation, dict):
        groups.append(Group("Earlier observations of this path", NOT_RECORDED, "neutral",
                            notes=(NOT_RECORDED_EVIDENCE,)))
        return Section("timeline", title, "No operation-correlation summary was recorded for this record.",
                       tuple(groups), (TIMELINE_NOTE,))
    window = _number(oc.get("window_seconds"))
    history = _dict(oc.get("history"))
    groups.append(Group("Earlier observations of this path", "Inferred · bounded", "warning",
                        _history_rows(oc.get("history"), oc.get("history_missing"), home)
                        + (("Correlation window", f"{window:g} s" if window is not None else NOT_RECORDED),)))
    destination = oc.get("destination")
    if isinstance(destination, dict):
        cached = _dict(destination.get("cached_sample"))
        entropy, size = _number(cached.get("entropy")), _int(cached.get("file_size"))
        rows = (("Cached sample", f"{entropy:.2f} bits/byte · {size:,} bytes" if entropy is not None
                 and size is not None else "None recorded"),) + \
            _history_rows(destination.get("history"), destination.get("history_missing"), home)
        groups.append(Group("Move destination", "Inferred · bounded", "warning", rows, (DESTINATION_NOTE,)))
    relationship = oc.get("relationship")
    groups.append(Group("Recorded relationship", "Recorded", "info",
                        (("Label", str(relationship) if isinstance(relationship, str) else NOT_RECORDED),
                         ("Meaning", RELATIONSHIPS.get(relationship, NOT_RECORDED)))))
    if history:
        summary = (f"Recorded summary: {_count(history.get('observations'))} earlier observation(s) of this path "
                   f"within {window:g} s" if window is not None else
                   f"Recorded summary: {_count(history.get('observations'))} earlier observation(s) of this path")
        summary += f" (first: {history.get('first_operation', NOT_RECORDED)}). Not an attack reconstruction."
    else:
        summary = ("Recorded summary: " + HISTORY_MISSING.get(oc.get("history_missing"), NOT_RECORDED).lower()
                   + ". Not an attack reconstruction.")
    return Section("timeline", title, summary, tuple(groups), (TIMELINE_NOTE,))


# --- Process Intelligence --------------------------------------------------------------
def _candidate_group(candidate: dict, home) -> Group:
    pids = candidate.get("unverified_event_pids")
    pid_list = [str(pid) for pid in pids if isinstance(pid, int) and not isinstance(pid, bool)][:20] \
        if isinstance(pids, list) else []
    contexts = candidate.get("candidate_process_context")
    names = []
    if isinstance(contexts, list):
        for item in contexts[:10]:
            if isinstance(item, dict) and isinstance(item.get("pid"), int):
                names.append(f"{item['pid']} {bounded(str(item.get('name') or 'name not recorded'), 60)}")
    refs = candidate.get("etw_refs")
    gaps = candidate.get("known_gaps")
    rows = (("Recorded time", format_time(candidate.get("timestamp"))),
            ("Candidate status", str(candidate.get("status", NOT_RECORDED)).replace("_", " ")),
            ("Unverified event PIDs", ", ".join(pid_list) if pid_list else "None reported"),
            ("Candidate process context (descriptive)", "; ".join(names) if names else NOT_RECORDED),
            ("Shared with another folder event", _count(candidate.get("shared_write_count"))),
            ("Reader prior-key candidates", _count(candidate.get("reader_prior_key_candidates"))),
            ("Stream state", _text(candidate.get("stream_state", NOT_RECORDED), home, 80)),
            ("Evidence completeness", _text(candidate.get("evidence_completeness", NOT_RECORDED), home, 80)),
            ("Kernel loss status", _text(candidate.get("kernel_loss_status", NOT_RECORDED), home, 80)),
            ("Known gaps", "; ".join(_text(item, home, 80) for item in gaps[:6]) if isinstance(gaps, list) and gaps
             else "None recorded"),
            ("Provenance", _text(candidate.get("provenance", NOT_RECORDED), home, 120)),
            ("ETW session", _text(candidate.get("etw_session_id", NOT_RECORDED), home, 80)),
            ("ETW references", (f"{len(refs)} recorded" if isinstance(refs, list) else NOT_RECORDED)
             + (" · truncated" if candidate.get("etw_refs_truncated") is True else "")),
            ("Authority", ETW_FIXED))
    cards = (("Matched writes", _count(candidate.get("matched_write_count"))),
             ("System PID 4", _count(candidate.get("system_pid4_writes"))),
             ("Unknown PID", _count(candidate.get("unknown_pid_writes"))),
             ("Candidates (unverified)", f"{len(pid_list)}"))
    return Group("ETW candidate (audit record)", "UNVERIFIED", "warning", rows, cards=cards)


def _process(kind: str, record: dict, assessment: dict, response, candidates, limit: int, home) -> Section:
    attribution = record.get("attribution") if kind == EVENT else assessment.get("attribution")
    if kind == EVENT and attribution in (None, "unavailable") and assessment.get("attribution") == "cooperative_lab":
        attribution = assessment.get("attribution")
    pid = _int(record.get("pid"))
    name = record.get("process_name")
    writer = writer_text(attribution)
    rows = [("Writer", writer),
            ("Recorded process", (bounded(str(name), 80) if name else NOT_RECORDED)
             + (f" · PID {pid}" if pid is not None else "")),
            ("Process context", "Descriptive only · 0 points")]
    notes = []
    lab = attribution == "cooperative_lab"
    if not lab:
        notes.append(WRITER_NOTE)
    groups = [Group("Writer for this record", "Cooperative lab" if lab else "Not verified",
                    "info" if lab else "neutral", tuple(rows), tuple(notes))]
    if lab:
        checks = _dict(_dict(response).get("checks"))
        value = checks.get("managed_identity_revalidated")
        groups.append(Group("Lab worker identity", "Cooperative telemetry", "info",
                            (("Identity", "CipherSentry's registered lab worker (cooperative telemetry)"),
                             ("Identity revalidation at decision", "Met" if value is True else "Not met"
                              if value is False else NOT_RECORDED))))
    if kind == ALERT:
        groups.append(Group("ETW association", "Not linked", "neutral", notes=(ALERT_NO_ETW,)))
        summary = f"{writer}. " + ALERT_NO_ETW
        return Section("process", SECTION_TITLES["process"], summary, tuple(groups), (ETW_NOTE,))
    record_id = _int(record.get("id"))
    if candidates is None:
        groups.append(Group("ETW association", "Not looked up", "neutral", notes=(ETW_NOT_LOOKED_UP,)))
        summary = f"{writer}. {ETW_NOT_LOOKED_UP}"
    else:
        searched = [item for item in candidates if isinstance(item, dict)][:limit]
        matched = [item for item in searched if record_id is not None
                   and type(item.get("folder_event_id")) is int and item["folder_event_id"] == record_id]
        scope = (f"Exact folder-event link only, within the latest {len(searched)} ETW audit records "
                 f"(lookup limit {limit}). Older audit records are not searched.")
        if not matched:
            groups.append(Group("ETW association", "No linked candidate", "neutral",
                                (("Lookup scope", scope),),
                                (f"No linked ETW candidate in the latest {len(searched)} audit records. This does "
                                 "not mean that no ETW evidence exists.",)))
            summary = f"{writer}. No linked ETW candidate within the bounded lookup."
        else:
            groups.append(Group("ETW association", f"{len(matched)} unverified", "warning",
                                (("Lookup scope", scope), ("Linked candidates", str(len(matched)))),
                                (f"Showing {min(len(matched), MAX_CANDIDATES_SHOWN)} of {len(matched)}.",)
                                if len(matched) > MAX_CANDIDATES_SHOWN else ()))
            groups.extend(_candidate_group(item, home) for item in matched[:MAX_CANDIDATES_SHOWN])
            summary = f"{writer}. {len(matched)} ETW candidate record(s) linked by exact folder-event ID; unverified."
    return Section("process", SECTION_TITLES["process"], summary, tuple(groups), (ETW_NOTE,))


# --- Response Audit ---------------------------------------------------------------------
def _response(kind: str, record: dict, assessment: dict, level: str, home) -> Section:
    response = record.get("response") if isinstance(record.get("response"), dict) else None
    key = record.get("key") if kind == ALERT else assessment.get("key")
    source_kind = _source_kind(key, record.get("source") if kind == EVENT else None)
    features = _dict(assessment.get("features"))
    unscored = level == UNSCORED_LEVEL
    families = _int(features.get("contributing_families"))
    eligible = assessment.get("eligible_for_containment")
    eligibility = (("Classification", _level_text(level)),
                   ("Contributing indicator families", f"{families}" if families is not None else NOT_RECORDED),
                   ("Overall containment eligibility", yes_no(eligible) if isinstance(eligible, bool)
                    else NOT_RECORDED),
                   ("Assessment response reason", _text(assessment.get("response_reason"), home, TEXT_LIMIT)
                    if assessment.get("response_reason") else NOT_RECORDED))
    policy = Group("Recorded policy (audit only)", "Audit only", "info", tuple(policy_rows(response)),
                   ("Recorded for audit only; it is not used to permit or perform any action.",))
    if response is None:
        groups = (Group("Recorded decision", NOT_RECORDED, "neutral",
                        (("Recorded response", "No response recorded for this record"),),
                        ("Absent means not recorded; it is not success or failure.",)),
                  Group("Eligibility", "", "neutral", eligibility, (ELIGIBILITY_NOTE,)), policy)
        return Section("response", SECTION_TITLES["response"], "No response recorded for this record.", groups,
                       (RELEASE_NOTE, NO_ACTION_NOTE))
    rows = list(response_rows(response, source_kind, home))
    containment = response.get("containment")
    if isinstance(containment, dict):
        index = next((i for i, (name, _) in enumerate(rows) if name == "OS action attempted"), len(rows))
        rows.insert(index, ("Containment permitted", yes_no(containment.get("permitted"))))
        index = next((i for i, (name, _) in enumerate(rows) if name == "Action succeeded"), len(rows) - 1) + 1
        rows.insert(index, ("Attempt failed", yes_no(containment.get("failed"))))
    action = response.get("action")
    pill, tone = RESPONSE_PILLS.get(action, (NOT_RECORDED.upper(), "neutral"))
    checks = response.get("checks")
    if isinstance(checks, dict) and checks:
        check_rows = tuple((CHECK_LABELS.get(name, str(name).replace("_", " ")),
                            "Met" if value is True else "Not met" if value is False else NOT_RECORDED)
                           for name, value in list(checks.items())[:24])
        met = sum(value is True for value in checks.values())
        check_group = Group("Recorded checks", f"{met} of {len(checks)} met", "info", check_rows,
                            ("Recorded at decision time; nothing is re-checked.",), detail=True)
    elif isinstance(checks, dict):
        check_group = Group("Recorded checks", "None evaluated", "neutral",
                            notes=("No checks evaluated (record not scored)." if unscored
                                   else "No checks were recorded.",))
    else:
        check_group = Group("Recorded checks", NOT_RECORDED, "neutral", notes=(NOT_RECORDED,))
    outcome = response.get("outcome")
    summary = (f"Recorded decision: {dict(rows).get('Recorded decision', NOT_RECORDED)}. Outcome: "
               f"{OUTCOME_TEXT.get(outcome, str(outcome).replace('_', ' ')) if outcome else NOT_RECORDED}. "
               "Snapshot at decision time.")
    groups = (Group("Recorded decision", pill, tone, tuple(rows), (PERMISSION_NOTE,)),
              Group("Eligibility", "", "neutral", eligibility, (ELIGIBILITY_NOTE,)), check_group, policy)
    return Section("response", SECTION_TITLES["response"], summary, groups, (RELEASE_NOTE, NO_ACTION_NOTE))


# --- Whole record ------------------------------------------------------------------------
def build(kind: str, record: dict, etw_candidates: list | None = None, *, etw_limit: int = ETW_LOOKUP_LIMIT,
          home: str | None = None) -> InvestigationView:
    """Format one stored record. ``etw_candidates`` is the bounded ETW lookup (events only)."""
    if kind not in KINDS:
        raise ValueError(f"Unknown record kind: {kind!r}")
    if not isinstance(record, dict):
        raise ValueError("An Investigation record must be a stored record dictionary")
    assessment = _dict(record.get("assessment"))
    level = str(record.get("level") or assessment.get("level") or "")
    unscored = level == UNSCORED_LEVEL
    score = None if unscored else _int(record.get("score"))
    record_id = _int(record.get("id"))
    response = record.get("response") if isinstance(record.get("response"), dict) else None
    config = _dict(assessment.get("config"))
    if kind == EVENT:
        source = record.get("source")
        source_text = SOURCE_SHORT.get(source, str(source) if source else "Source not recorded")
        path = record.get("path")
        title = filename(path) or NOT_RECORDED
        writer = writer_text(record.get("attribution") if record.get("attribution") not in (None, "unavailable")
                             else assessment.get("attribution"))
        record_text = f"{_identity(kind, record_id)} · stored file observation"
        shown_path = display_path(path, home) if isinstance(path, str) and path else NOT_RECORDED
    else:
        alert = AlertView.from_record(record, home)
        source_text = alert.source
        title = ALERT_TITLES.get(level, ALERT_TITLE_OTHER)
        writer = writer_text(assessment.get("attribution"))
        record_text = f"{_identity(kind, record_id)} · stored alert (window assessment)"
        shown_path = "Not applicable (alerts are not linked to a file observation)"
    level_text = _level_text(level)
    action = response.get("action") if response else None
    outcome = response.get("outcome") if response else None
    response_line = (NOT_RECORDED if response is None else
                     f"{ACTION_TEXT.get(action, str(action).replace('_', ' ')) if action else NOT_RECORDED} · "
                     f"{OUTCOME_TEXT.get(outcome, str(outcome).replace('_', ' ')) if outcome else NOT_RECORDED}")
    lookup = (f"ETW: exact folder-event link within the latest {etw_limit} audit records" if kind == EVENT
              else "No file or ETW link (alerts record the window assessment)")
    context = (("Record", record_text),
               ("Recorded time", format_time(record.get("timestamp"))),
               ("File", _text(shown_path, home, TEXT_LIMIT)),
               ("Scope", "Window-level assessment · " + ("not scored" if unscored else _window_summary(assessment))),
               ("Source", source_text),
               ("Response", response_line),
               ("Lookup scope", lookup))
    limitations = tuple(item for item in _missing(assessment, home)[:5])
    meta = f"{source_text} · {policy_short(response, config)} · {writer}"
    sections = (_risk(assessment, level, score, home), _file(kind, record, assessment), _timeline(kind, record, home),
                _process(kind, record, assessment, response, etw_candidates, etw_limit, home),
                _response(kind, record, assessment, level, home))
    return InvestigationView(kind, record_id, _identity(kind, record_id), title, meta,
                             "—" if unscored or score is None else f"{score}/100", level_text,
                             "neutral" if unscored else level_tone(level), format_time(record.get("timestamp")),
                             context, limitations, sections)


def template_texts() -> list[str]:
    """Every fixed sentence, for the forbidden-term test."""
    return [EYEBROW, EMPTY_TITLE, EMPTY_BODY, READ_ONLY_NOTE, ORIGINAL_RECORD, TECHNICAL_ALERT_HEADING,
            NOT_RECORDED_EVIDENCE,
            ALERT_NOT_LINKED, ALERT_NO_TIMELINE, LAB_NO_SUPPLEMENTARY, LAB_NO_TIMELINE, SCORE_NOTE, CONTEXT_NOTE,
            CONFIG_NOTE, *SHANNON_SCOPE.values(), SHANNON_SCOPE_UNKNOWN, BLOCK_NOTE, HEADER_NOTE, CHI_NOTE,
            TIMELINE_NOTE, DESTINATION_NOTE, WRITER_NOTE, ETW_NOTE, ETW_FIXED, ALERT_NO_ETW, ETW_NOT_LOOKED_UP,
            RELEASE_NOTE, PERMISSION_NOTE, NO_ACTION_NOTE, ELIGIBILITY_NOTE, *MISSING_REASONS.values(),
            *HEADER_LABELS.values(), *HEADER_COVERAGE.values(), *HEADER_COMPARISON.values(),
            *CHI_UNIFORMITY.values(), *CHI_COMPARISON.values(), *HISTORY_MISSING.values(), *RELATIONSHIPS.values(),
            *CHECK_LABELS.values(), *(pill for pill, _tone in RESPONSE_PILLS.values()), *SECTION_TITLES.values()]


__all__ = ["ALERT", "EVENT", "ETW_LOOKUP_LIMIT", "TECHNICAL_ALERT_HEADING", "Group", "InvestigationView", "Section",
           "build", "template_texts"]
