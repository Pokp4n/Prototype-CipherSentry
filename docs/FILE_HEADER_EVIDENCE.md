# File-header signature evidence

**Status (M3B Step 1b-E):** implemented, tested and **on by default** (`FolderMonitor.COLLECT_FILE_HEADER = True`). It was implemented switched off (Step 1b-C) and switched on only after its performance validation (Step 1b-D) and targeted coverage follow-up were accepted. It is **evidence only**: it contributes nothing to any score, alert, response or containment decision under `m3-v1` or `m3b-v2`, and it does not change the policy fingerprint. There is no GUI or settings control (it can be switched off only in code, by a subclass or instance attribute, as the tests do), and no explanation of it in the GUI until M7.

## What it records

The folder monitor already reads at most the first 64 KiB of a file to compute entropy. When header collection is on, the monitor also looks at the **first 1,024 of those bytes** for four fixed byte patterns:

| Runtime label | Bytes | Minimum bytes examined | M3C research label |
|---|---|---|---|
| `zip-local-header-at-0` | `50 4B 03 04` at offset 0 | 4 | `zip-container` |
| `ole-cfb-signature-at-0` | `D0 CF 11 E0 A1 B1 1A E1` at offset 0 | 8 | `ole-compound-file` |
| `pdf-header-at-0` | `%PDF-` at offset 0 | 5 | `pdf-header-at-0` |
| `pdf-header-within-1024` | `%PDF-` with all five bytes inside the first 1,024, so starting at offset 1–1019 | 6 | `pdf-header-within-1024` |
| `none-recognised` | none of the above in the examined bytes, and the byte count is consistent with the observed size | 1 | `unrecognised` |
| `empty` | zero bytes examined and an observed size of zero | 0 | `unrecognised` |
| `indeterminate` | no pattern found, and the byte count differs from the observed size | — | none (the research input was always complete) |

The patterns, the 1,024-byte boundary and the precedence (ZIP, then OLE, then PDF at 0, then PDF within 1,024) are those of the M3C research evaluator (R5 Step 1C `member_integrity.py`). The runtime labels describe what was observed; the research labels are mapped in `ciphersentry/file_header.py` (`RESEARCH_LABELS`).

**A label names observed bytes, not a validated format.** A plain text file that starts with `PK\x03\x04` is labelled `zip-local-header-at-0`. A ZIP-style header does not mean a DOCX; a compound-file signature does not mean a password-protected document; a PDF header does not mean a valid PDF. No archive is parsed, nothing is decompressed, no entry names are read, and no other format-detection library is used.

Boundary examples (sample of at least 1,024 bytes): `%PDF-` starting at offset 1019 is recognised; starting at 1020, 1023 or 1024 it is not, because the whole pattern is no longer inside the window.

## Coverage: what the byte count says, and what it does not

The sample is **live, not an atomic snapshot**. `file_size` is the size reported by the monitor's existing `fstat` call; the file can grow or shrink between that call and the read. Coverage relates the number of bytes examined to that observed size:

| Coverage | Rule | Meaning |
|---|---|---|
| `first-1024` | 1,024 bytes examined | The first 1,024 sampled bytes were examined, whatever the observed size |
| `size-matched-short-sample` | fewer than 1,024, equal to the observed size | The read ended at the size `fstat` reported. It does not prove the file stayed that size |
| `size-discrepancy` | fewer than 1,024, different from the observed size | The read returned fewer bytes than the observed size (incomplete read, or the file shrank) or more (the file grew) |

Rules that follow from this:

- A complete recognised pattern is reported even from a `size-discrepancy` sample.
- A sample with no pattern and a `size-discrepancy` is `indeterminate`. An incomplete read is never presented as "no signature".
- `empty` means zero bytes were read and `fstat` reported zero. It does not prove the file remained empty after sampling.
- No extra metadata query, open or read is made (checked by an instrumented test).

## Format (`file-header-v1`)

```json
{
 "format": "file-header-v1",
 "collector": "folder-monitor",
 "before": {"signature": "zip-local-header-at-0", "bytes_examined": 1024, "file_size": 18342, "coverage": "first-1024"},
 "before_missing": null,
 "after": {"signature": "ole-cfb-signature-at-0", "bytes_examined": 1024, "file_size": 20480, "coverage": "first-1024"},
 "after_missing": null,
 "comparison": "different-label"
}
```

An incomplete current sample:

```json
{
 "format": "file-header-v1",
 "collector": "folder-monitor",
 "before": {"signature": "none-recognised", "bytes_examined": 1024, "file_size": 4096, "coverage": "first-1024"},
 "before_missing": null,
 "after": {"signature": "indeterminate", "bytes_examined": 312, "file_size": 4096, "coverage": "size-discrepancy"},
 "after_missing": null,
 "comparison": "not-comparable-indeterminate"
}
```

**Comparison** is computed, never supplied:

- `not-comparable-missing` if either side is missing (this takes precedence);
- otherwise `not-comparable-indeterminate` if either side is `indeterminate`;
- otherwise `same-label` or `different-label`.

`same-label` means the two labels are equal. It does **not** mean the bytes, the content or the format are unchanged: a header-preserving overwrite elsewhere in the file keeps the same label. `different-label` is not evidence of encryption: password-protecting a Word document changes a ZIP-style header to a compound-file signature (all 100 password-protected DOCX files in the M3C corpus did this).

**Before and after are not proven to be the same physical file.** "Before" is the monitor's last stored sample for the event's source path (from the baseline or an earlier event); "after" is the current sample of the event path. For a rename these are different paths.

## How missing evidence is represented

| Situation | Representation |
|---|---|
| Header collection switched off for the run (not the default since Step 1b-E; code-level override only) | the `file_header` key is **absent** from the event |
| A sample exists but header collection was off when it was taken (switched on mid-run) | that side `null`, reason `not_collected` |
| No stored sample for the source path: new file, baseline limit reached, or unreadable when the baseline was taken | `before: null`, `before_missing: "not_in_baseline"` |
| Delete notification (the file is not read) | `after: null`, `after_missing: "deleted"` |
| The read was attempted but produced no sample: vanished, not a regular file, or a read error | `after: null`, `after_missing: "unreadable"` |

The existing distinction is kept: a file that vanished before sampling is silent, while any other read error is still reported as a monitor warning. A missing side is unknown evidence, never evidence of suspicious or benign activity.

**Replacement (safe-save) operations.** Many applications write a temporary file and then rename it over the target. The monitor records only the notifications it actually receives. It does not assume Windows sends a separate delete event for the replaced target, and it never invents one. The rename's "before" side is the temporary path's stored sample, or `not_in_baseline` if the temporary file was never sampled; the target's earlier sample is not presented as the rename's "before". Since M3B Step 2 the move source and the target's earlier cached state are recorded separately as [operation-correlation evidence](OPERATION_CORRELATION_EVIDENCE.md).

## Strict loading

`HeaderEvidence.from_dict` (used for exports, replay and any other untrusted input) refuses, rather than repairs:

- extra or missing keys, an unknown `format` or `collector`;
- non-integer or `bool` byte counts and sizes, `bytes_examined` outside 0–1,024, negative or out-of-range sizes;
- unknown labels, unknown or side-mismatched missing reasons, a side with both an observation and a reason (or neither);
- a recognised label below its minimum byte count, `empty` with bytes, `none-recognised` with a size discrepancy, `indeterminate` without one;
- a `coverage` or `comparison` that differs from the value recomputed from the other fields.

The constructors apply the same checks, and the evidence objects are immutable. A valid `collector` value is a **provenance claim in the data, not cryptographic proof** of where the evidence came from.

**Lab worker boundary.** Lab events are reported by the cooperative lab child, not observed by the folder monitor. The Controller therefore rejects any worker event whose `file_header` is not null, through the existing invalid-worker-response handling (the run fails and its evidence is kept). A missing or null field is accepted: dataclass serialization in the worker adds `"file_header": null` to every normal worker event.

## What is never stored

No raw sampled bytes, document contents, archive entry names, new paths, risk points, or malicious/safe verdicts. The baseline keeps only the label and the examined byte count for each file.

**Limited metadata disclosure:** each observed side includes the observed file size. When block evidence is on and not deferred, the same size is already exported; when block evidence is off or deferred, `file_size` is an additional size measurement in exports.

## Compatibility

- Events without header evidence serialize exactly as before. When present, `file_header` is appended last, after `block_entropy`.
- No database schema change (SQLite `user_version` stays 2). The field is stored inside `event_json` and appears in JSON and CSV exports only when collected. Since Step 1b-E, new folder-monitor events carry it by default; rows recorded earlier, lab worker events and runs with collection switched off do not.
- `scripts/evaluate.py` run records and their formats are unchanged; frozen evaluation artifacts are untouched.
- Ablation replay validates the field strictly. Readers that keep only the original fields still load enriched rows.
- The attribution probe removes the field, so its report format is unchanged.

## Cost

The labelling itself is a few fixed-offset comparisons and one bounded search over at most 1,024 bytes already in memory. Step 1b-D measured the cost on one Windows 11 laptop (AC power, environment gate before every run; 20 paired live runs with collection on and off, plus static and micro measurements). All predeclared overhead limits were met:

- **Sampling, ingest and GUI table refresh:** within the limits in all load groups. `refresh_tables` time rose 1.6–10.5% across the 8 on/off pairs (limit 15%); part of this is run-to-run host noise.
- **Stored events:** 376–377 more bytes of `event_json` per event in the live runs (296–397 bytes including the key for the examples above, computed from the serialized strings).
- **Classifier:** 0.85 µs for the slowest case.
- **Memory:** collection on adds no traced memory over collection off. The per-file baseline sample tuple gained two fields in Step 1b-C, whether collection is on or off: each stored sample grew from 80 to 96 bytes (CPython 3.12, 64-bit, `sys.getsizeof`), measured as about 80,000 bytes at the 5,000-file baseline limit.
- **File I/O:** identical opens, reads and metadata queries with collection on and off.

These are measurements of one host and workload set, not general performance guarantees.

## Known limitations

- Only the first 1,024 bytes are checked; partial or header-preserving encryption is invisible to it.
- Legitimate conversions change labels (password protection, compression, format conversion, safe-save replacement).
- Most ordinary files (plain text, images, many binaries) are `none-recognised`, which means nothing on its own.
- Windows does not guarantee that every notification is delivered or ordered; the writing process is never identified.
- Block deferral under natural overload was never observed in validation. Header behaviour during deferral was validated only with a controlled notification delay (Step 1b-D follow-up).
- Mixed versions are not supported: a Controller from before Step 1b-C rejects worker events from this version (they carry `"file_header": null`) and fails the lab run closed.
- **Pre-existing evidence-integrity issue (not changed in this step):** a lab worker event that carries *valid* `block_entropy` evidence is still accepted by the Controller. Worker-supplied block evidence should be reviewed, and rejected or excluded like header evidence, before any supplementary evidence contributes to scoring. *Closed in M3B Step 3A: worker events with non-null `block_entropy` (or `chi_square`) are now rejected like header evidence; see [CHI_SQUARE_EVIDENCE.md](CHI_SQUARE_EVIDENCE.md#trust-boundary-for-supplementary-evidence-phase-b).*
