# Operation and replacement correlation evidence

**Status (M3B Step 2):** implemented, tested and **on by default** (`FolderMonitor.COLLECT_OPERATION_CORRELATION = True`). It contributes nothing to any score, alert, response or containment decision under `m3-v1`, or under `m3b-v2` without an experimental rule, and it does not change those policies' fingerprints. Since M3B Step 3B it is read by one opt-in, alert-only experimental rule, `operations-related-paths-v1` ([EXPERIMENTAL_SCORING_RULES.md](EXPERIMENTAL_SCORING_RULES.md)). There is no GUI or settings control (it can be switched off only in code, by a subclass or instance attribute). Its explanation in the GUI is planned for M7.

## Purpose

Watchdog reports path-level notifications. For a move it reports both the source and the destination path, but until this step a `FileEvent` kept only the destination (`path`). The source was used only to look up the event's `entropy_before` and was then lost. The monitor's cached sample of the destination was also overwritten without being reported.

Step 2 keeps these relationships as supplementary evidence for later experimental rules (M3B Step 3) and for explanation (M7), without changing what is scored.

## Research motivation

The step adapts ideas from file-operation research to CipherSentry's path-level observations:
- **RansomFisher:** file-access patterns.
- **ERW-Radar:** contextual behavioural correlation.
- **Minerva:** file-based behavioural profiling.
- **ShieldFS:** file-operation relationships and renamed-file tracking.

This is **not** a reproduction of their algorithms. Those systems use kernel-level or per-process telemetry and their own models; CipherSentry only sees watchdog path notifications with no writer identity. No detection performance from those papers applies here.

## What is recorded (`operation-correlation-v1`)

Every folder-monitor event carries an `operation_correlation` object, appended after `block_entropy` and `file_header`.

A temporary file that was created, rewritten and then moved over an existing document:

```json
{
 "format": "operation-correlation-v1",
 "collector": "folder-monitor",
 "window_seconds": 10.0,
 "move_source": "C:\\Users\\<user>\\Documents\\~WRL0001.tmp",
 "history": {"first_operation": "created", "last_operation": "modified", "observations": 2,
             "first_age_seconds": 0.3, "last_age_seconds": 0.2, "arrived_by_move_from": null},
 "history_missing": null,
 "destination": {
   "cached_sample": null,
   "history": {"first_operation": "deleted", "last_operation": "deleted", "observations": 1,
               "first_age_seconds": 0.1, "last_age_seconds": 0.1, "arrived_by_move_from": null},
   "history_missing": null},
 "relationship": "move-onto-previously-observed-path"
}
```

An ordinary first modification in a session:

```json
{"format": "operation-correlation-v1", "collector": "folder-monitor", "window_seconds": 10.0,
 "move_source": null, "history": null, "history_missing": "not-observed", "destination": null,
 "relationship": "no-recent-observation-of-path"}
```

| Field | Kind | Meaning |
|---|---|---|
| `move_source` | **Direct observation** | The source path named by the move notification. Present exactly for `moved` events; the event's `path` is still the destination. |
| `history` | **Inferred association** | Earlier events of this session for the same lexical path: the event path, or for a move, its source path. Gives the first and last operation, the number of observations, the ages of the first and last observation (seconds before this event, by notification time), and `arrived_by_move_from` if that path itself arrived by an earlier move (one step only). |
| `history_missing` | Explicit gap | Why there is no history: `not-observed`, `expired` or `out-of-order` (see below). |
| `destination` | Moves only | What the monitor knew about the destination path before the move. |
| `destination.cached_sample` | Cached, not live | The monitor's cached whole-sample entropy and size of the destination, from the baseline or an earlier event. |
| `destination.history`, `history_missing` | Inferred association | Same-path history of the destination. |
| `relationship` | Computed | One of the four labels below. It is recomputed and checked on load, never trusted as supplied. |

**Relationship labels:**
- `move-onto-previously-observed-path`: a move whose destination has a cached sample or recent history. This is the **potential replacement** case.
- `move-to-path-without-observed-state`: a move to a path with neither.
- `repeat-observation-of-path`: not a move, and the path has recent history.
- `no-recent-observation-of-path`: not a move, and no usable history.

## Correlation, horizon and expiry

- **Associations come only from the same path or an explicit move.** Different paths are never related because they changed close together in time. A create of `x.tmp` and a delete of `y.docx` 10 ms apart stay unrelated.
- **Horizon:** the evidence window. By default this is 10 s; the Controller passes its engine's `window_seconds` when monitoring starts, and changing the policy during a session takes effect at the next start. A path's history is chained while consecutive observations are no more than the window apart. If the last observation is older, the history is reported as `expired` and restarts with the current event, so `first_age_seconds` can exceed the window during sustained activity on one path.
- **Times are notification times** (`observed_at`), so a backlogged notification is still related by when it happened, not when it was processed.
- **`out-of-order`:** the stored record is newer than this notification, for example after a clock step. The newer record is kept, not overwritten.
- **Only emitted events count.** A notification suppressed by the existing duplicate filter is not recorded. The duplicate filter is unchanged: it runs before correlation.
- **Moves:** the source path's record is updated with `moved`. The destination path starts a new record (`first_operation: "moved"`, `arrived_by_move_from` = source). Its previous history appears once, in that move's `destination` field, and is not carried on.
- **Bound:** at most `MAX_CORRELATION_PATHS = 4096` paths, least recently updated first out. That is twice the notification queue bound (2,048), so a full queue of distinct paths drained within one window is not evicted. Removing a record that is still inside the window is counted (`correlation_evicted` in the monitor health). Its later events then report `not-observed`, which is incomplete, never invented. A test measured under 4 MiB of traced memory at full capacity with 70-character paths.
- **Lifecycle:** state belongs to one monitoring session and is cleared in `start()`. The Controller also creates a new monitor for each session and ignores stale deliveries.

## What the evidence does not say

- Equal path strings do not prove the same physical file. `delete a.txt`, then `create a.txt`, is reported as a repeat observation of the path, nothing more. Path strings are compared exactly as the monitor already stores them (absolute, not resolved, case preserved), the same keys as the baseline cache.
- No common writer or process, physical lineage or causal link is inferred; watchdog does not identify the writer.
- A cached destination sample does not prove that the destination existed at the instant of the move. It may be from the baseline taken when monitoring started.
- The destination's cached state **never replaces** the event's `entropy_before`, which remains the source's stored sample exactly as before Step 2.
- A missing history is unknown evidence: never benign, never malicious. Dropped notifications (`dropped_events`) and capacity evictions can both make a history incomplete.

## Legitimate behaviour (counterexamples)

Related operations are normal:
- **Saving documents:** word processors and editors write a temporary file and move it over the original, often after deleting the original (Windows delivered such a delete in the Step 1b-D follow-up).
- **Atomic replacement:** download managers rename `.part` files, and build tools and synchronisation clients replace files atomically.
- **Renames:** users rename and move documents.

A replacement relationship does not prove encryption, and a rename or extension change does not prove ransomware. No blacklist, whitelist or extension rule was added.

## Path safety and trust boundaries

- **Monitored paths only.** Both paths are checked by the existing `_safe_path`. A move into or out of the monitored folder, or a path that resolves outside it, produces no event and no history, as before.
- **No extra reads.** No file is opened, read or queried for correlation; an instrumented test shows identical opens, reads and metadata calls with correlation on and off.
- **Strict loading.** `OperationCorrelation.from_dict` refuses:
  - extra or missing keys;
  - an unknown format, collector, operation or reason;
  - an empty path, an over-long path or one containing a NUL character;
  - a negative or non-finite age, a last observation older than the first, or a history older than its window;
  - a supplied `relationship` that differs from the recomputed one;
  - a `move_source` without a destination, or the reverse.
  `FileEvent` also refuses evidence whose `move_source` does not match whether the event is a move. A valid `collector` is a provenance claim in the data, not proof.
- **Lab worker boundary:** worker events are reported by the cooperative lab child, not observed by the folder monitor. The Controller rejects any worker event with non-null `operation_correlation` through the invalid-worker-response path (the run fails closed and its evidence is kept). A null field is accepted, because dataclass serialization in the worker adds it.
- **Imported evidence** (ablation replay) is validated strictly but is still a claim. It is carried through replay; only the opt-in Step 3B rule reads it, and replayed assessments never authorize a response.
- **Outstanding dependency (unchanged):** a lab worker event carrying *valid* `block_entropy` evidence is still accepted. This gap is not widened by Step 2, but it must be closed before any supplementary evidence contributes to scoring in M3B Step 3. *Closed in M3B Step 3A (worker `block_entropy` and `chi_square` evidence is now rejected).*
- **Privacy:** the evidence adds a second path (the move source) and sometimes a third (`arrived_by_move_from`) to stored events and exports. These are paths inside the monitored folder, like the existing `path` column.

## Compatibility

- Events without the field serialize exactly as before. Existing rows, exports and lab events need no migration, and the SQLite schema is unchanged (`user_version` stays 2); the field is stored inside `event_json`.
- JSON and CSV exports include it when present. `scripts/evaluate.py` run records and frozen evaluation artifacts are unchanged. The attribution probe removes the field, so its report format is unchanged.
- `monitor_health` gains `correlation_evicted`.

## Scoring and containment invariants

No rule version reads the field unless the Step 3B experimental rule `operations-related-paths-v1` is named under `m3b-v2`. The following are unchanged:
- weights 30/35/25/10/0, the 10 s window and thresholds 40/75;
- the indicator calculations, the late-observation (`Unscored`) handling and the duplicate filter;
- the response and containment policy;
- the `m3-v1` fingerprint, `dce51df451e15491ee075618bfe0c09c9268f8f8343686ce9102477f85d6bc97`.

Tests replay all 1,278 M3 pilot events with and without correlation evidence under `m3-v1` and under `m3b-v2` with no rules enabled. Assessments, responses (alert-only and simulation), engine snapshots and expiry counts are identical, and every recorded score and level is reproduced.

## Validation and performance

See [TESTING.md](TESTING.md) for the test coverage.

**Focused Windows check (4 December 2026, one laptop, AC power).**
- **Setup:** the M4 environment gate before every run; the production Controller and a real watchdog observer; 6 runs, 3 with correlation on and 3 with it off.
- **Workload per run:** 20 document edits, 10 temporary-file saves (write, rewrite, delete the original, rename over it), 10 renames, and a burst of 200 creates and 50 deletes. A completed run is about 575 notifications and 311 stored events.

| Run | Correlation | Status | Used for |
|---|---|---|---|
| on-1 | on | completed, **degraded**: started under memory pressure after 8 failed gate attempts; 77 block deferrals; p95 delay 3.66 s | coverage; excluded from the delay comparison |
| off-1 | off | **aborted**: the workload stopped after 8 of its 50 deletes (see below) | excluded from all comparisons |
| off-2, off-3 | off | completed | coverage baseline and delay comparison |
| on-2, on-3 | on | completed | coverage and delay comparison |

**Observed in the 5 completed runs:**
- 0 dropped notifications, 0 late or Unscored events and 0 correlation evictions. The aborted run also had none of these, but only for the part of the workload it ran.
- In all 3 runs with correlation on, every stored event carried valid evidence; all 20 moves carried their source; all 10 temporary-file saves were classified `move-onto-previously-observed-path`.

**Cost, measured directly in the 3 runs with correlation on:**
- Correlation work took 21–35 µs per event on average, about 7–11 ms per run in total.
- Stored `event_json` grew by about 306 bytes per event (263–707 bytes).
- The cost of writing the larger rows to SQLite (on the GUI thread) was not measured separately.

**Delivery delay (observational, 2 eligible runs per arm):**
- p95 notification-to-delivery delay: on-2 1.17 s, on-3 1.80 s; off-2 1.19 s, off-3 1.16 s.
- The correlation work is timed on the monitor thread, before delivery, so it bounds Step 2's contribution to the measured delay at about 10 ms per run. It does not explain the 0.6 s higher p95 in on-3.
- The cause of that variation **was not isolated**. Host load is plausible but not demonstrated, and two runs per arm cannot rule out a small systematic effect.
- This check does not establish that the overhead is zero.

**Behaviour observed that predates Step 2 (this step adds no file I/O):**
- **Delete refused while the monitor samples (`WinError 32`):** in off-1, Windows refused the workload's own delete of a file while the monitor held it open for its normal entropy sample, a sharing violation (Python's `os.open` does not grant delete sharing). The original harness treated this as fatal. The corrected harness records each refused delete or rename, with its Windows error code, in the run record and continues without retrying; completed operations are counted separately. No operation was refused in the two runs made with it, off-3 and on-3. A file write failure or any non-`OSError` exception would still stop the workload with a visible traceback.
- **Sample refused:** in on-3, the monitor could not sample a just-renamed file ("Permission denied") and reported it as a monitor warning. By the monitor code, that event is still emitted with its after sample missing.

Evidence: `Research-Evidence\M3B-Step2-20261204`.

## Remaining dependencies for M3B Step 3

- Close the worker-supplied `block_entropy` provenance gap before any supplementary evidence is scored. *Done in M3B Step 3A.*
- **Outstanding (pre-existing) — Windows `WinError 32`:** while the monitor holds a file open for its entropy sample, another process's delete of that file can fail (sharing violation). Observed once in the Step 2 check. Opening the sample with delete sharing, or otherwise shortening or avoiding the conflict, needs its own reviewed change and tests. It is not part of this evidence-only step. *Corrected in the Windows file-sharing correction (4 December 2026): the monitor now opens samples with delete sharing and closes them before any calculation; deletes, renames and temporary-file saves are no longer refused because of the monitor. A one-step replace by rename onto a file being sampled can still be refused during the brief open; see [WINDOWS_FILE_SHARING.md](WINDOWS_FILE_SHARING.md).*
- Any rule that uses this evidence must be registered under `m3b-v2`, be off by default, and be evaluated on held-out workloads that include the legitimate counterexamples above. *`operations-related-paths-v1` (Step 3B) meets the first two; held-out evaluation remains for Step 3C. In development replay it changed no score, because the original operation count was already at least its tier ([details](EXPERIMENTAL_SCORING_RULES.md#material-limitation-found-during-validation)).*
- Consider whether the cached destination's file-header label should be kept beside its entropy and size. It is not recorded in this step.
- History is path-string based. Case-only renames on Windows, and paths reached through different spellings, are separate keys.
