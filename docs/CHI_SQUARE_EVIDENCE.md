# Chi-square content evidence (M3B Step 3A)

**Status:**
- **Implemented and tested:** Pearson chi-square goodness-of-fit evidence (`chi-square-v1`), computed from the folder monitor's existing sample.
- **Unscored by default:** under `m3-v1`, and under `m3b-v2` without the rule, it does not change scores, alerts, responses or containment eligibility. Since M3B Step 3B it is read by one opt-in, alert-only experimental rule, `entropy-chi-square-transition-v1` ([EXPERIMENTAL_SCORING_RULES.md](EXPERIMENTAL_SCORING_RULES.md)).
- **Off by default:** collection is opt-in through `FolderMonitor.COLLECT_CHI_SQUARE`. Default activation is a separate review decision. Since Step 3B, selecting the experimental rule also enables collection, for that monitoring session only.
- **Detection value not established:** a small development-data comparison is reported below. It is not an independent evaluation.

**Code:**
- `ciphersentry/chi_square.py` (standard library only);
- monitor integration in `ciphersentry/monitor.py`;
- `FileEvent.chi_square` in `ciphersentry/engine.py`;
- tests in `tests/test_chi_square.py`.

## Research basis and project adaptation

| | Davies, Macfarlane and Buchanan (2022), *Entropy* 24(10):1503 ("Paper 23") | CipherSentry `chi-square-v1` |
|---|---|---|
| Input | Whole files | The monitor's existing sample: the first `min(file size, 64 KiB)` bytes, already read for Shannon entropy |
| Condition | Chi-square threshold listed as 0.01 (Table 3); the paper cites the ENT tool, which reports the chi-square probability as a percentage | Pearson chi-square, 255 degrees of freedom, upper-tail probability, strict `p > 0.01` (1%). `p == 0.01` does not meet it |
| Use | One file classified on its own | Recorded before and after each observed change; scored only by the opt-in Step 3B transition rule |
| Reported performance | Table 6: chi-square accuracy 0.90, recall 0.74, precision 0.86, F1 0.79 (Shannon: 0.75, 0.86, 0.50, 0.63), over a much larger mixed corpus | Not claimed. See the development-data comparison below |

CipherSentry's method is a **research-supported adaptation**, not a reproduction of Paper 23's algorithm, data or results. The settings differ:
- whole files versus a bounded monitoring sample;
- single-file classification versus before/after observation.

**Threshold alignment (not established as exact).** Paper 23 lists the chi-square threshold as 0.01 and cites ENT. ENT reports the probability as a percentage ("would exceed this value N percent of the times"). CipherSentry compares a probability (0 to 1) with 0.01, that is 1%. The paper's text has not been checked to show whether its 0.01 was applied to ENT's percentage or to a probability, so exact equivalence to the authors' implementation is **not established**. The threshold is kept at `p > 0.01` and was not retuned.

Paper 17 (ERW-Radar, NDSS 2025) is cited only as supporting work that uses byte-distribution and chi-square measurements as complementary content evidence.

**Limitation of this step:** the Paper 23 PDF could not be text-extracted on this host (no PDF tooling). The published values above are taken from the milestone instructions and the preserved M3C literature records. They were not re-read from the paper in this step, so the threshold alignment above remains unverified.

## Method (exact)

For a sample of N bytes:
1. Count all 256 byte values, including values with zero occurrences.
2. The expected count is E = N / 256 for every value.
3. The statistic is the sum over all values of (observed − E)² / E. It is computed exactly from integer counts as `(256 * Σ observed² − N²) / N`, with one rounding.
4. Degrees of freedom: 255.
5. `p = P(X ≥ statistic)` for X ~ χ²(255): the **upper tail** (survival probability).

**Interpretation:** `p ≤ 0.01` labels the sample `uniformity-rejected`. `p > 0.01` labels it `uniformity-not-rejected`, meaning the bytes are consistent with a uniform distribution at the 1% level.
- Encrypted, compressed and other random-like content can all produce `uniformity-not-rejected`. The label does not say why content is uniform-like.
- Even perfectly random data is labelled `uniformity-rejected` about 1% of the time, because the p-value of truly uniform data is itself uniformly distributed.

**Applicability guardrail:** at least 1,280 sampled bytes, which gives an expected count of at least five per value. This is a project rule, not a Paper 23 value. Shorter samples (including empty files) are recorded as `below-minimum-sample`, with no statistic.

**Numerics:**
- p is the regularized upper incomplete gamma function Q(127.5, statistic/2). It is computed in log space: a series below a + 1, and a modified Lentz continued fraction above.
- `log10_p_value` is always finite. When `p_value` underflows to `0.0` (for example, ordinary text gives p far below 10⁻³⁰⁸), the sample is still a measurement, never a gap.
- No SciPy or other runtime dependency was added.

## Numerical verification

The implementation was compared with SciPy 1.14.1 (`chi2.sf`, `chi2.logsf`, `chisquare`) and mpmath 1.3.0 (60 significant digits). Both were installed in an isolated environment outside the repository.

| Check (1,814 cases) | Result |
|---|---|
| Inputs | Uniform, highly uneven, random-like and structured byte samples at lengths 1,280 to 65,536; a dense grid around the 0.01 critical value (±0.2 in steps of 0.001, and ±5×10⁻⁸ in steps of 10⁻⁹); a log-spaced grid up to the largest possible statistic (255 × 65,536) |
| Largest relative error of p against mpmath (where p is representable) | 1.6 × 10⁻¹³ |
| Largest relative error of `log10 p` against mpmath | 4.8 × 10⁻¹⁴ |
| Largest relative error of the statistic against `scipy.stats.chisquare` | 2.2 × 10⁻¹⁶ |
| Decisions at the 0.01 boundary that differ from the exact (mpmath) value or from SciPy | 0 |
| Underflow cases | 497, all with finite `log10_p_value` |
| Determinism | Bit-identical on repetition |
| Cost | About 85 µs for the statistic and p from existing counts; about 1.9 ms to count 64 KiB from scratch |

The record is `results/N_numeric_reference.json` in the Step 3A evidence package.

## Evidence format (`chi_square`)

| Field | Meaning |
|---|---|
| `format`, `collector` | `chi-square-v1`, `folder-monitor`. The collector value is a provenance claim, not proof |
| `degrees_of_freedom`, `minimum_sample_bytes`, `p_threshold` | Fixed method parameters (255, 1280, 0.01) |
| `before`, `after` | One measurement per side, or `null` with a reason |
| `before_missing` | `not_in_baseline`, `not_collected` or `deferred_under_load` |
| `after_missing` | `deleted`, `unreadable`, `not_collected` or `deferred_under_load` |
| side fields | `status`, `sample_bytes`, `file_size`, `short_read`, `statistic`, `p_value`, `log10_p_value`, `uniformity` |
| `comparison` | Computed. One of `rejected-to-not-rejected`, `rejected-to-rejected`, `not-rejected-to-not-rejected`, `not-rejected-to-rejected`, `not-comparable-missing`, `not-comparable-below-minimum` |
| `sample_lengths_equal` | Whether both measured samples have the same length; `null` when not comparable |

**What is stored:** scalars only. No sampled bytes and no byte histogram are stored. A side describes the measured sample, not the whole file.

**Before/after semantics:** these are those of the existing entropy fields.
- "Before" is the monitor's stored sample of the source path.
- For a move, it is never replaced by the destination's cached sample, which stays in the separate operation-correlation evidence.
- The two sides are path-associated. They are not proven to be the same physical file.

**Strict loading:** loading (`from_dict`, used for exports, IPC and ablation replay) refuses any record that:
- has missing or extra fields;
- uses other method parameters;
- has a statistic that integer counts of the stated sample length cannot produce;
- has a p-value or `log10_p_value` that does not match the statistic (relative tolerance 10⁻⁹, allowing for last-bit platform differences);
- has a `status`, `short_read`, `uniformity`, `comparison` or `sample_lengths_equal` value that does not follow from its measurements.

## Monitor integration

- **No extra file I/O.** Instrumented tests count identical opens, reads, fstat, lstat and stat calls with collection on and off, with block entropy both on and off.
- **Counts reused.** When block entropy is measured, its pass supplies the 256 byte counts (`block_entropy.measure_sample_with_counts`), and the Shannon value stays bit-identical. Otherwise the existing sample bytes are counted once more.
- **Unchanged:** the read limit (first 64 KiB), Shannon values, block, header and correlation evidence, duplicate suppression and emitted events.
- **Under load:** under the block-evidence overload criterion (notification older than `BLOCK_DEFER_AGE_SECONDS`), the measurement is skipped and recorded as `deferred_under_load`. It is counted in `monitor_health["chi_square_deferred"]`.
- **Bounded state.** Each stored baseline sample gains one small immutable object (five scalars); the baseline is bounded by `MAX_BASELINE_FILES`.
- **Session reset.** Session state is reset on `start()`.
- **When off:** no chi-square computation is made, and the field is absent from serialized events, which are therefore identical to earlier versions.

**Enabling it for an experimental evaluation.** There is no GUI control, setting or persisted option. An evaluation script turns collection on for its own run by giving the Controller a monitor subclass, leaving the production default unchanged:

```python
class ChiSquareMonitor(FolderMonitor):
    COLLECT_CHI_SQUARE = True

controller = Controller(data_dir, monitor_factory=ChiSquareMonitor)
```

The Step 3A integration harness (`harness/run_s3a.py`) does exactly this and asserts that `FolderMonitor.COLLECT_CHI_SQUARE` is still `False`. Turning collection on changes only the stored evidence. It does not change the rule version, the policy fingerprint, scores, alerts or responses. (Since Step 3B, the Controller also turns collection on for one session when the active policy names `entropy-chi-square-transition-v1`; see [EXPERIMENTAL_SCORING_RULES.md](EXPERIMENTAL_SCORING_RULES.md).)

## Trust boundary for supplementary evidence (Phase B)

**Corrected:**
- The lab worker's self-reported telemetry is now refused (fail closed, through the existing invalid-worker-response path) when it carries a non-null `block_entropy` or `chi_square` value, even a well-formed one. This closes the block-entropy provenance gap documented in M3B Steps 1b and 2.
- The existing `file_header` and `operation_correlation` refusals are unchanged.
- Null or absent fields (normal and legacy worker messages) are still accepted.
- Monitor-produced evidence still reaches the store.

**Remaining limitations:**
- Strict validation of imported evidence (exports, ablation input) checks consistency, not authenticity. A well-formed record in an export file could have been written by anyone.
- No permission, containment eligibility or attribution was expanded.

## Development-data comparison (NapierOne, offline)

**Data:**
- The frozen M3C secondary cohort: 258 transformation pairs, 200 sources, 458 files. It comprises 58 ransomware-affected pairs (Ryuk and Sodinokibi, 29 each) and 200 legitimate password-protection pairs (DOCX and PDF).
- The 87-pair primary cohort is a nested subset, reported separately and not pooled.
- These files were examined before (M3C), so this is **not an independent holdout**. Pairs from one source are not independent.

**Method:**
- The cohort, archive hashes and frozen M3C results were verified first. Members were read in memory with the M3C evaluator's bounded reader.
- Every Shannon value and every M3C A/B/B-S1 outcome was reproduced bit for bit, with no mismatches.
- No threshold was tuned.

Secondary cohort; each cell is true positives / false positives (of 58 ransomware-affected and 200 legitimate pairs):

| Condition | First 64 KiB (monitor sample) | Whole file |
|---|---|---|
| A: frozen Shannon (after ≥ 7.0 and rise ≥ 1.0) | 0 / 6 | 0 / 9 |
| B: Shannon > 7.95 (Paper 23) | 58 / 80 | 58 / 97 |
| C: chi-square p > 0.01 (Paper 23) | 58 / 8 | 58 / 3 |
| D: chi-square transition (before p ≤ 0.01, after p > 0.01) | 58 / 8 | 58 / 3 |
| E: A or D (one outcome per pair) | 58 / 14 | 58 / 12 |

**Comparability rules:**
- A condition is **ineligible** for a pair when a measurement it needs is unavailable or below the 1,280-byte minimum. A and D need both sides; B and C need the after side; E needs both A and D. Ineligible pairs are counted separately, never as negatives.
- All 258 pairs were eligible under every condition: every sample is at least 1,280 bytes.
- **The before and after sample lengths are not required to be equal.** Length class is used only to split the reported results, never to exclude a pair. The runtime evidence records the same fact in `sample_lengths_equal`.
- In the first-64-KiB scope, 178 pairs have equal sample lengths and 80 do not. In the whole-file scope, every pair differs in length (password protection and encryption both change file size).

Secondary cohort, first 64 KiB, split by sample length. Counts are TP / FN / TN / FP; there were no ineligible pairs in either split:

| Condition | Equal length (46 affected, 132 legitimate) | Different length (12 affected, 68 legitimate) |
|---|---|---|
| A | 0 / 46 / 127 / 5 | 0 / 12 / 67 / 1 |
| B | 46 / 0 / 56 / 76 | 12 / 0 / 64 / 4 |
| C | 46 / 0 / 124 / 8 | 12 / 0 / 68 / 0 |
| D | 46 / 0 / 124 / 8 | 12 / 0 / 68 / 0 |
| E | 46 / 0 / 119 / 13 | 12 / 0 / 67 / 1 |

- **Whole file:** all 258 pairs are in the different-length class (58 affected, 200 legitimate), so its split equals the table above. A: 0/58/191/9; B: 58/0/103/97; C and D: 58/0/197/3; E: 58/0/188/12.
- **Primary cohort, first 64 KiB:** equal length 69 pairs (46 affected, 23 legitimate), different length 18 pairs (12 affected, 6 legitimate). C, D and E have no false positives in either class. B has 8 false positives (equal length) and 1 (different length).
- These counts come from the saved per-pair table, without reading the data again. They are in `M3B-Step3A-Closure-20261204/results/length_stratified.json`, cross-checked against the saved summary with 0 mismatches.

**Primary cohort:** C, D and E give 58/58 true positives and 0/29 false positives in both scopes. B gives 9/29 (sample) and 13/29 (whole-file) false positives.

**Interpretation:**
- On this cohort, the chi-square conditions separate the two ransomware families from password protection far better than either Shannon condition. The 8 (sample) and 3 (whole-file) false positives are all password-protected PDFs; no password-protected DOCX qualified.
- **D was evaluated, but its added value over C could not be established.** D gives the same outcome as C on every pair because no original file has p > 0.01: all 200 originals reject uniformity, mostly with p underflowing far below 10⁻³⁰⁸. The transition requirement is meant to avoid crediting content that was already uniform-like, such as existing encrypted archives. This cohort contains no such originals, so it cannot show that benefit.
- **Margins are narrow on the positive side.** The smallest ransomware p is 0.056 for the sample scope and 0.016 for the whole-file scope. Truly random content falls below 0.01 about 1% of the time.
- **The negative class is narrow.** It is only password protection, with no ZIP, 7z, JPEG, video or other compressed formats. Paper 23 reports that such formats confound content measures.
- These are file-content conditions on pairs, not runtime detection results, and they say nothing about other ransomware families, partial encryption or encodings designed to lower entropy.

**Results:** `results/D_napierone/` in the Step 3A evidence package (summary, per-member and per-pair CSV; no file contents).

## Focused Windows performance

All measurements were taken on one Windows 11 laptop on AC power, behind the M4 gate (every gate attempt within the measurement sequence is recorded). They are a small controlled comparison, not a benchmark.

**Direct cost (micro-benchmark).** The production `_sample` path was run on synthetic files, with configurations interleaved over 40 rounds. Median increment per sample when chi-square is switched on:

| Sample | Block evidence on (default; counts reused) | Block evidence off (bytes counted again) |
|---|---|---|
| 8 KiB text / random | +72 / +111 µs | +395 / +387 µs |
| 64 KiB text / random | +105 / +143 µs | +2,643 / +2,086 µs |
| 1 MiB file (64 KiB sampled) | +110 µs | +2,029 µs |

**Baseline memory.** Each arm was measured in a fresh process, three times. The results were identical:
- 521.0 bytes per stored sample with chi-square off, and 693.1 bytes with it on (2,000 files): **+172 bytes per file**, about 0.86 MB at the 5,000-file baseline limit.
- An earlier in-process comparison (`micro_s3a.json`) reported a negative increment. It is superseded: the second build in one process reused allocations made by the first.

**Integration runs.**
- **Setup:** the production Controller (alert-only) and a real watchdog. Workloads W1–W4 are those of Step 2; W5 rewrites 10 documents with random bytes.
- **Order and status:** ABBA order plus one supplementary pair. Three runs are **completed** (off-2, on-1, on-3). Three are **degraded** (off-1, off-3, on-2): each had one Windows `WinError 32` refusal of a burst delete, the pre-existing sampling/delete conflict, recorded and not retried.
- **All six runs:** no dropped notifications, no late or Unscored observations, and no app errors.

| Measure (completed runs) | Off (off-2) | On (on-1, on-3) |
|---|---|---|
| Stored events / notifications | 320 / 597 | 321 / 598; 321 / 594 |
| Events carrying the `chi_square` field | — | 321 / 321 in both runs (sides may still be missing, with reasons) |
| W5 random rewrites recorded as `rejected-to-not-rejected` | — | 10 / 10; 10 / 10 |
| `measure_counts` calls: mean / p95 per call, total per run | — | 74 / 167 µs, 35 ms; 85 / 195 µs, 39 ms |
| Delivery delay p95 / max (s) | 1.87 / 1.93 | 1.80 / 1.85; 2.10 / 2.12 |
| Mean stored event JSON | 1,255 B | 1,718 B; 1,719 B (chi-square field ≈ 470 B, about +37%) |
| Chi-square deferrals under load | — | 0; 15 (each recorded as `deferred_under_load`) |

**How to read the table:**
- The delivery delays of about 1–2 s come from the W4 200-file burst and appear in both arms. Differences between arms are within the run-to-run range, and their cause is not isolated.
- Degraded run off-1 (chi-square off) had 108 block deferrals and a 5.5 s maximum delay; its cause was not isolated either.
- Run on-3 is the first run in which natural deferral under load was observed, and the evidence recorded it as intended.
- **Dependencies and packaging:** no new runtime dependency or packaging change. SciPy and mpmath were used only in an isolated verification environment.

**Records:** `results/micro_s3a.json`, `memory_s3a.jsonl`, `runs/`, `analysis_s3a.json` and `gates/gates.jsonl` in the Step 3A evidence package.

## Remaining work

- **Step 3B decision:** whether the transition condition (D) becomes an opt-in `m3b-v2` experimental rule. It should be evaluated on originals that are already uniform-like (to measure its added value over C) and on held-out data before any default scoring. *Implemented in Step 3B as `entropy-chi-square-transition-v1` (off by default, alert-only). Held-out evaluation and originals that are already uniform-like remain for Step 3C; see [EXPERIMENTAL_SCORING_RULES.md](EXPERIMENTAL_SCORING_RULES.md).*
- **Development dependency: Windows `WinError 32` sampling/delete conflict.** The monitor's sample read (`os.open` without delete sharing) can make another process's delete of the same file fail. It recurred about once per run in Steps 2 and 3A. It must be resolved, as a separate focused change, before final live detection validation. It was not changed in Step 3A. *Corrected in the Windows file-sharing correction (4 December 2026): the monitor now opens samples with delete sharing and closes them before any calculation; deletes, renames and temporary-file saves are no longer refused because of the monitor. A one-step replace by rename onto a file being sampled can still be refused during the brief open; see [WINDOWS_FILE_SHARING.md](WINDOWS_FILE_SHARING.md).*
- **Default activation of collection:** a separate decision after reviewing the performance results.
- **GUI explanation:** M7.
