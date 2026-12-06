# Experimental scoring rules (M3B Step 3B)

**Status:**
- **Implemented and tested:** two opt-in rules under rule version `m3b-v2`: `entropy-chi-square-transition-v1` and `operations-related-paths-v1`. Either can be selected on its own.
- **Off by default:** the application default stays the frozen `m3-v1` policy (policy A). Neither rule is enabled unless a policy names it.
- **Alert-only:** an assessment made with any experimental rule is never eligible for containment. The response policy refuses it in every mode, including simulation.
- **Detection value not established:** the comparison below uses a small set of development workloads. It is not an independent evaluation, and it does not show that either rule improves detection.
- **Step 3C validation (4 December 2026):** see [DETECTION_VALIDATION_STEP3C.md](DETECTION_VALIDATION_STEP3C.md).
  - **Chi-square transition rule:** on previously unseen NapierOne XLSX content it qualified 21 of 22 ransomware pairs and 0 of 50 legitimate password pairs, against 0 of 22 for the frozen Shannon rise rule (absolute Shannon > 7.95 qualified 22 of 22 on this cohort). It changed no outcome in 32 fresh workload repetitions, so it did not improve workload-level detection over policy A.
  - **Related-path rule:** it changed nothing, and its scoring is not recommended.
  - **Recommended FYP 1 freeze candidate:** policy D (`entropy-chi-square-transition-v1` only, m3-v1 weights, `77cb2e13…`). This is a recommendation only; the default stays `m3-v1` until the owner approves a change.
  - **M6-C:** policy D is registered as a named, selectable, experimental, **alert-only** policy (`DETECTION_POLICIES["D"]`; evaluation name `m3b-v2-policy-d`). It is not the default and cannot authorize any process action ([ADAPTIVE_CONTAINMENT.md](ADAPTIVE_CONTAINMENT.md#detection-policies-m6-c)).

**Code:**
- `ciphersentry/engine.py`: `EXPERIMENTAL_RULES`, `_chi_square_transitions`, `_related_paths`, and the rule blocks in `_assess`;
- `ciphersentry/response.py`: the experimental-policy refusal;
- `ciphersentry/controller.py`: evidence collection for selected rules, and the restart guard;
- `scripts/eval_workloads.py`: evaluation policies `m3b-v2-policy-b` and `m3b-v2-policy-c`;
- tests in `tests/test_experimental_rules.py`.

Rule versioning, compatibility guarantees and the procedure for adding a rule are in [DETECTION_RULE_VERSIONS.md](DETECTION_RULE_VERSIONS.md).

## What does not change

- **Indicators:** still five (frequency, entropy change, repeated operations, directory spread, process context). There is no sixth indicator, no extra weight and no renormalization.
- **Untouched indicators:** frequency, directory spread and process context. Process context still contributes zero points.
- **Shared settings:** the 10 s window, the thresholds 40 / 75, late-observation handling and the duplicate filter.
- **Rule off:** when a rule is not named, its code path is exactly the `m3-v1` path, and the evidence it would read has no effect. `m3b-v2` with no rule named reproduces every recorded score and level of the 1,278 M3 pilot events.
- **No new file I/O:** both rules read evidence already attached to each event. An instrumented test counts zero `open`, `os.open`, `os.stat`, `os.lstat` and `os.scandir` calls during scoring.
- **Evidence sources:** only folder-monitor observations count. Lab-worker events and ETW candidate evidence give no credit. The Controller already rejects worker events that carry chi-square or correlation evidence.

## Rule 1: `entropy-chi-square-transition-v1` (entropy change)

### Definition

A path qualifies for the entropy indicator if **either** condition holds within the window:

1. **Shannon (unchanged):** the after-sample entropy is at least 7.0 bits/byte and rose by at least 1.0 bit/byte.
2. **Chi-square transition (new):** in the same folder observation's [chi-square evidence](CHI_SQUARE_EVIDENCE.md):
   - both the before and after sides were measured, each with at least 1,280 bytes;
   - before: uniformity rejected (p ≤ 0.01);
   - after: uniformity not rejected (p > 0.01);
   - neither side is a short read.

The evidence objects are validated when they are loaded. The rule reads their stored p-values rather than recomputing them; a test pins that the credit equals the evidence's own comparison.

**Counting:**
- **No double credit:** qualifying paths are the **union** of the Shannon paths and the chi-square paths. A path meeting both conditions counts once.
- **Tiers (unchanged):** 0 paths → 0; 1 → 25%; 2 → 67%; 3 or more → 100% of the entropy weight.

**Short reads:** a side is a short read when fewer bytes were sampled than `min(file size, 64 KiB)`. A short read gives no credit and is counted separately (`short_read_excluded`).

**Missing evidence is unknown, not benign:**
- A folder observation without comparable chi-square evidence is scored from Shannon evidence alone, so its Shannon contribution is kept.
- The reasons are listed under missing evidence:
  - no chi-square evidence (for example, collection off);
  - a side unavailable or deferred;
  - a sample below the 1,280-byte minimum.

### Explanation and recorded details

**Indicator value:** `N qualifying paths (a Shannon only, b chi-square only, c both) / M sampled observations`. The explanation adds:
- how many paths made the chi-square transition;
- how many folder observations had no comparable measurement;
- that short reads give no credit;
- that a transition associated with a path does not prove the same physical file was rewritten;
- that compression and authorized encryption can be uniform-like.

**`features["experimental_rules"]["entropy-chi-square-transition-v1"]` records:**
- the Shannon, chi-square, Shannon-only, chi-square-only, both, and qualifying-path counts;
- the folder observations, those with evidence, and those comparable;
- the short-read exclusions, and the unavailable reasons;
- transitions by sample length: equal-length and different-length, reported separately;
- transitions by operation.

### Research basis and adaptation

- **Primary:** Davies, Macfarlane and Buchanan (2022), "Comparison of Entropy Calculation Methods for Ransomware Encrypted File Identification", *Entropy* 24(10):1503, https://doi.org/10.3390/e24101503 ("Paper 23"). It reports chi-square as a stronger file-level discriminator than Shannon entropy.
- **Supporting:** ERW-Radar (NDSS 2025), https://doi.org/10.14722/ndss.2025.230349 ("Paper 17"). It uses byte-distribution and chi-square measurements as complementary content evidence.

CipherSentry's rule is a **research-supported adaptation**, not a reproduction:
- Paper 23 classifies whole files on their own. This rule compares the first `min(file size, 64 KiB)` bytes of the same path before and after an observed change.
- The `p > 0.01` condition is an adaptation of Paper 23's listed 0.01 threshold; exact equivalence with Paper 23's implementation has not been established ([CHI_SQUARE_EVIDENCE.md](CHI_SQUARE_EVIDENCE.md)).
- No result from either paper is claimed for this rule.

**Step 3A development comparison** (258 NapierOne pairs, first 64 KiB; offline content check, not runtime detector accuracy):

| Condition | Affected (58) | Legitimate (200) |
| --- | --- | --- |
| Original Shannon rise | 0 | 6 |
| Chi-square transition | 58 | 8 |
| Combined (either) | 58 | 14 |

The transition's added value over an absolute chi-square test was **not established** there, because every original file already rejected uniformity.

## Rule 2: `operations-related-paths-v1` (repeated operations)

### Definition

**Baseline (unchanged):** the count of the most frequent changing operation in the window. 3–5 → 50%; 6 or more → 100% of the operations weight.

**Related path (new):** a folder observation whose current operation is a modification, deletion or move, with [operation-correlation evidence](OPERATION_CORRELATION_EVIDENCE.md) showing that:
- the same path's last earlier operation was a modification or a move;
- that earlier change is no older than the engine window;
- the earlier change is **corroborated**: an earlier folder observation of that path and operation, already in this window, at the time the evidence states (within 0.5 ms). An observation cannot corroborate itself.
- the evidence's clock matches the event (`observed_at == timestamp`).

For a **move**, the subject is the move source. The source must have the corroborated earlier change, and the destination must have been previously observed (a potential replacement).

**Counting:**
- each target path counts once; repeat changes of one path are recorded as `duplicate_targets`;
- related-path tiers: 3–5 paths → 50%; 6 or more → 100%;
- **applied fraction = max(original, related)**. The two are never added, so the indicator cannot exceed its weight.

**No credit for:**
- adjacency alone;
- creations;
- missing, expired, out-of-order or uncorroborated histories;
- evidence on another clock;
- a move onto a destination not observed before.

Every exclusion is counted by reason.

**Missing evidence:** if change observations exist but none carries correlation evidence, the original count is used and the absence is listed under missing evidence.

### Material limitation found during validation

Each related path implies at least two changing operations in the window, so the original repeated-operation count is often already at or above the related-path tier. In every development run where the rule found related paths (S02: 12; B01: 2; B02: 1), the original fraction was already at least the related fraction. **The rule changed no score in the comparison below.**

It adds credit only where the changes are spread across operation types (for example, a modification followed by a delete or a move on each path), so that no single operation reaches the original tier. A synthetic test exercises this case, but no development workload produced it. The rule mostly adds explanation (which paths were changed repeatedly) rather than score.

### Research motivation and adaptation

The rule is an **adapted behavioural correlation rule**, motivated by systems that correlate repeated operations on the same files:
- RansomFisher ("Paper 2");
- ERW-Radar ("Paper 17");
- Minerva ("Paper 19");
- ShieldFS ("Paper 22").

It does not reproduce any of them:
- no per-process I/O traces;
- no learned model;
- no read-operation visibility;
- no file-extension lists;
- no encryption claim;
- no process attribution.

Legitimate saving, synchronisation, backups and bulk file management also produce related operations, and the tests include those counterexamples.

## Policies A, B and C

| Policy | Evaluation name | Rules | Weights (frequency / entropy / operations / spread / context) | SHA-256 |
| --- | --- | --- | --- | --- |
| A | `m3-v1` (default) | none (frozen) | 30 / 35 / 25 / 10 / 0 | `dce51df451e15491ee075618bfe0c09c9268f8f8343686ce9102477f85d6bc97` |
| — | `m3b-v2` | none | 30 / 35 / 25 / 10 / 0 | `48dda602f933aef3e06e57d53dcb87d5637655aa21fa419e08559d380fb8da8c` |
| B | `m3b-v2-policy-b` | both | 30 / 35 / 25 / 10 / 0 | `757b522d05c24bee2e099b3e9f4a46b68ef8934e4dbf9d304c6866a4f9b660de` |
| C | `m3b-v2-policy-c` | both | 35 / 25 / 30 / 10 / 0 | `3c3cb991ff1309e9caaa44ad3438ccd8a69276523c1af005b9621daaa9e718a7` |

- **Common settings:** all use a 10 s window and thresholds 40 / 75. No other weights or thresholds were tried.
- **Status:** B and C are development candidates. They are not frozen and not defaults.
- **Policy C weights** are project-defined, not published research weights.
  - **Disclosure:** under C, frequency, operations and spread alone reach High (35 + 30 + 10 = 75) **without any entropy evidence**.
  - A test shows this on a benign bulk text rewrite (A 65 Uncertain, B 65 Uncertain, C 75 High).
  - In the development replay below, C raised a benign workload (B03) to High with zero entropy points.

**Selecting a policy:**
- **App:** set `"rules_version": "m3b-v2"` and `"experimental_rules": [...]` in the risk section of `settings.json`. The GUI policy form has no rule controls.
- **Evaluation harness:** `python -m scripts.evaluate --policy m3b-v2-policy-b ...`. The policy is applied in alert-only mode and recorded in every output.
- **Paired replay:** `python -m scripts.ablation --config <policy.json>` on exported evidence.

## Evidence collection

- **Chi-square:** off by default (`FolderMonitor.COLLECT_CHI_SQUARE = False`). When the active policy names `entropy-chi-square-transition-v1`, `Controller.start_monitor` enables it **on that monitor instance only**:
  - the class default and other sessions are unchanged;
  - the action is recorded as `experimental_evidence_collection`.
- **Operation correlation:** on by default; the Controller also confirms it is on when `operations-related-paths-v1` is named.
- **Mid-session change:** selecting a rule whose evidence the running session is not collecting is refused before anything is saved. The message is "Stop monitoring before selecting this experimental rule…". Monitoring must be restarted, so one session never mixes observations with and without the evidence.
- **Existing interfaces kept:** the monitor-factory interface and the worker boundary are unchanged. No new file reads were added.
- **Storage:** the stored-event, export and ablation-replay formats are unchanged. Assessment `features` gain an `experimental_rules` entry only when a rule is enabled.
- **Imported evidence:** evidence imported for replay is validated strictly, but it is still a claim. Replayed assessments are alert-only and never authorize a response.

## Validation (development evidence only)

**Evidence package:** `Research-Evidence\M3B-Step3B-20261204` (see its `README.md` and `manifests/SHA256SUMS.txt`).

**Functional checks:**
- **Focused tests:** `tests/test_experimental_rules.py`, plus the updated registry and policy tests in `tests/test_rule_versions.py` and `tests/test_evaluation.py`.
- **Mutation check:** 13 in-memory defects, each detected by at least one test:
  - double counting;
  - absolute chi-square credit;
  - short-read credit;
  - lab evidence counted;
  - adjacency credit;
  - self-corroboration;
  - unchecked window;
  - creations counted;
  - summed fractions;
  - containment eligibility kept;
  - response guard removed;
  - collection not enabled;
  - restart guard removed.

**Live and paired replay** (12 development workloads, one repeat each, recorded live under policy B with evidence export, then replayed through A, B and C):

| | A | B | C |
| --- | --- | --- | --- |
| Benign runs reaching High (of 6) | 1 (B09) | 1 (B09) | 3 (B03, B08, B09) |
| Suspicious runs reaching High (of 6) | 3 | 3 | 4 (adds S07) |

- **A vs B:** identical maximum levels on all 12 runs. B changed one score:
  - B08 (benign media re-export) rose from 65 to 74, still Uncertain.
  - The cause was a single chi-square transition among 30 equal-length originals that were already uniform-like. This is consistent with the chance rejection expected at p ≤ 0.01 for random content (about 1% of samples; 1 of 30 here): a negative finding.
- **Live vs replay:** live peak scores under B matched the replayed B peaks on every run.
- **Suspicious misses** (S05, S06, S07; the same under A and B):
  - S06 replaces files by creation and deletion, so neither rule sees a before/after pair.
  - S07 overwrites part of each file, and its samples stay rejected-to-rejected.
  - S05 stays Uncertain.
- **M3 pilot replay** (32 runs; old exports carry **no** chi-square or correlation evidence, so the rules could not act):
  - B equals A on every run.
  - Under C, benign High rises from 2 to 6 and suspicious High from 7 to 9.
  - This replay checks compatibility only. It says nothing about the new rules' effectiveness.
- **Content that was already uniform before the change:** unseen compressed or legitimately encrypted originals were not available locally, so this check is deferred to Step 3C. B08 is the only development case.

**Performance** (synthetic windows, Python 3.12, median scoring cost per assessment; each ingest re-assesses the window):

| Window | A | `m3b-v2` (no rules) | Chi-square rule only | Related-path rule only | B |
| --- | --- | --- | --- | --- | --- |
| 50 events | 89 µs | 93 µs | 124 µs | 144 µs | 179 µs |
| 200 events | 248 µs | 253 µs | 336 µs | 363 µs | 444 µs |
| 1,000 events | 1,088 µs | 1,091 µs | 1,489 µs | 1,733 µs | 2,149 µs |

Policy B roughly doubles scoring cost. Peak traced memory for a 1,000-event sequence was 126,520 bytes under A and 569,253 bytes under B. There were zero file-system calls during scoring.

## Limitations

- **Small development data:**
  - 12 development workloads, one repeat each;
  - no held-out evaluation;
  - no confidence intervals;
  - no content that was already uniform before the change, except B08.
- **Path identity only:**
  - a transition associated with a path does not prove that the same physical file was rewritten;
  - case-only renames and alternative spellings of a path are separate keys.
- **Chi-square false rejections:** at p ≤ 0.01, about 1% of random-content samples reject uniformity by chance. A legitimate rewrite of already-random content can therefore earn a spurious transition (observed once, in B08).
- **Partial overwrites and replace-by-creation** remain blind spots under both rules (S07, S06).
- **Related-path credit is mostly redundant** with the original operation count; see the material limitation above.
- **Scoring cost:** about 2 ms per assessment at 1,000 events, on the GUI thread.
- **Pre-existing `WinError 32`:** the Windows sampling/delete conflict was unchanged by Step 3B. *Since corrected separately; see [WINDOWS_FILE_SHARING.md](WINDOWS_FILE_SHARING.md). A one-step replace by rename onto a file being sampled can still be refused during the brief open.*
- **No GUI explanation yet:** the GUI shows the rule text through the existing indicator explanation only; a dedicated explanation is planned for M7.

## Remaining work before a final policy is selected (Step 3C and later)

1. Resolve the Windows `WinError 32` sampling/delete conflict as its own reviewed change. *Done ([WINDOWS_FILE_SHARING.md](WINDOWS_FILE_SHARING.md)).*
2. Evaluate on new held-out workloads, with repeats, including:
   - legitimately compressed and encrypted originals that are already uniform-like;
   - safe-save editors;
   - synchronisation and backup tools.
3. Decide, from held-out results only, whether either rule or policy C is kept. C's ability to reach High without entropy evidence must be weighed explicitly.
4. Freeze the chosen policy before the final study. Until then, `m3-v1` remains the default.

*Step 3C status:*
- **Item 2:** done in a bounded form. There were 32 fresh repetitions of the existing families at a new repeat index, plus unseen NapierOne XLSX content. Safe-save editors, synchronisation tools and real applications were not covered.
- **Item 3:** decided by a predeclared procedure. Chi-square is kept for scoring; the related-path rule and policy C are not.
  - The results used for this decision are selection evidence, not independent confirmation.
- **Item 4:** policy D is the freeze candidate, awaiting owner approval. See [DETECTION_VALIDATION_STEP3C.md](DETECTION_VALIDATION_STEP3C.md).
