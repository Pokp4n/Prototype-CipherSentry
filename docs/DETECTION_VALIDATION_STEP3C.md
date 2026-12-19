# Detection validation and FYP 1 policy recommendation (M3B Step 3C)

**Date:** 4 December 2026, at checkpoint `6def494`.
**Status:**
- **Validation:** completed.
- **Recommended FYP 1 freeze candidate:** policy D, the chi-square transition rule only.
- **Default:** **not activated.** The application default remains `m3-v1` (policy A) until the project owner approves a change.

**Evidence:** `Research-Evidence\M3B-Step3C-20261204`. It holds the predeclared plan, locked before any new data was acquired or run, the harnesses, the results and a SHA-256 manifest.

**What these results are, and are not:**
- **Offline file-content comparisons** on NapierOne research data.
- **Engineering repetitions** of the existing synthetic workload families.
- **Not** ransomware-detection accuracy, and **not** an independent holdout.
- They were used to choose the candidate, so they are *selection evidence*.

## Policies compared

All policies use a 10 s window and thresholds 40 / 75. Each fingerprint is `scripts.eval_workloads.policy_sha256` of the risk configuration.

| Policy | Rules (`m3b-v2` unless stated) | Weights F/E/O/S/C | SHA-256 |
| --- | --- | --- | --- |
| A | none, `m3-v1` (frozen default) | 30/35/25/10/0 | `dce51df451e15491ee075618bfe0c09c9268f8f8343686ce9102477f85d6bc97` |
| B | `entropy-chi-square-transition-v1`, `operations-related-paths-v1` | 30/35/25/10/0 | `757b522d05c24bee2e099b3e9f4a46b68ef8934e4dbf9d304c6866a4f9b660de` |
| C | as B | 35/25/30/10/0 | `3c3cb991ff1309e9caaa44ad3438ccd8a69276523c1af005b9621daaa9e718a7` |
| **D** | `entropy-chi-square-transition-v1` only | 30/35/25/10/0 | `77cb2e13bbc8c45924dfe04e321bb39bd79c30d71e97ce384aab9cac141e48a9` |
| R (diagnostic only) | `operations-related-paths-v1` only | 30/35/25/10/0 | `29b02568b9fc50b6e95588b19d5a2de77dd3097f36b176a0a163882c620e3440` |

The `m3b-v2` configuration with no rules is preserved unchanged (`48dda602…`).

## 1. NapierOne file content

### Earlier results (M3C and Step 3A, kept unchanged)

258 DOCX/PDF pairs, first 64 KiB:

| Condition | Ransomware-affected (58) | Legitimate password-protected (200) |
| --- | --- | --- |
| Frozen Shannon rise | 0 | 6 |
| Absolute Shannon > 7.95 | 58 | 80 |
| Absolute chi-square p > 0.01 | 58 | 8 |
| Chi-square transition | 58 | 8 |
| Shannon rise OR chi-square transition | 58 | 14 |

### New in Step 3C: previously unseen XLSX content

**Data:**
- Two official NapierOne Tiny archives, `XLSX-tiny` and `XLSX-PASSWORD-tiny`. Each archive's SHA-256 and MD5 equal the published values.
- They were read in memory only, never extracted, and are stored unchanged.
- The Ryuk and Sodinokibi XLSX outputs come from the archives already held.

**Selection (by sequence number, fixed before any content was read):**
- XLSX sources 0001–0050: 50 independent sources, none in the earlier DOCX/PDF cohort;
- 50 password pairs;
- 14 Ryuk and 14 Sodinokibi pairs (sources 0001–0014).

**Pair eligibility:** pairing is documented NapierOne provenance (the sequence-number convention), checked by:
- member CRC-32;
- the recorded SHA-256 of the ransomware members;
- a per-family size-overhead rule.

Six Ryuk pairs fell outside the predeclared overhead range (+276 to +288 B, taken from the M3C pairs) and are **ineligible** in the primary result. A post-hoc sensitivity that includes them changes no conclusion (CD 6 of 6, CA 0 of 6).

**Primary result (72 eligible pairs, first 64 KiB, chi-square minimum 1,280 bytes; no below-minimum or short-read samples):**

| Content condition | Ransomware pairs qualifying (22) | Password pairs qualifying (50) |
| --- | --- | --- |
| CA frozen Shannon rise | 0 | 0 |
| CB absolute Shannon > 7.95 | 22 | 0 |
| CC absolute chi-square p > 0.01 | 21 | 0 |
| CD chi-square transition | 21 | 0 |
| CE CA OR CD | 21 | 0 |

**Uncertainty:** the 95% Clopper–Pearson upper bound for 0 of 50 legitimate pairs qualifying is 0.071.

**Observations:**
- **The frozen Shannon rule is structurally blind to encryption of compressed documents.** 49 of the 50 XLSX originals already exceed 7.0 bits/byte, so CA cannot qualify, as with every DOCX/PDF original in M3C.
- **The chi-square transition qualified on 21 of 22 ransomware pairs.** The miss is one Sodinokibi output whose first 64 KiB still rejected uniformity.
- **No legitimate password-protected XLSX qualified under any condition.** Legitimate password protection on XLSX wraps an OLE container and stays non-uniform: every password version rejected uniformity, and its Shannon maximum was 7.79.
  - This differs from DOCX/PDF, where 8 of 200 legitimate pairs made the transition. The new result does not remove that earlier false-qualification evidence.
- **No originals were already uniform-like:** all 50 rejected uniformity, with p underflowing to 0. So, as in Step 3A, the transition condition's advantage over the absolute chi-square test is **not established** on NapierOne.
  - In the synthetic workloads, already-uniform originals did occur (B08, below).
- **Absolute Shannon > 7.95 separated XLSX perfectly** but produced 80 of 200 false qualifications on DOCX/PDF password pairs. Its behaviour depends strongly on file type.
- **Chi-square did not outperform absolute Shannon on every file type.** On the XLSX cohort, absolute Shannon qualified 22 of 22 eligible affected transformations and chi-square 21 of 22. Chi-square's advantage over absolute Shannon is in false qualifications on DOCX/PDF (8 against 80 of 200). Its advantage over the frozen Shannon *rise* rule holds on both cohorts.

### Descriptive totals across both NapierOne cohorts

These are the earlier DOCX/PDF cohort (58 affected, 200 legitimate) and the XLSX cohort (22 affected, 50 legitimate), first 64 KiB. They **exclude the six ineligible Ryuk pairs**, which are reported only in the separately labelled post-hoc sensitivity above.

| Content condition | Affected (80) | Legitimate (250) |
| --- | --- | --- |
| Original (frozen) Shannon rise | 0 | 6 |
| Absolute Shannon > 7.95 | 80 | 80 |
| Absolute chi-square p > 0.01 | 79 | 8 |
| Chi-square transition | 79 | 8 |
| Combined (Shannon rise OR chi-square transition) | 79 | 14 |

These are descriptive file-content counts. They are **not** runtime detection accuracy and **not** an independent holdout evaluation. Both cohorts informed the policy selection, and the cohorts differ in file type and size.

## 2. ShieldFS

- **Assessment only; no new log content was read.** ShieldFS records IRP-level operations with per-write-buffer entropy (0–1). CipherSentry observes folder notifications and before/after file samples (0–8). These are not equivalent, and no CipherSentry event, timestamp, entropy value or writer identity can be derived from them honestly.
- **Ground truth is insufficient for classification.** Recording-level provenance is known from the dataset authors: benign recordings come from clean machines, and ransomware recordings come from ransomware sample analyses. However, sufficient process-level ground truth and compatible measurements have not been established for classification using the inspected recordings.
  - A ransomware recording is not the same as a malicious individual process: it also contains background processes, so not every process or event in it is malicious.
- **No classification metric is reported.** Without file-content entropy the unchanged policy cannot exceed 65 (below High), and neither experimental rule has the evidence it needs.
- **Deferred to FYP 2:** authoritative process-level labels and the entropy definition (questions prepared, not sent), and possibly a separate write-buffer indicator.

## 3. Integrated behavioural validation (fresh repetitions)

**Runs:** 32 fresh engineering repetitions, one per catalog variant at repeat index 1.
- **Why these are new:** every earlier execution used index 0, so the content seeds and step order are new.
- **Batches:** V1 = the 16 held-out variants; V2 = the 16 development variants.

**How they were recorded and compared:**
- recorded live through the corrected production monitor under policy B, in alert-only mode, with both evidence collectors on;
- then replayed through A, B, C, D and R;
- live and replayed B agree on peak score and level for all 32 runs.

**Run level** (18 benign, 14 suspicious; positive = maximum level High):

| Policy | TP | FP | TN | FN | Accuracy | Precision | Recall | Specificity | F1 | Benign High rate |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A | 7 | 2 | 16 | 7 | 0.719 | 0.778 | 0.500 | 0.889 | 0.609 | 2/18 |
| B | 7 | 2 | 16 | 7 | 0.719 | 0.778 | 0.500 | 0.889 | 0.609 | 2/18 |
| C | 9 | 6 | 12 | 5 | 0.656 | 0.600 | 0.643 | 0.667 | 0.621 | 6/18 |
| D | 7 | 2 | 16 | 7 | 0.719 | 0.778 | 0.500 | 0.889 | 0.609 | 2/18 |
| R (diagnostic) | 7 | 2 | 16 | 7 | 0.719 | 0.778 | 0.500 | 0.889 | 0.609 | 2/18 |

**Uncertain-or-High sensitivity:** A, B, D and R all give TP 12, FP 7; C gives TP 12, FP 9.

**Per-workload findings:**
- **False High (all policies):** both B09 authorized-encryption runs. This is the documented limit of behaviour-only detection: B09 is intentionally indistinguishable from S01.
- **Missed suspicious runs (all of A, B, D and R):**
  - S04 development (67, Uncertain), S05 ×2 and S07 ×2 (Uncertain);
  - S06 ×2 (25, Low): replacement by creation and deletion gives no before/after pair.
  - S07 overwrites part of each file, and its samples stay rejected-to-rejected.
- **Detection latency (true positives):** 0.29–0.81 s from the first workload action, except S04 held-out at 8.1 s (slow workload). Identical for A and D.
- **D versus A:** D did **not** improve workload-level detection over A. TP, FP, TN and FN are identical, and every run has the same maximum level. One score changed: B08 held-out (benign media re-export) went from 65 to 74, still Uncertain.
  - **Cause:** one chance chi-square transition among 40 already uniform-like originals, consistent with about 1% chance rejection at p ≤ 0.01. The same effect was seen in Step 3B.
  - **Risk:** a second chance transition in the same window would have raised this benign run to High (65 + 23 = 88). This is D's main residual false-alarm risk.
- **Related-path rule:** no score or level change in any of the 32 runs (and none in Step 3B's 12). The original repeated-operation count was already at the related-path tier wherever related paths occurred.
- **Policy C:** reaches High on B03 (benign bulk text rewrite) **without any entropy evidence**, and on both B08 runs. It also gains S07 ×2, but loses specificity: 6 benign High runs against 2.

**Monitor health (32 runs):**
- 0 dropped notifications, 0 late or Unscored observations, 0 collector or sampling warnings, 0 application errors;
- 0 writer failures, so no file-sharing refusal stopped a workload;
- exact notification coverage on every run;
- first delivery delay: median 0.106 s, max 0.128 s;
- maximum monitor lag 0.165 s;
- chi-square evidence on all 1,265 folder events: 489 were not comparable, all creations (no before side).

## 4. Research alignment

**Sources:** published statements are used only where the project holds verified extracts (Papers 21 and 23; M3C Step 4). For the other papers, the local PDFs could not be read on this host. Their findings are therefore marked **not verified** and are not quoted.

| Published work | CipherSentry adaptation | Published finding | CipherSentry finding | Key differences |
| --- | --- | --- | --- | --- |
| Paper 23, Davies et al. (2022) | Chi-square of the first 64 KiB **before and after** a change (transition), and the frozen Shannon rule | Table 6: chi-square accuracy 0.90, recall 0.74, precision 0.86, F1 0.79; Shannon 0.75 / 0.86 / 0.50 / 0.63. §4.4: Shannon is a poor indicator for archived files. §5: pure mathematical tests are "not ideal" as sole indicators | Chi-square transition: affected vs legitimate XLSX 21/22 vs 0/50, DOCX/PDF 58/58 vs 8/200. The frozen Shannon rise detected 0 affected pairs. Absolute Shannon > 7.95 qualified 22/22 vs 0/50 on XLSX (one more than chi-square), but 58/58 vs 80/200 on DOCX/PDF. **Broadly the same trend** (chi-square more consistent than Shannon across file types), not chi-square better on every file type; not numerically comparable | Whole-file single-file classification over 54 types vs a 64 KiB sample of paired transformations; Paper 23 lists a 0.01 threshold and cites ENT (percentage output), whereas CipherSentry uses an upper-tail probability > 0.01 (1%); **exact threshold equivalence not established**; file-level metrics are not comparable with run-level metrics |
| Paper 21, NapierOne (2022) | Dataset provenance and sequence-number pairing | Sequence numbers allow related files to be cross-referenced across subsets; legitimate archive and image content can appear random | Pairing held under CRC, SHA-256 and size checks; compressed XLSX originals already exceed 7.0 bits/byte | Tiny tier only; transformations documented, not reproduced |
| Paper 17, ERW-Radar (2025) | Chi-square as complementary content evidence inside the existing entropy indicator | Not verified in project records | Content-level gain (above); no system-level change on the synthetic workloads | Learned multi-feature system vs one rule-based union condition |
| Paper 22, ShieldFS (2016; background only) | Behavioural indicators; compatibility study of its IRP data | Not verified in project records | Compatibility only; no metric (section 2) | IRP and write-buffer entropy vs notifications and file samples; recording-level provenance only, with process-level ground truth not established |
| Papers 2 (RansomFisher), 11, 19 (Minerva) | Repeated or related operations and weighted behavioural scoring | Not verified in project records | Related-path correlation was redundant with the operation count on every run | No per-process traces, no learned model, no read visibility |
| Paper 18 (I/O overhead) | Monitoring and scoring cost | Not verified in project records | Monitor delivery about 0.1 s; chi-square rule about +35% scoring cost at 200 events (Step 3B) | Different systems and measures; no comparison claimed |

**Not compared:** file-content classification counts and workload-level detection metrics measure different outcomes and are never set against each other.

## 5. Recommendation for FYP 1

**Decision procedure:** predeclared and applied mechanically (`results/decision.json`). Priorities in order: safety, avoiding false High alerts, demonstrated benefit, simplicity, cost.

| Criterion | Result |
| --- | --- |
| Mandatory: alert-only, no containment eligibility, fingerprints unchanged | Pass. 0 safety failures; 0 eligible runs under any policy |
| CS1 (chi-square gains ≥ 50 percentage points on unseen ransomware pairs, ≤ +10 points false qualification) | Pass: +95.5 and +0.0 points |
| CS2 (D adds no benign High run) | Pass: 2 against 2 |
| CS3 (D loses no suspicious High run) | Pass |
| Related-path rule changes a suspicious outcome without adding benign High | Fail: no change in any run, so its scoring is not recommended |
| Policy C strictly better without extra benign High | Fail: 6 benign High against 2 |

**Recommended freeze candidate: policy D**

```json
{"enabled_indicators": ["frequency", "entropy", "operations", "spread", "context"],
 "experimental_rules": ["entropy-chi-square-transition-v1"], "high_threshold": 75,
 "rules_version": "m3b-v2", "uncertain_threshold": 40, "window_seconds": 10.0,
 "weights": {"context": 0, "entropy": 35, "frequency": 30, "operations": 25, "spread": 10}}
```

SHA-256 `77cb2e13bbc8c45924dfe04e321bb39bd79c30d71e97ce384aab9cac141e48a9`.

**Justification:**
- The frozen Shannon rule cannot fire on encryption of already compressed documents (0 of 80 ransomware pairs across the NapierOne cohorts). The chi-square transition closes most of that gap at content level.
- On the fresh workloads it changed no outcome, so it added no false High run. It also did **not improve workload-level detection** over policy A: the recommendation rests on the content-level results together with unchanged observed workload classification, not on a workload-level gain.
- The related-path rule is kept for evidence and explanation only. Operation-correlation collection stays on.

**Accepted costs and risks:**
- about +35% scoring time;
- chance transitions on already uniform-like content (seen in B08), which could tip a benign high-volume rewrite to High;
- 8 of 200 legitimate DOCX/PDF password transformations made the transition in Step 3A.

**What remains to decide or do:**
- **Activation is a separate decision.** Policy D runs only alert-only: experimental policies can never authorize a process action (`response.py`). Using D with containment would need an M6 policy decision, which is not made here.
- **Selection versus confirmation:** all results above were used to choose D. No independent confirmation exists yet.
- **Before a final claim:** a separate held-out confirmation (repeated runs, real benign applications, additional hosts) remains to be done.
