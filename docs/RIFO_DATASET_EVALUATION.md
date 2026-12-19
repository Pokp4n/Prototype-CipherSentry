# Published dataset evaluation: RIFO write-range coverage (M5-D)

**Status:** completed offline research evaluation on a published dataset, accepted by the project owners.
- **No application change:** no CipherSentry code, sampling size, detection rule, weight, threshold, window or policy was changed.
- **Research context:** the evaluation responds to the supervisor's direction to prioritise established research methods and existing published datasets over a project-made ransomware dataset.

**Category labels used here:**

| Label | Meaning |
|---|---|
| **PUB** | Published method or finding |
| **ADAPT** | Research-inspired CipherSentry adaptation |
| **ENG** | Engineering design decision |
| **CTL** | Controlled software test |
| **DS** | Evaluation on a published dataset |

## 1. Research objective

The question is whether, in published ransomware file-operation telemetry, recorded write requests reach the byte regions that CipherSentry samples. These regions are fixed by existing code and were **not** tuned:

- **Content sample:** `[0, 65536)`. `FolderMonitor` reads at most `MAX_SAMPLE_BYTES = 64 * 1024` bytes from the start of the file (`ciphersentry/monitor.py`). Entropy, chi-square and header evidence are computed on this sample.
- **Header window:** `[0, 1024)`, the first 1,024 bytes of that sample (`ciphersentry/file_header.py`, `WINDOW_BYTES = 1024`).

The evaluation measures **potential write-range visibility**. It does **not** measure detection, encryption, changed bytes, entropy or chi-square change, header corruption, or sampling timing.

## 2. References

| Reference | Role |
|---|---|
| Awajan, O., and Hadi, A. (2026). RIFO: a file-operation–induced dataset for advanced ransomware behavioral analysis. *Cyber Security and Applications* 4, 100138. https://doi.org/10.1016/j.csa.2026.100138 ("Paper 24") | Primary dataset paper. §5.1.3 (p. 7) is the source of the published method |
| RIFO dataset, Zenodo record 19622845. https://doi.org/10.5281/zenodo.19622845 | Published data |
| Davies, S. R., Macfarlane, R., and Buchanan, W. J. (2022). NapierOne: a modern mixed file data set alternative to Govdocs1. *Forensic Science International: Digital Investigation* 40 ("Paper 21") | RIFO victim files include NapierOne (Paper 24 §3.4, p. 3). Remains CipherSentry's content corpus |
| Davies, S. R., Macfarlane, R., and Buchanan, W. J. (2022). Comparison of entropy calculation methods for ransomware encrypted file identification. *Entropy* 24(10), 1503 ("Paper 23") | Source of the chi-square adaptation ([CHI_SQUARE_EVIDENCE.md](CHI_SQUARE_EVIDENCE.md)) |
| De Gaspari, F., Hitaj, D., Pagnotta, G., De Carli, L., and Mancini, L. V. (2022). Evading behavioral classifiers: a comprehensive analysis on evading ransomware detection techniques. *Neural Computing and Applications* 34, 12077–12096 ("Paper 16") | Granularity of entropy features and partial-overwrite evasion |

**Paper 16 reference correction.** An earlier project mapping described Paper 16 as compressed and encrypted file-fragment analysis. That was wrong:
- Paper 16 is the De Gaspari et al. evasion paper above.
- *EnCoD: distinguishing compressed and encrypted file fragments* (De Gaspari et al., 2020, *Network and System Security*, pp. 42–62) is a **separate** publication, cited as reference [46] inside Paper 16. The citation was checked in the local Paper 16 PDF.
- **EnCoD was not available locally and has not been reviewed.**

**Paper 24's method and CipherSentry's adaptation:**
- **PUB, Paper 24 §5.1.3 (p. 7):** a **qualitative** plot of time against byte offset for the reads and writes on "a single 20 GB CSV victim file" per family. LockBit 3.0 is described as encrypting "only the first 4KB" and appending a key at the end. Abyss is described as "stair-like", targeting blocks "not only at the beginning but also across various segments".
- **ADAPT, this evaluation:** per-run counts of observed FileKey-based file groups whose recorded Write ranges overlap the two fixed regions, over many runs. It uses the same published fields (byte offset and size). It is a project-specific coverage measure, not a reproduction of Paper 24's Fig. 8.
- **Paper 24 makes no sampling-size recommendation.** It must not be cited as supporting 64 KiB. Its 4 KB statement cannot be tested without file content.

## 3. Official provenance and licence

| Item | Value |
|---|---|
| Record | Zenodo 19622845 (concept 19622844). One version, published 2026-04-17 |
| Licence | CC-BY-4.0 for the dataset, from the record metadata. The article is CC BY-NC-ND |
| File | `Anon-Transformed-DataSet.7z`, 3,499,330,464 bytes, publisher MD5 `f411e228a002307bb67e7b63a3054be9` |
| Layout | One solid LZMA1 stream with 3,314 entries (3,313 CSVs, then `file_index.json` as the last entry). Each entry has a CRC32 in the archive header. HTTP range requests are supported |

## 4. Paper-versus-archive discrepancies

| Item | Paper | Archive |
|---|---|---|
| Executions | "2850 unique ransomware executions" (§3.8, p. 4) | 3,313 CSVs |
| Runs per sample | "285 de-duplicate attack scenarios per ransomware sample" (§5.2, p. 7) | Abyss (folder 10): 285. LockBit 3.0 (folder 1): 400 |
| Size | "65.4 GB" (§3.8, p. 4) | 57,370,313,810 bytes unpacked |
| §5.1.3 victim file | "a single 20 GB CSV victim file" (p. 7) | The largest `.csv` victim in Table A.2 (p. 10) is 390,722.62 KB |
| Scenario identifier | 285 scenarios described (§3.4, p. 3) | No scenario column. `instance_ID` is the global run number |
| Process filter | Events "specifically tied to ransomware behavior" (§3.7, p. 4) | Rule not documented. There are no PID 4 rows |
| Data dictionary | Not published | Schema inferred from the CSV header and the provider manifest |

A clarification email to the authors has been drafted. It is held for the owners' decision and has not been sent (§19).

## 5. Acquisition and subset selection

- **Subset:** all **400 LockBit 3.0 runs** (folder 1) plus the **first 50 Abyss runs in archive order** (folder 10, runs 3051–3100).
  - **Why this subset:** chosen for **accessibility**. The archive is solid, so members decode only in stream order, and folders 1 and 10 come first.
  - **Limits:** the subset is unequal and non-random, and covers 2 of the 10 samples. Abyss is 50 of its 285 runs.
- **Freezing:** the selection inventory was frozen before any coverage figure was computed. Its SHA-256 is `3127b8374074277ac8223c6dba093b8c24a80b2436bb8aeb9a7d7dfc80de5167`.
- **Transfers:**

| Step | Bytes | Content |
|---|---|---|
| Step 1 | 179,825,994 | Table of contents, plus archive bytes 0–178,257,919 |
| Step 2 | 48,234,496 | Archive bytes 178,257,920 onward, under a 50,000,000-byte cap. The estimate had been about 37 MB, based on the LockBit compression ratio |

- **Integrity:** all 450 members matched their archive CRC32. The publisher's whole-archive MD5 cannot be checked without the whole archive, and local CRC32 and SHA-256 values do not establish authenticity.
- **Safety:** inert CSV telemetry only. No ransomware binary was obtained or run, and no CSVs are stored for Step 2. Members are decoded in memory from the preserved archive bytes.

## 6. Actual schema

- **Format:** UTF-8 with BOM, CRLF line endings, 21 columns:
  `event_id, time_stamp, pid, tid, file_object, file_key, byte_offset, irp, issuing_thread_id, io_size, io_flags, create_options, create_attributes, share_access, extra_information, extra_flags, info_class, length, status, classification, instance_ID`.
- **Event identifiers:** numeric Microsoft-Windows-Kernel-File IDs only, with no names.
- **Timestamps:** time of day only (100 ns resolution). There is no date or time zone.
- **Absent:**
  - file names and paths;
  - process names, image paths and command lines;
  - process creation events;
  - file content and file sizes;
  - benign recordings;
  - event-loss metadata.
- **Labels:** per execution only. `classification` holds the folder (sample); `instance_ID` holds the run number.

## 7. Compatibility limitations

| CipherSentry component | Can RIFO validate it? | Reason |
|---|---|---|
| Head-sample observability (64 KiB, 1 KiB) | **Partly** (this study) | Offsets and sizes exist, but there is no content and no file sizes |
| Entropy, chi-square, header labels | No | No file content |
| Detection accuracy or false-positive rate | No | No benign data and no detector output |
| Directory spread, repeated operations as scored | No | No paths. The event mapping to watchdog operations is approximate |
| ETW collector schema | No | RIFO uses a different provider (Kernel-File, manifest-based) and filtered CSVs. CipherSentry uses the classic kernel FileIO provider, streaming Write events only |
| ETW–watchdog attribution | No | See §17 |

## 8. Frozen protocol

The analysis followed a predeclared protocol, v1.0, written and hashed before the main analysis. The file is read-only in the evidence package.

**Protocol SHA-256:** `676f2c56f03dda4c5e6b0124e03c1e9a9b8389da9d19e233e715ee4a02360a64`.

**Disclosed before freezing:** a structural feasibility check on 4 runs (1077, 1078, 1079 and 3051).
- **What it covered:** IRP completion matching, IRP and FileKey reuse, special offsets and raw flag values.
- **What it did not cover:** it computed **no** comparison with 1,024 or 65,536.
- **What it influenced:** the completion-reliability thresholds in protocol §7 were chosen knowing the match rates from that check.

**Post-hoc profile:** a descriptive write profile (§13.4) was written **after** the primary results were seen. It is kept separate and is used only for interpretation.

## 9. Provider semantics

**Sources:**
- the provider manifest on the analysis host: Windows 11 build 26300 (`wevtutil gp Microsoft-Windows-Kernel-File`). The build of the RIFO capture host is not documented;
- Microsoft documentation:
  - [FileIo_ReadWrite](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-readwrite);
  - [ZwWriteFile](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwwritefile);
  - [IO_STATUS_BLOCK](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_status_block);
  - [IRP](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp);
  - MS-ERREF [NTSTATUS values](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55) and [NTSTATUS structure](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/87fba13e-bf06-450e-83b1-9241dc81e781);
  - [IRPs are different from fast I/O](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/irps-are-different-from-fast-i-o).

No Microsoft page documenting the Kernel-File provider's fields was found. FileIo_ReadWrite describes the classic provider and is used only as corroboration.

| Field | Interpretation | Reliability |
|---|---|---|
| Write / OperationEnd | Event 16 (version 1 template) and event 24 | Verified from the manifest. The event-ID mapping is assumed to match the capture host |
| `byte_offset` | Starting byte offset of the **request**, UInt64 | Verified |
| HighPart −1 offsets (for example `0xFFFFFFFFFFFFFFFF`) | ZwWriteFile defines end-of-file and file-pointer requests with HighPart = −1. Treated as special requests with **unknown** absolute position | Rule verified. The specific meaning and position are unknown |
| `io_size` | Bytes **requested** | Verified. Not bytes transferred |
| `io_flags` | IRP flags | The field's meaning is verified. **Numeric bit values are not verified** (Microsoft documentation gives names only, and no Driver Kit header was available) |
| Paging status | — | **Unknown** for every write |
| `status` | NTSTATUS. Success means exactly `0x00000000` | Verified |
| `0xC01C0004` | STATUS_FLT_DISALLOW_FAST_IO, an internal Filter Manager code. Severity: error. Microsoft documents that a failed fast-I/O call is followed by an IRP | Verified |
| `extra_information` | Possibly IO_STATUS_BLOCK.Information | **Not verified.** Used as a diagnostic only |

## 10. Write-range and completion methodology

**Write ranges:**
- Each Write is a half-open range `[byte_offset, byte_offset + io_size)`, classified for each region `[0, B)`.
- Classes, decided in this order:
  1. no FileKey: excluded;
  2. unparsed: indeterminate;
  3. offset ≥ 2^63 (includes HighPart −1): indeterminate;
  4. zero length;
  5. range overflowing 2^63: indeterminate;
  6. `offset < B`: **known overlap**;
  7. otherwise: **known outside**.
- No "tail" or "end-of-file" label is assigned, because file size and special-offset semantics are not established.

**Group categories:** mutually exclusive, assigned by precedence:

| Precedence | Category |
|---|---|
| 1 | overlap only |
| 2 | overlap + known outside (mixed) |
| 3 | overlap + indeterminate |
| 4 | outside only |
| 5 | outside + indeterminate |
| 6 | indeterminate only |
| 7 | zero-length only |

These roll up as follows. They are reported separately and never merged:
- **established overlap:** categories 1–3. Overlap is kept even when the group also has indeterminate writes;
- **established outside only:** category 4;
- **unresolved:** categories 5–6.

**Per-run share:** established-overlap groups ÷ all groups in the cohort (the lower bound). The upper bound adds unresolved groups.

**Completion matching:**
- **Rule:** for each Write, take the first later OperationEnd with the same IRP. The match is **ambiguous** if another request reuses that IRP first, because IRP addresses are recycled. A write with no later OperationEnd is unmatched.
- **Completed:** matched with status `0x00000000`.
- **Reporting rule:** the completed-write cohort (C5) is reported only if, per family, the match rate is ≥ 0.95 and the ambiguity rate is ≤ 0.01.
- **Limits of a success status:** a successful completion **does not establish** the number of bytes actually modified, any content difference, or encryption.

**Cohorts:**

| Cohort | Content | Status |
|---|---|---|
| C1 | All eligible writes | Reported |
| C2 | Verified non-paging writes | Not reportable (paging unknown) |
| C3 | Verified paging writes | Not reportable (paging unknown) |
| C4 | Unknown paging | Identical to C1 |
| C5 | Confirmed completed | Reported where the criteria hold |
| — | Raw `io_flags` strata | Descriptive only |

**Statistics:**
- per family: median, quartiles (Python `statistics.quantiles`, `method="inclusive"`), minimum and maximum of the per-run shares;
- pooled group counts, descriptive only;
- no significance testing, and families are never pooled.

**Tests:** 48 synthetic unit tests in the evidence package cover:
- boundaries 0, 1023, 1024, 65535 and 65536, and boundary crossing;
- zero-length, special and invalid offsets, overflow, missing FileKey;
- per-run grouping and category precedence;
- completion matching, ambiguity and status;
- numerators and denominators, and the quartile method;
- aggregation and C5 gating.

These tests are not part of the application suite.

## 11. FileKey grouping limitations

**The unit:** an **observed FileKey-based file group** within one run. It is not a verified, permanent physical file identity, and it is not an "encrypted file".

**Limitations:**
- **Address reuse.** FileKey and FileObject are kernel addresses that can be reused. In the data, FileObject values were associated with several FileKeys (LockBit 15,471; Abyss 4,442), so FileObject is not used as identity. Written FileKeys almost always had one FileObject (41 LockBit exceptions).
- **NameDelete follows Rename** (Rename → RenamePath → NameDelete, then further writes). NameDelete is therefore not treated as a deletion or a key retirement, and groups are not split there.
- **Unresolvable reuse.** 3,105 LockBit FileKeys had a NameCreate after a NameDelete. With names absent, rename cannot be told apart from reuse of the address for a different file.
- **Sensitivity check.** Grouping by (FileKey, FileObject) gave no change at reported precision.

## 12. Data-quality results

| Item | LockBit 3.0 | Abyss |
|---|---|---|
| Runs selected / analysed / excluded | 400 / 400 / 0 | 50 / 50 / 0 |
| Data rows | 32,427,089 | 7,105,005 |
| Malformed rows / invalid fields / writes without FileKey | 0 / 0 / 0 | 0 / 0 / 0 |
| Eligible writes | 912,067 | 165,685 |
| Groups (pooled); per run, median (range) | 60,922; 154 (57–237) | 30,232; 231 (111–3,196) |
| Unambiguous completion match | 910,970 / 912,067 (99.88%) | 165,685 / 165,685 (100%) |
| Ambiguous / unmatched | 1,072 (0.12%) / 25 | 0 / 0 |
| Completed with STATUS_SUCCESS | 910,847 (99.87%) | 106,805 (64.46%) |
| Matched, not success | 123, including 105 × `0xC01C0004` | 58,880 (35.54%), all `0xC01C0004`. In the feasibility run each was followed by a same-range retry |
| Writes with HighPart −1 offset | 60,858 | 0 |

## 13. Family and cohort results

**Reported share:** per run, the share of observed FileKey-based groups with **established overlap**.

**Denominators:**
- per-run statistics are over runs (400 or 50);
- pooled figures are over groups.

### 13.1 Content region `[0, 65536)`

| Family | Cohort | Median | Q1 | Q3 | IQR | Min | Max | Runs at 1.000 | Pooled established / groups |
|---|---|---|---|---|---|---|---|---|---|
| LockBit 3.0 | C1, all writes | 1.000 | 1.000 | 1.000 | 0 | 0.992 | 1.000 | 341 / 400 | 60,863 / 60,922 (99.90%) |
| LockBit 3.0 | C5, completed | 1.000 | 0.995 | 1.000 | 0.005 | 0.980 | 1.000 | 295 / 400 | 60,774 / 60,898 (99.80%) |
| Abyss | C1 | 1.000 | 1.000 | 1.000 | 0 | 1.000 | 1.000 | 50 / 50 | 30,232 / 30,232 (100%) |
| Abyss | C5 | 1.000 | 1.000 | 1.000 | 0 | 1.000 | 1.000 | 50 / 50 | 30,232 / 30,232 (100%) |

### 13.2 Header region `[0, 1024)`

Per-run statistics are identical to §13.1 for every family and cohort. Every group with established overlap of the content region also has a recorded write starting below 1,024.

The pooled category mix differs for Abyss:

| Abyss C1 category | Content region | Header region |
|---|---|---|
| Overlap only | 9,709 (32.1%) | 1,774 (5.9%) |
| Mixed | 20,523 (67.9%) | 28,458 (94.1%) |

### 13.3 Composition and differences between cohorts

| Pooled groups (C1) | LockBit, both regions | Abyss, both regions |
|---|---|---|
| Overlap only | 39 | see §13.2 |
| Overlap + known outside (mixed) | 26 | see §13.2 |
| Overlap + indeterminate | 60,798 | 0 |
| Outside only, or outside + indeterminate | 0 | 0 |
| Indeterminate only (unresolved) | 59 | 0 |

**Differences between cohorts (C5 − C1, per run):**
- LockBit: median 0.000, minimum −0.018.
- Abyss: 0.

**Where the LockBit C5 unresolved groups come from:** C5 has 124 unresolved groups, against 59 in C1. They are 117 indeterminate-only and 7 outside + indeterminate. In these groups the only head write did not complete with STATUS_SUCCESS.

**Writes beyond 64 KiB:** two measures, with different definitions.
- **Protocol §10.1 supplement:** known write ranges extend beyond 65,536 bytes in 39,871 / 60,922 LockBit groups (65.4%) and 20,539 / 30,232 Abyss groups (67.9%). All of these groups also have established overlap.
- **Post hoc:** at least one known write **starts** at or beyond 65,536 in 37,748 / 60,922 LockBit groups (62.0%) and 20,523 / 30,232 Abyss groups (67.9%).

### 13.4 Post-hoc descriptive profile (not part of the frozen analysis)

| Observation | LockBit 3.0 | Abyss |
|---|---|---|
| Known head writes starting at offset 0 | 60,944 / 60,988 (99.93%) | 81,834 / 99,740 (82.05%) |
| Most common head request | Offset 0, 131,072 bytes (37,663) | Offset 0, 1,048,576 bytes (9,203) |
| Last eligible write is a special-offset request | 60,827 / 60,922 groups | none |
| Read on the same FileKey before the first Write | 60,874 / 60,922 (99.92%) | 29,441 / 30,232 (97.38%) |

**What the profile shows:** the recorded requests are consistent with in-place rewriting that starts at the head of existing files. Without content, it does not show which bytes were encrypted.

## 14. Uncertainty and exclusions

- **Unresolved, not outside.** 59 LockBit groups in C1 and 124 in C5 are unresolved. Their writes have unknown absolute positions. They are counted neither as overlap nor as outside.
- **No exclusions.** No run was excluded and no write lacked a FileKey.
- **Not measurable from the published data:**
  - writes removed by RIFO's undocumented process filter, for example System-context paging I/O;
  - event loss, because no loss metadata is published.
- **Paging is unknown.** C2 and C3 are not reportable.

## 15. Interpretation

1. **The 64 KiB sample commonly overlaps recorded writes in this subset.** Nearly every observed group in both samples received a recorded write request starting inside `[0, 65536)`, and no group was established as outside only.
   - **What this supports:** the observability assumption behind the head sample, **for these two samples**.
   - **What it does not show:** that the sampled bytes changed, or that the first 64 KiB is sufficient for ransomware detection.
2. **The 1 KiB header result is the same.** That makes a header change **possible to observe**.
   - **What it does not show:** that any header was corrupted. A write at offset 0 may rewrite identical bytes.
3. **Outside-region activity is a real scope limit of a head-only sample.** About 62–68% of groups were also written beyond 64 KiB, and the sample cannot see that content. In this subset it caused no file to be missed, because every such group was also written at the head.
   - **Not evaluated:** families whose strategy might avoid the head. Paper 24 describes Monti, Maze and REvil appending first and Akira encrypting about 30% in distributed blocks.
4. **Unknown paging and incomplete operation information complicate interpretation.** Paging status is unknown for every write, and this matters in four ways:
   - **Origin:** some recorded head writes may be cache-manager or memory-manager flushes rather than direct application requests, which complicates attributing coverage to the original application.
   - **Alignment and the header region:** paging I/O works on page-aligned ranges, so a paging write can start at offset 0 when the application's change began elsewhere in the first page. That can affect the 1 KiB header result in particular.
   - **Double counting:** cached and paging writes, and fast-I/O attempts with their retries (35.5% of Abyss writes), can describe the same bytes more than once.
   - **Completion:** completion matching was reliable, and restricting to completed writes changed little (LockBit minimum 0.980). A success status still does not show modified bytes or encryption.

   Coverage applies only to the **published, filtered records**.
5. **Relation to Paper 24.** The results agree in direction with Paper 24's qualitative descriptions: LockBit writes at the head with a final end request; Abyss writes at the head and at other segments.
   - **Not resolvable:** the "first 4KB" statement. Recorded LockBit requests typically start at offset 0 with 131,072 bytes, and request size is not the same as encrypted bytes.
   - **Neither confirmed nor refuted:** the 4 KB statement.
6. **The 450 executions are not 450 variants.** They are repeated executions of two samples, so results do not generalise beyond these two samples, this sandbox configuration and this selection.

## 16. Relationship to the NapierOne evaluation

The two evaluations test different links in the same chain of reasoning:

| Evaluation | What it tests | Data |
|---|---|---|
| M3B and M3C | Whether entropy, chi-square and header evidence on the sampled bytes distinguish encrypted from original content. **Assumes** the change falls inside the sample | NapierOne content |
| This study | The positional prerequisite: whether recorded writes reach the sampled region | Published ransomware telemetry, independent of content |

They **complement but do not duplicate** each other, and together they are not an end-to-end validation:
- no single dataset holds both write offsets and content;
- sampling timing and detection accuracy were not evaluated.

## 17. Why RIFO cannot validate ETW–watchdog attribution

- **No watchdog data.** RIFO contains no folder-notification observations to correlate.
- **No independent ground truth.** Writer identity is only the event-header PID, after an undocumented process filter. There are no process names, image paths, creation events or lifecycle identifiers.
- **Different collector.** RIFO uses a different provider and schema from CipherSentry's collector, and timestamps are time of day only.
- **Consequence:** CipherSentry's attribution evidence stays limited to controlled engineering tests, namely the M5 two-writer live capture and its non-elevated replay ([ETW_EVIDENCE_INTEGRITY.md](ETW_EVIDENCE_INTEGRITY.md)). ETW evidence stays **audit-only**.

## 18. FYP 1 decisions and FYP 2 research backlog

**FYP 1 decisions (retained):**
- first 64 KiB content sample, and first 1 KiB supplementary header window;
- existing detection rules, weights, thresholds and windows;
- Policy A as the default, and Policy D inactive;
- ETW evidence audit-only, and ordinary monitoring alert-only.

**No production behaviour changed.**

**FYP 2 backlog (recorded, not implemented).** Each method needs research review and owner approval before implementation.

| Item | Grounding |
|---|---|
| Full ten-sample RIFO evaluation with the same protocol | Paper 24 §5.1.3, for different encryption strategies. Requires streaming the full archive |
| Richer ETW attribution and FileKey event-sequence investigation (Ranker-style) | Ranker §II-C, §III-B, Algorithm 1 |
| Authenticated cross-privilege telemetry transport | M5 limitation: a simultaneous live pipeline is not validated |
| Multi-region content sampling research, evaluated on content data, never tuned from RIFO | Paper 16 §4.2 and §4.9; Paper 24 (intermittent encryption); EnCoD to be obtained and reviewed first |
| Audit-only write-offset and size evidence in the collector | FileIo_ReadWrite Offset and IoSize; this study |
| Verification of paging I/O semantics from the Driver Kit headers, as a dated protocol amendment | Microsoft IRP documentation (names only) |
| Sampling-timing evaluation with harmless controlled workloads | CipherSentry monitor behaviour (M1, M4) |
| ShieldFS complementary research | ShieldFS benign and ransomware IRP logs ([DETECTION_VALIDATION_STEP3C.md](DETECTION_VALIDATION_STEP3C.md)) |
| AI or ML integration, only after dataset and methodology verification | Out of FYP 1 scope |

## 19. Evidence and reproducibility

**Evidence packages:** stored outside Git, each with a SHA-256 manifest.

| Package | Content | Manifest SHA-256 |
|---|---|---|
| `Research-Evidence\M5D-Step1-20261205` | Acquisition, schema, compatibility, paper review, plan | `d2156387dea66157286479e94ee8b6a337db1f03ecd0fcc937e4ba47d5630399` |
| `Research-Evidence\M5D-Step2-20261205` | Protocol, selection, semantics, code, tests, per-run and per-family results, figures, data quality, email draft | `0a93a62a32e67f97a6e51197e391e4a7e159787255e3397c20a90320f91a1e4f` |
| `Research-Evidence\M5D-Closure-20261206` | Closure record: figure verification, corrections, commit and CI result | Recorded in its own README (the package is completed after this document is committed) |

**Data:** the RIFO archive bytes are kept outside Git in `Research-Datasets\RIFO`, with a `PROVENANCE.md`. **No RIFO data is committed.**

**Reproduction:** run with the project's Python 3.12 using `python -I -B`, from the Step 2 package.
1. `harness/rifo_coverage_run.py`, with the table of contents, the selection inventory, the protocol and its hash, an output folder, and the two archive byte files. It refuses to run if the protocol or selection hash differs.
2. `harness/rifo_coverage_aggregate.py`.
3. `harness/make_figures.py`.
4. Tests: `python -I -B -m pytest tests/`.

## Research-to-implementation mapping for M5

Pages are PDF pages; for Ranker the printed page follows the slash.

| Source | Published method (PUB) | CipherSentry M5 use | Category | FYP |
|---|---|---|---|---|
| Ranker, Paper 1 (§II-C, §IV-A(a), Alg. 1, pp. 3, 6–7 / 6115, 6118–6119) | Groups kernel FileIO events into per-file sequences by FileKey, starting from the file name at open | The collector records FileKey, but correlation uses path and time (M5). The RIFO study groups writes by FileKey per run, without names, and does not split at NameDelete | ENG (collector); ADAPT + DS (RIFO grouping) | Sequence categorisation: FYP 2 |
| RansomFisher, Paper 2 (§3.1–3.2, Table 3, pp. 2–4) | Per-process write and read ratios from handle-matched read and write sizes | Not implemented. Process context stays at zero score. The ETW PID is candidate evidence only | Not adopted (unsuitable for FYP 1 validation) | Optional FYP 2 |
| ShieldFS, Paper 22 (§3.1, Table 3, p. 3) | IRP-level process-centric and system-centric models, including benign data | Principle of combining several behaviour indicators (architectural only). The dataset is incompatible for direct validation (Step 3C) | ADAPT (principle) | Complementary research: FYP 2 |
| Paper 18: van Sloun et al. (2025), "Detecting ransomware despite I/O overhead: a practical multi-staged approach", NDSS 2025 (abstract p. 1; §III p. 5; §IV pp. 6–8; §V pp. 9–13) | Measures in-path monitoring overhead with minifilters and eBPF (for example, buffer entropy "can increase execution time by 350% and reduce SSD performance by up to 75%", abstract). Proposes a multi-staged IDS evaluated on the ShieldFS dataset. Paper 18 does **not** evaluate ETW | Consistent with, but not derived from, Paper 18: the passive ETW consumer runs as a separate, optional, bounded collector, with no in-path filter driver. CipherSentry measured its own monitoring and scoring cost (M4, Step 3C). The multi-staged IDS is not adopted | ENG; CTL (own measurements) | — |
| RIFO, Paper 24 (§5.1.3, p. 7) | Qualitative time-versus-byte-offset analysis | Write-range coverage of the fixed sampling regions over 450 runs (this document) | ADAPT + DS | Ten-sample extension: FYP 2 |
| M5 engineering tests | — | Stream integrity, session isolation, candidate process context; two-writer live capture with non-elevated replay | CTL | Done (M5) |
