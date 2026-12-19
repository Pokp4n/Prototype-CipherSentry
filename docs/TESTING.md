# Testing and repeatable demonstration

These instructions distinguish automated functional checks, independent collector measurements, and the later formal Windows evaluation. Use disposable files and harmless programs. No real ransomware is needed for the supported workflow.

## 1. Install and run the tests

On Windows, install 64-bit Python 3.12 with the Python launcher, open Command Prompt in this repository, and run:

```bat
setup_windows.bat
.venv\Scripts\python.exe -m pip check
.venv\Scripts\python.exe -m pytest -q
run_windows.bat
```

On the Linux development host:

```bash
bash scripts/setup_cloud.sh
QT_QPA_PLATFORM=offscreen .venv/bin/python -m pytest -q
```

The Qt integration tests use an offscreen platform. A pass there does not replace clicking through the app on Windows. Record the actual test count, failures, and skips from each run; do not reuse a historical count. Symlink creation can be unavailable to a standard Windows user, and the POSIX FIFO test is not applicable on Windows. A skipped test is not a passed test.

The suite covers configuration validation, missing evidence, sliding windows, single-directory detection, distinct-file versus repeated-write features, response safety, SQLite migration/exports, real filesystem observations, controlled worker actions, and desktop integration. See [VALIDATION.md](VALIDATION.md) for completed-run evidence.

`tests/test_m6_response_matrix.py` covers the M6 graduated response and lab-containment outcome states ([ADAPTIVE_CONTAINMENT.md](ADAPTIVE_CONTAINMENT.md)). It uses synthetic assessments and a fake process controller that records calls and never touches a process. The synthetic assessments exercise the response boundary only and are not detection results.

It checks:
- the Low / Uncertain / High / Unscored / unsupported matrix in every mode;
- idempotent repeated High assessments, user release, and no automatic re-suspension;
- OS refusal, identity loss between permission and attempt, worker exit, and an audit-storage failure after a successful suspension (the worker stays releasable);
- stale assessments of an earlier process instance with the same PID;
- folder, ETW-candidate, historical, imported and user-entered PID evidence;
- monitor stop;
- Policy D registration, fingerprints, selection and the restart requirement.

`tests/test_controller.py` checks the same outcome record on a real suspension of the owned lab worker. It also checks that a new verified run does not inherit the previous worker's release.

`tests/test_file_header.py` covers the file-header signature evidence ([FILE_HEADER_EVIDENCE.md](FILE_HEADER_EVIDENCE.md)), which is on by default since M3B Step 1b-E. One test checks that an ordinary monitor collects it by default; the other monitor tests set it explicitly through test subclasses, so disabled mode keeps its own coverage. They check the signature boundaries and precedence, coverage and missing-data states, strict validation, deterministic synthetic notification sequences (including safe-save without invented notifications), unchanged duplicate suppression and block deferral, an instrumented count showing identical file opens, reads and metadata queries with collection on and off, persistence and export, and identical scores, responses and engine snapshots for the 1,278 M3 pilot events with and without the evidence under `m3-v1` and `m3b-v2`. One live-watchdog test is observational only, because notification ordering and coalescing are not guaranteed. `tests/test_controller.py` checks that the lab worker cannot supply header evidence. These tests do not measure performance.

`tests/test_operation_correlation.py` covers the operation-correlation evidence ([OPERATION_CORRELATION_EVIDENCE.md](OPERATION_CORRELATION_EVIDENCE.md)). Deterministic notification sequences with explicit notification times check:
- same-path history;
- move source preservation, with the event path and `entropy_before` unchanged;
- create, modify and move of a temporary file;
- temporary-file save with a delete of the original;
- moves onto previously observed paths;
- unrelated operations close together staying unrelated;
- missing and ambiguous histories;
- unchanged duplicate suppression and emitted events (correlation on versus off);
- expiry and the configured window;
- reset on start, and the Controller passing its window;
- out-of-scope paths;
- late and out-of-order notifications;
- the capacity bound under a burst.

Other tests check strict loading of malformed evidence, SQLite, JSON and CSV persistence, ablation replay, older records without the field, the lab worker boundary (also in `tests/test_controller.py`), identical file I/O with correlation on and off, and identical scores, responses and engine snapshots for the 1,278 M3 pilot events under `m3-v1` and `m3b-v2`. One live-watchdog test is observational only.

`tests/test_chi_square.py` covers the chi-square content evidence ([CHI_SQUARE_EVIDENCE.md](CHI_SQUARE_EVIDENCE.md)), which is off by default. Tests check:
- all 256 byte categories, the expected count, 255 degrees of freedom and the exact statistic;
- the upper-tail probability against high-precision (mpmath) reference values, including underflow;
- the strict `p > 0.01` boundary, the 1,280-byte minimum, monotonicity and determinism;
- strict loading of malformed or inconsistent evidence (impossible statistics, mismatched p-values, labels);
- reuse of the block pass's byte counts with bit-identical Shannon values;
- collection on and off, with no computation when off, identical emitted events, duplicate suppression, and identical file opens, reads and metadata queries (with block entropy on and off);
- missing and deferred reasons, move semantics, bounded baseline memory and session reset;
- the lab worker boundary for block-entropy and chi-square evidence (also in `tests/test_controller.py`);
- SQLite, JSON and CSV persistence, ablation replay and older records;
- identical scores, responses and engine snapshots for the 1,278 M3 pilot events under `m3-v1` and `m3b-v2`, and the unchanged policy fingerprint.

One live-watchdog test is observational only. The full SciPy/mpmath comparison is a separate development check in the Step 3A evidence package; SciPy is not a project dependency.

`tests/test_monitor_file_sharing.py` covers how the monitor opens files for sampling ([WINDOWS_FILE_SHARING.md](WINDOWS_FILE_SHARING.md)). Most cases are Windows-only and skipped elsewhere; one POSIX test checks that the original `O_NOFOLLOW`/`O_NONBLOCK` open is kept. Each other-application operation (delete, rename, temporary-file save, `ReplaceFileW`, read, write, append, a delete from a separate process) runs from inside the monitor's own read call, so the monitor's descriptor is open by construction. The original open is the negative control, and the remaining one-step replace limitation is pinned. Other tests check the exact `CreateFileW` arguments, handle inheritance and ownership, exclusive holders, unreadable files, disappearance, junctions and changes between the open and the handle check, Unicode names, exactly-once closing on every failure path, descriptor-conversion failure, handle leakage, calculations only after the close, and identical samples and evidence from the original and corrected opens. The open/read/metadata instrumentation in the file-header, chi-square and correlation tests records the monitor's sampling opener as one logical `open` (CreateFileW on Windows), any direct `os.open` separately, and the Windows handle check as a `final_path` metadata query.

`tests/test_experimental_rules.py` covers the two opt-in Step 3B scoring rules ([EXPERIMENTAL_SCORING_RULES.md](EXPERIMENTAL_SCORING_RULES.md)). Tests check:
- registration, opt-in under `m3b-v2` only, and canonical, reproducible fingerprints for policies A, B and C;
- Shannon-only, chi-square-only and overlapping paths counted once; unchanged tiers and cap; already-uniform originals, missing, deferred, below-minimum and short-read measurements giving no credit; missing evidence keeping the Shannon contribution and being listed; equal and different sample lengths reported separately;
- related paths in a mixed scenario (3 paths: 0 to 50%; 6 paths: 50% to 100%), each target counted once, unrelated operations, temporary-file saves and renames, missing, expired, out-of-order, uncorroborated and self-corroborating histories, a shorter engine window, missing correlation evidence and Windows paths;
- no effect when a rule is off; policy C reaching High without entropy on a benign bulk rewrite; the M3 pilot replayed under policy B;
- alert-only responses in every mode, no file I/O during scoring, persistence, export and ablation replay, lab evidence never scored;
- monitor-produced evidence driving the chi-square rule, collection off by default, collection for one session when the rule is selected, and a mid-session rule change requiring a restart.

The M5 ETW evidence tests ([ETW_EVIDENCE_INTEGRITY.md](ETW_EVIDENCE_INTEGRITY.md)) start no ETW session and need no elevation:
- `tests/test_etw_stream_integrity.py`: schema-2 framing, trailer reconciliation, loss reporting, provenance (a stale live start is refused; a replayed self-test stays synthetic), legacy schema 1, hostile records and bounded reads.
- `tests/test_etw_m5_correlation.py`: scope-mode correlation, out-of-scope counting, unsupported operations, PID 4 and unknown PIDs, shared writes, capacity-eviction gaps, bounded diagnostics, and candidate process context (no command line, PID-reuse flag, home-path redaction, a real exited child).
- `tests/test_etw_session_isolation.py`: monitoring-session and collector-session binding, the lifecycle audit, `folder_event_id` linkage with exactly-once scoring, refused identity claims, and Windows harness runs with synthetic schema-2 input (complete, truncated, stale-live and root-mismatch).

The negative-control mutation check, which removes each guard and confirms that a test fails, is kept in the M5 evidence package rather than the suite.

The suite does not include the one real Windows ETW capture. That capture was an owner-run elevated step followed by a non-elevated replay, and it is recorded separately with its own evidence package ([ETW_EVIDENCE_INTEGRITY.md](ETW_EVIDENCE_INTEGRITY.md#live-windows-validation-2026-12-05)). Do not repeat an elevated capture as part of routine testing.

The offline RIFO published-dataset analysis is not part of the suite either. Its 48 synthetic unit tests and its analysis code are kept with its evidence package, outside the repository ([RIFO_DATASET_EVALUATION.md](RIFO_DATASET_EVALUATION.md)). No RIFO data is stored in the repository.

## 2. Check alert-only behaviour first

Start with a new data directory so the policy is known:

```powershell
.venv\Scripts\python.exe -m ciphersentry --data-dir .ciphersentry\windows-demo
```

1. Confirm Settings shows alert-only and experimental rules.
2. Run the suspicious lab scenario. Confirm real generated files change and High-risk evidence can produce an alert while the worker continues.
3. Review the alert's evidence, unavailable information, and response reason. The wording should describe ransomware-like activity, not confirmed ransomware.
4. Acknowledge an alert. Confirm it remains in history with acknowledged status; no process action should follow acknowledgement.
5. Export JSON and inspect the events, responses, actions, and alerts. Close/reopen the application and confirm evidence persists.
6. Run the benign text-edit and ZIP-creation scenarios. For ZIP creation, verify that the generated archives can be opened and the original dummy text files remain intact. New archives have no before-entropy baseline. Record scores and alerts honestly; these controls do not establish a false-positive rate for other applications.

When an earlier settings file is loaded, confirm it migrates to alert-only rather than retaining an old automatic-pause setting. An invalid configuration should fail safely or be reported, not silently enable actions.

## 3. Test optional simulation response

Explicitly enable simulation response in Settings. Run a fresh suspicious workload and inspect why a pause is eligible. Verify that the displayed PID identifies the executing worker and that file changes stop while it is suspended. On Windows, this can be the independently verified interpreter child of the launched virtual environment wrapper; the run record retains `launch_pid` separately. Release it and confirm changes resume to completion. Release bypasses automatic suspension for that run. Also test Stop and closing the app while the owned worker is paused; no suspended child should remain. The [Windows identity report](WINDOWS_PROCESS_IDENTITY_FIX.md) records the process checks and regression tests.

Return to alert-only after the demonstration. Do not use this test as evidence that unrelated applications can be identified or contained. Essential-process exclusions, unknown identity, a reused PID, missing metadata, and unavailable permissions should result in refusal or a logged safe failure.

## 4. Test real folder observations

Create a disposable document folder outside CipherSentry's evidence directory. Add a text file, select the folder, wait for baseline completion, and modify the file. Check the observed operation, comparable entropy when available, and explicit unknown process identity. Test creates, renames, and deletes separately. Missing initial entropy is expected when a before-sample was not available.

Also try locked/inaccessible files and a larger burst. Preserve errors, baseline-limit warnings, and dropped-notification warnings. The current 5,000-file baseline and 64 KiB sample limit bound work but reduce coverage. Neither a modified notification nor the displayed event total is an exact count of all OS write calls.

## 5. Run the independent attribution probe

```powershell
.venv\Scripts\python.exe -m scripts.attribution_probe --files 12 --output .ciphersentry\attribution-windows.json
```

The harness creates a new owned fixture directory, starts the real folder collector, and launches a separate harmless writer. The writer's PID, creation time, and operations are ground truth; they are never copied into collector events. The report includes platform, capabilities, permissions, errors, observed/missing/duplicate modifications, stable identity comparisons, and delay samples. Fixture folders are retained for inspection. An optional `--workspace PATH` selects the parent for newly created run folders; existing files are not targets.

For the current watcher, expect collector PIDs to remain unknown because its API has no writer attribution. Report that result as a limitation rather than a failure to discover a nearby process. Inspect all metrics even when the command exits successfully: running the probe is not the same as observing every expected modification.

Coverage is defined per unique expected fixture modification, not per kernel write call. Duplicate counts are after collector filtering. Delivery delay includes debounce, queueing, sampling, and callback dispatch; notification timestamps use wall clock and may be affected by clock changes. Repeat on Windows at different loads and record each raw report. The same script on Linux tests only Linux's backend.

## 6. Compare indicator combinations

Export JSON evidence from a controlled run, then execute:

```powershell
.venv\Scripts\python.exe -m scripts.ablation evidence.json --output .ciphersentry\ablation.json
```

An optional `--config policy.json` supplies a frozen `RiskConfig` JSON object. The report compares the same observations under the baseline and individual indicator removals. Remaining weights are not rescaled. No replay can suspend or terminate a process. Score changes and first-high event offsets are not measured real-time detection latency or accuracy.

Exports containing different recorded policies require `--config` to select one explicit comparison policy. Example input and its resulting report are retained in [validation/](validation/). The tool limits each replay to 20,000 observations and 32 MiB of JSON.

Start by checking that removing an indicator affects only its configured contribution and that removing descriptive, zero-weight process context leaves the score unchanged. For the formal study, compare labelled workload outcomes and repeated runs, not just one synthetic trace. Calibration and evaluation sets must remain separate.

## 7. Windows readiness record

Record Windows edition/build, Python/dependency versions, repository commit, permissions, storage type, policy JSON, test output, probe reports, and any endpoint-security interference. Validate responsiveness, export/reopen, monitor stop/start, baseline warnings, paused-child cleanup, and app shutdown. Do not alter Defender or other tools silently to make a test pass.

Authenticode checks are not implemented. ETW collection exists only as an experimental, manually started lab pipeline; the normal application only checks whether the packaged collector file exists and never runs it (covered by `tests/test_etw_readiness.py`). Follow [WINDOWS_MONITORING_FEASIBILITY.md](WINDOWS_MONITORING_FEASIBILITY.md) before claiming process-level Windows detection. Use [EVALUATION_PLAN.md](EVALUATION_PLAN.md) for detection/false-positive metrics, independent file impact, and full monitoring-overhead measurements. The labelled synthetic-workload harness that implements its detection part is described in [EVALUATION_HARNESS.md](EVALUATION_HARNESS.md) (`python -m scripts.evaluate`; unit and end-to-end checks in `tests/test_evaluation.py`).

GitHub Actions runs the suite on `ubuntu-latest` and `windows-latest` with Python 3.12 and uploads JUnit results. Inspect the actual job outcomes and skips; local Linux passes do not imply that either remote job succeeded.

## CI troubleshooting

Open the latest Actions run and its job summary to see test counts and any failed test names and tracebacks. The summary is generated from pytest's JUnit output even when pytest fails; the job remains failed. The uploaded XML contains the complete report. If no report exists, inspect the setup/import steps instead. A red workflow status applies to the whole run, not every file in the commit diff.

- **Ubuntu: `ImportError: libEGL.so.1`.** PySide6 needs operating-system graphics libraries even when Qt uses the offscreen platform. Pip installs the Python package but does not supply these system libraries. The workflow installs `libegl1`, `libgl1`, and `libopengl0` with apt before checking Qt imports and running tests. On a minimal Ubuntu development machine, install those packages with `sudo apt-get install libegl1 libgl1 libopengl0` after updating the package index.
- **Windows: `WinError 32` removing `legacy.sqlite3`.** The legacy migration test's setup connection was left open. A SQLite connection's normal context manager commits or rolls back transactions; it does not close the connection. The fixture now uses `contextlib.closing` as well as its transaction context, and checks that the connection is closed before testing migration.
- **Windows: a large ablation-report comparison mismatch.** Reports are UTF-8, while an unspecified text-file encoding can use Windows' default code page. The test now reads and writes JSON explicitly as UTF-8, preserving Unicode explanation text such as `Read → Write → Rename`. The full equality assertion is retained.

These fixes address runtime dependencies and test portability. They do not change behavioural rules, evidence, risk thresholds, or containment policy. A passing CI run establishes tested software behaviour; it does not establish ransomware detection accuracy or complete Windows telemetry coverage.
