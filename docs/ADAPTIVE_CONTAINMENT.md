# Graduated response and lab containment (M6)

**Date:** 6 December 2026, from checkpoint `51bca75`.

**Evidence package:** `Research-Evidence\M6-AdaptiveContainment-20261206`. It holds:
- the research mapping;
- the gap assessment;
- the decision matrix;
- the policy registration;
- tests, mutation results and the owned-lab demonstration;
- a SHA-256 manifest.

**Scope:** CipherSentry raises explainable alerts. Real process control is possible for exactly one process: the application's own registered, user-owned lab worker, and only when simulation mode is explicitly enabled. It is not antivirus, not EDR, and not evidence of protection against real ransomware.

## Status

| Item | Status |
|---|---|
| Graduated response: Low monitor, Uncertain gather evidence, High alert | Implemented, tested (pre-existing; kept) |
| Fail-closed handling of Unscored, unsupported and unknown levels or modes | Implemented, tested |
| Suspension of the verified owned lab worker in explicit simulation mode | Implemented, tested, **controlled-lab validated** (3 of 3 runs; see below) |
| Separate outcome states: requested, permitted, attempted, succeeded, failed, released | Implemented in M6, tested, controlled-lab validated |
| Idempotent repeated High; no automatic re-suspension after user release | Implemented in M6, tested, controlled-lab validated |
| Decision bound to the exact registered process instance (PID and creation time) | Implemented in M6, tested (mutation-checked) |
| Policy D: named, selectable, experimental, alert-only | Implemented in M6, tested. Not the default. No GUI control (deferred to M7) |
| Arbitrary-process, ETW-PID or user-entered-PID control; automatic termination; elevation | **Not implemented, by design** |
| Effectiveness against real ransomware | **Not evaluated, and not claimed** |

## Research basis

Each original paper was read locally. Pages and SHA-256 values are in the evidence package (`research/research_to_implementation_mapping.md`).

| Idea | Published source | How CipherSentry uses it |
|---|---|---|
| Graduated suspicion levels | Paper 18 (van Sloun et al., NDSS 2025) §IV pp. 6–7; ShieldFS §3.3 p. 6 (background) | Low / Uncertain / High map to monitor / gather evidence / alert |
| Repeated or accumulated evidence before acting (K or κ consecutive positives) | ShieldFS §3.1 p. 4, §5.1 p. 13 (background); Minerva (ASIA CCS '25) §4.1.2 p. 4, §6.2 p. 8 | **Not copied.** CipherSentry keeps its own existing corroboration rule: High **and** at least 3 contributing indicator families **and** cooperative lab attribution (ENG) |
| Suspension rather than termination | ShieldFS §3.3 p. 6 | Temporary suspension only, with user release |
| Detection kept separate from response | GuardFS (JISA 2025) §5.1 p. 5; Paper 18 p. 7 | Assessment → decision → independent identity revalidation → OS action → recorded outcome |
| Termination by PID from kernel or ETW events | Ranker (TIFS 2024) §IV p. 8; GuardFS §5.2 p. 5; Paper 18 p. 7; ERW-Radar (NDSS 2025) §V p. 9 | **Not adopted.** CipherSentry's ETW header PIDs are unverified candidates (M5), and automatic termination is out of scope |
| I/O blocking, overlay file systems, file rollback | GuardFS §5.2–5.5; Paper 11 §II p. 3; ShieldFS §3.3 | **Not adopted.** These need kernel or file-system components |
| Benign high-I/O false positives | Paper 11 p. 5; Paper 18 p. 9; GuardFS §7.4.1 p. 12 | A High assessment is **not** confirmation of ransomware. The default is alert-only |

**ENG** marks a CipherSentry engineering decision, not a published threshold.

## Architecture

1. **Assessment** (`engine.py`): score, level, indicator explanations and missing evidence. Every assessment made under an experimental policy is ineligible for any process action.
2. **Response decision** (`response.py`, which never touches the OS):
   - Low → `monitor`.
   - Uncertain → `gather_evidence`.
   - High → `alert_only` by default.
   - `suspend_lab` is permitted only when every check passes:
     - simulation mode is on;
     - cooperative lab attribution;
     - stable process context;
     - the essential-process exclusion;
     - at least 3 indicator families;
     - the registered child is revalidated **and** matches the assessed instance;
     - the worker is running, **not already suspended**, and **not released**;
     - a **standard (non-experimental) detection policy** is in use;
     - **ESR-1B:** the assessment's recorded configuration is **exactly a registered, non-experimental policy** (today Policy A only). Custom configurations (reduced indicators, or edited weights, window or thresholds), unregistered rule-version variants, and missing or unreadable configurations still score and alert, but are alert-only in every mode. Both the scoring layer and the response policy check this independently. Each response record also carries an audit-only `policy` entry (name, fingerprint, registered, experimental, action-eligible). That entry is written after the decision and is never read back as authorisation.
   - Anything else, including Unscored or unknown levels and unknown modes, gets no process action.
3. **Independent authorization** (`Controller._ingest`, `ManagedContainment.validate`):
   - Identity is revalidated: owner launch, creation time, executable, exact arguments and ancestry.
   - The assessment's process creation time must equal the registered worker's. A same-PID assessment of an earlier or different process is refused.
4. **Execution** (`Controller.pause_lab` → `ManagedContainment.suspend`):
   - Identity is checked once more before the attempt.
   - `suspend` rechecks it again immediately before acting.
5. **Outcome reporting:** each scored response record carries a `containment` record:

   | Field | Meaning |
   |---|---|
   | `requested` | A High assessment was considered under simulation mode |
   | `permitted` | The policy and identity checks passed |
   | `attempted` | An OS suspend call was issued |
   | `succeeded` | The OS call returned success |
   | `failed` | A permitted suspension did not take effect |
   | `released` | The user released this worker for the rest of the run |

   **Audit actions:**
   - `worker_suspended`;
   - `worker_suspend_failed`: the attempt failed, for example an OS refusal or the worker exiting;
   - `worker_suspend_not_attempted`: identity was lost after permission;
   - `worker_resumed`;
   - `worker_resume_failed`.

   **Outcome field values:**
   - `suspended`;
   - `failed`;
   - `not_attempted`, which is never reported as success.

   If recording the result fails after a successful suspension, the result is still reported as suspended. The audit failure is reported separately as an error, and the worker stays available for a user release or cleanup. A successful suspension is therefore distinct from successful audit storage.

**Decision freshness.** A matching creation time alone is not treated as proof that a decision is fresh. Several mechanisms work together:
- **Same-call decision:** each decision is made and executed inside the same call that accepted the triggering event. No stored or queued decision is ever executed later.
- **Event acceptance:** a lab event is accepted only during the current authorized run, in exact sequence, inside that run's fixture folder, and with the PID and creation time of the currently registered worker.
- **Instance grouping:** engine evidence is grouped per worker instance (`lab:<pid>:<creation time>`) and cleared when a run starts and when the worker is verified. One assessment therefore never mixes workers, and a replaced or PID-reusing worker starts with no evidence.
- **Creation-time check:** the controller additionally refuses an assessment whose creation time differs from the registered worker's.
- **Late observations:** these are stored unscored and never reach the response path.
- **Folder sessions:** folder events from a stopped monitoring session are dropped by the session token. Folder events can never authorize control in any case.
- **Exited workers:** a worker that has exited, finished, failed or been stopped is not active, so no identity check or attempt follows.
- **New runs:** each new run starts with `released` False and no attempts. A release applies to one worker instance only.

## Decision matrix

| Assessment | Ordinary folder monitoring | Lab worker, alert-only (default) | Lab worker, simulation, Policy A |
|---|---|---|---|
| Unscored (late) | Stored only; no decision | Same | Same |
| Low | Monitor | Monitor | Monitor |
| Uncertain | Gather evidence | Gather evidence | Gather evidence |
| High | Alert | Alert | Suspension may be permitted (all checks above) |
| High, already suspended | — | — | Alert; no repeat attempt |
| High after user release | — | — | Alert; no re-suspension in that run |
| Any level, Policy D | Alert-only | Alert-only | Alert-only |

**Inputs that can never authorize process control:**
- ETW candidates;
- historical replay;
- imported evidence;
- user-entered PIDs;
- folder notifications.

**Lifecycle events:**
- **Monitor stop and restart:** these do not resume, release or re-suspend the lab worker. The worker is independent of folder monitoring.
- **App shutdown:** the existing cleanup resumes and then stops the owned child. This is lifecycle cleanup, not a detection response.

## Detection policies (M6-C)

`ciphersentry.engine.DETECTION_POLICIES` registers two named policies. Their fingerprints are checked when the module loads and are pinned by tests.

| Name | Configuration | SHA-256 | Status |
|---|---|---|---|
| A | `m3-v1`, weights 30/35/25/10/0, 10 s window, thresholds 40/75 | `dce51df451e15491ee075618bfe0c09c9268f8f8343686ce9102477f85d6bc97` | Frozen **default** |
| D | `m3b-v2` with only `entropy-chi-square-transition-v1`, same weights, window and thresholds | `77cb2e13bbc8c45924dfe04e321bb39bd79c30d71e97ce384aab9cac141e48a9` | Experimental, **alert-only**, explicitly selectable |

**What Policy D does and does not show:** it improved affected-file qualification on the NapierOne file pairs, but it has **not** shown improved workload-level detection ([DETECTION_VALIDATION_STEP3C.md](DETECTION_VALIDATION_STEP3C.md)). Those results were used to choose D, so they are selection evidence, not independent confirmation.

**Registration in the evaluation harness:** D is also registered as `m3b-v2-policy-d` (`scripts/eval_workloads.py`).

**What is not changed:**
- The related-path rule and Policy C are not selected.
- No weight, threshold, sample size or statistical method changed.

**Selection** uses the existing settings path. Either call `Controller.select_detection_policy("A" | "D")`, or store the policy's `risk_config` in `settings.json`, with schema 2, as the evaluation harness does.
- The current response mode is kept.
- A `detection_policy_selected` audit action is recorded.

**Restrictions on Policy D:**
- **Restart requirement:** D needs chi-square evidence, which is collected per monitoring session. Selecting D while a monitor without that evidence is running is refused until monitoring is restarted.
- **Prohibition:** selecting D never enables a process action. `Controller.detection_policy["process_action_possible"]` is False for D in every mode.

**Lab demonstration caveat:** the cooperative lab worker does not supply chi-square evidence. A lab run under D therefore scores like A, but stays alert-only.

## Controlled owned-lab demonstration (6 December 2026, non-elevated, Windows 11)

The workload was the application's own harmless synthetic lab worker, writing 60 disposable fixtures in a fresh data directory. Suspension was confirmed **independently** of `ManagedContainment`'s own flag:
- psutil reported the status of the exact PID and creation time;
- the fixture modification times and the completed count stayed frozen for 1 s.

| Run | Outcome |
|---|---|
| Policy A, simulation, suspicious (3 runs) | **3 of 3 suspended.** First High at about 0.59–0.62 s after the first event; suspension about 0.12 s after the first High, with 7 of 60 files completed. OS status `stopped`; no file changed during 1 s. After the user release: `running`, completed 60 of 60, 1 attempt and 0 failures per run. Per run, one already-buffered High event was refused as "already suspended", and 53 later High events were refused as "released" |
| Policy A, alert-only, suspicious | High alert; 0 attempts; completed 60 of 60 |
| Policy D, simulation, suspicious | High alert; 55 High decisions refused as experimental; 0 attempts |
| Policy A, simulation, benign | Peak 65 (Uncertain); 0 attempts |
| Policy A, simulation, compression | Peak 0; 0 attempts |
| Policy A, simulation, app closed while suspended | Suspended, then the shutdown cleanup stopped the owned child (the process no longer exists) |

These are controlled engineering measurements of the response path on one host. They are **not** detection accuracy and **not** evidence about real ransomware.

**What the suspension shows:** it **temporarily interrupted** a harmless owned process. The remaining 53 fixtures were **not** permanently protected or recovered: after the user release, the worker went on to complete all 60 files, as designed. Nothing was rolled back.

## Why published telemetry cannot validate process control

Published datasets such as RIFO, the ShieldFS IRP logs and NapierOne are recorded, inert telemetry or files. Replaying them involves no live process that could be suspended, refuse suspension, exit or be released, and the recorded PIDs belong to machines that no longer exist.

They can inform which evidence is useful. They **cannot** show that an OS suspend call takes effect, or that a worker stops modifying files. Only a live, owned process can show that. CipherSentry's owned lab worker is that process.

## Limitations

- **Narrow target:** containment covers only the cooperative lab worker that CipherSentry launched itself. Ordinary applications are never attributed or controlled.
- **Untested failure modes:** suspension failure paths (OS refusal, exit during the response, identity loss, resume failure, audit failure) are covered by unit tests with a fake process controller. **An actual operating-system refusal was not observed**, and not every runtime failure mode has been demonstrated on a live process.
- **Measurement method:** the timing figures are single-host wall-clock measurements, taken through the controller's Qt event loop.
- **No damage containment:** suspension pauses the worker. It does not undo writes that were already made, and file rollback is not implemented.
- **Experimental policies:** Policy D and every other experimental policy remain alert-only. Any use of D with containment would need a separate, evidence-backed owner decision.
