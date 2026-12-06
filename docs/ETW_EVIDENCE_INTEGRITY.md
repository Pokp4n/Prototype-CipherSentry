# ETW evidence integrity and candidate process attribution (M5)

**Status (M5):** implemented and tested with synthetic, replayed and fixture input. ETW evidence is **experimental and audit-only**: it is never scored, never creates a `FileEvent`, never fills `verified_writer_pid`, and never authorizes containment. Default response stays **alert-only**. Policy A remains the application default, and Policy D remains inactive.

One focused real Windows ETW capture with the M5 collector was carried out on 2026-12-05. An owner-authorized Administrator terminal ran the collector, and the capture was then **replayed non-elevated through the Controller**. This was **not** a simultaneous live end-to-end pipeline. See [Live Windows validation](#live-windows-validation-2026-12-05).

The normal GUI and folder watcher do not need ETW or Administrator rights. The packaged GUI never starts the collector.

## Privilege boundary

- The collector (`etw/LiveEtwStreamer`) is a separate .NET program. Only it needs elevation, and only for live mode.
- It never requests elevation. Without it, live mode exits with code 2 before any ETW session exists.
- Live use is a supervised lab procedure: an authorized Administrator terminal pipes the collector into the lab harness (`ciphersentry.etw_live_controller` or `ciphersentry.etw_live_gui`). There is no service, driver, scheduled task or background helper.
- `--self-test` needs no elevation, starts no ETW session and does no file I/O.

## Collector configuration

```
LiveEtwStreamer --self-test [--root <absolute folder>]
LiveEtwStreamer --root <absolute folder> [--duration <1-600 seconds, default 45>]
```

- There is **no default scope**. Live mode without `--root` is refused.
- Refused roots:
  - relative, UNC and device paths;
  - drive roots;
  - any path inside, or containing, the Windows, Program Files or ProgramData folders;
  - a folder that does not exist, or a reparse point (live mode).
- Unknown or repeated arguments are refused.
- If the kernel session `CipherSentry-LiveEtwStreamer` already exists, the collector refuses to start rather than taking it over.
- Exit codes:
  - 0: completed with no queue drops and no reported kernel loss;
  - 1: completed with loss, cancelled or failed;
  - 2: configuration or privilege refusal. Nothing is written to stdout in this case.

## Stream contract (schema 2, JSON Lines on stdout)

| Record | Key fields |
|---|---|
| `session_start` | `session_id` (32 hex), `collector`, `collector_version`, `mode` (`live`/`self_test`), `root`, `duration_seconds`, `operations` (`["Write"]`), `started_utc` |
| `Write` | the schema-1 write fields plus `session_id` and `seq` (starting at 1, increasing) |
| `session_end` | `status` (`completed`/`cancelled`/`failed`), `last_write_seq`, `writes_emitted`, `queue_dropped`, callback counters, `events_lost`, `events_lost_source`, `name_cache_resets`, `failure`, `ended_utc` |

**Where the counts come from**
- **Sequence numbers:** the collector numbers every in-scope named write before its bounded queue. A record dropped from the queue therefore appears as a gap.
- **Kernel loss:** `events_lost` is read from `TraceEventSession.EventsLost` at stop. When unavailable it is `null` with source `unavailable`; it is **never reported as zero**.
- **Self-test:** reports `not_applicable_self_test`.

**Python consumer (`ciphersentry.etw_stream.EtwStreamSession`)**
- **Bounded input:** reads with a line limit of 64 KiB.
- **Strict schema:** duplicate JSON fields, unknown fields or kinds, and wrong types are refused.
- **Fail closed:** any invalid record rejects the stream, including a write outside the declared root, a record from another session, or a non-increasing `seq`.

**Trailer reconciliation**

At the end, the consumer checks that:
- `writes_emitted` equals the writes received;
- `last_write_seq` equals `writes_emitted + queue_dropped`;
- the observed gaps are consistent with `queue_dropped`.

**Legacy schema 1**

Schema-1 streams are still accepted, labelled `legacy_schema1_unframed`, with completeness unknown.

### Integrity states

| State | Meaning |
|---|---|
| `awaiting_start` / `active` | No start record yet / receiving; completeness not yet known |
| `completed` | Trailer received and reconciled; no queue drops or reported kernel loss |
| `completed_with_loss` | Queue drops, sequence gaps or reported kernel loss |
| `cancelled` / `collector_failed` | Reported by the collector trailer |
| `incomplete` | End of input without a trailer |
| `no_session_started` | End of input before any start record |
| `rejected` / `reader_failed` | Invalid record / transport error |
| `legacy_schema1_ended_unverified` | Schema-1 input ended; completeness unknown |

**Kernel loss status values**
- `unknown_until_session_end`
- `reported_zero`
- `reported_nonzero`
- `unavailable`
- `not_applicable` (self-test)
- `unavailable_legacy_schema`

**Zero queue drops never imply zero kernel loss.**

### Provenance

| Label | Meaning |
|---|---|
| `collector_reported_live` | A live pipe whose start record is current. This is the collector's claim, not independent verification |
| `synthetic_self_test` | Any self-test stream, however it is delivered |
| `historical_replay` | A saved capture replayed with `--input-kind replay-file` |
| `test_fixture` | Test input |
| `legacy_schema1_unframed` | Schema-1 input |

A live pipe refuses a `session_start` more than 120 s from the current time, so a saved capture cannot be presented as live.

## Session isolation

- **Per-session correlator:** each monitoring session gets a new correlator, bound to the Controller's `monitor_session` token. Starting a new session discards the previous correlator's pending notifications, and the discard is counted.
- **Candidate checks:** the Controller accepts a candidate only if:
  - it carries the current `monitor_session` token;
  - its `etw_session_id` equals the collector session registered for that monitoring session;
  - the monitor is running.

  Stale evidence and invalid evidence are counted separately (`stale_evidence_ignored`, `invalid_evidence_ignored`).
- **One collector session per monitoring session:** a second collector session within the same monitoring session is refused.
- **Audit trail:** stream lifecycle transitions are written as `etw_session_status` actions. Stopping monitoring before the stream ends records `detached_by_monitor_stop`.

## Correlation (`etw_watchdog_probe`, `etw_correlation`)

**Targets**
- `scope` (default): any file strictly inside the approved root.
- `two_writer_fixture`: the original `writer-run-*/etw-writer-test.txt` filter, kept only for the historical fixture.

**What is matched**
- Only watchdog `created` and `modified` notifications are correlated, because the collector streams Write events only.
- Deletes and moves are counted as unsupported and never attributed from nearby writes.
- Paths outside the root are counted and never retained.

**Windows (unchanged from Stage 5.5)**
- Match: ±2.0 s.
- Retention: 10 s.
- Pending maturity: 3.5 s.

**Attribution statuses**
- `no_write_evidence`
- `system_pid4_only`
- `no_usable_pid`
- `single_unverified_pid`
- `multiple_unverified_pids`

PID 4 and unknown PIDs (≤ 0) are counted separately and are never candidates.

**Shared writes**

One write can fall inside the window of two notifications for the same file. It is reported on both, with `shared_write_count` and the write references (`etw_refs`: collector `seq`, or a local counter for schema 1). It is never silently deduplicated or double counted.

**Bounds**

| Structure | Limit |
|---|---|
| Retained writes | 4,096 |
| Pending notifications | 1,024 |
| PID diagnostics | 256 PIDs |
| Delay samples | 2,048 |
| Process-context cache | 256 entries |
| References per candidate | 64 |
| Controller event links | 4,096 |

Every eviction is counted. A capacity eviction during a notification's window marks that candidate's evidence as degraded (`etw_capacity_eviction`).

**Known gaps**

Each candidate carries the stream state, kernel loss status and `known_gaps`, as they were when the candidate was recorded.

`evidence_completeness` takes one of four values:
- `degraded`: there is at least one gap.
- `no_known_gaps`: only for a candidate recorded after a reconciled `completed` trailer.
- `unknown_until_stream_end`: the candidate was recorded while the stream was still running. This is the normal case during a live run.
- `unknown`: the candidate has no stream.

Candidate records are append-only and are never upgraded. A loss, malformed trailer or abnormal end reported later appears in the session's `etw_session_status` audit trail (`completed_with_loss`, `rejected`, `incomplete`, `collector_failed` or `detached_by_monitor_stop`). A reviewer must read candidates together with that final session state.

## Candidate process context

Metadata for each candidate PID is snapshotted on the reader thread, near event time and never on the GUI thread, by `collect_process_context(..., include_command_line=False)`.

**Recorded fields**
- name, executable, parent PID, creation time, status;
- snapshot delay;
- `pid_relation_to_event`: `created_before_event` or `created_after_event` (with a 0.1 s tolerance), or `unknown`.

**Never recorded**
- **Command-line contents are never read.**
- The user-profile prefix of executable paths is redacted to `%USERPROFILE%`.

**Four separate claims**

1. **Reported PID:** the ETW event-header PID. It is a candidate, not proof of the writer.
2. **Snapshot metadata:** what the process with that PID looked like when it was sampled.
3. **`metadata_identity_stable`:** whether the creation time stayed the same during the snapshot. It does not show that the process existed at event time.
4. **`event_time_identity`:** always `not_established`. Verified writer identity is never claimed, and `verified_writer_pid` stays `null`.

`created_after_event` flags likely PID reuse. A process that has exited is reported as `unavailable`.

## Audit record

`etw_candidate_observation` (schema 2) records:
- the monitoring and collector sessions;
- the provenance;
- `folder_event_id`: the row of the single scored watchdog observation, when still linked;
- the counts, references, status and gaps;
- `candidate_process_context`.

It also records `verified_writer_pid: null`, `containment_authorized: false` and `risk_scored: false`. The watchdog event reaches the risk engine exactly once, and ETW adds no scored events.

## Validation summary

Evidence: `Research-Evidence/M5-ETW-Integrity-20261205`, with a SHA-256 manifest.

| Check | Label | Outcome |
|---|---|---|
| Collector build and refusals | Built locally, not elevated | 0 warnings; self-test 4 records; 15 invalid configurations and 1 valid live request without elevation all exit 2 with empty stdout |
| Historical audit databases (Stage 5.5H) | Historical, pre-M5 code | 8/8 candidates name the ground-truth writer PID; 4 of them repeat a file (the duplication now reported as shared writes) |
| Historical CSV captures through the M5 probe | Historical replay, with synthetic notifications | 8/8 ground-truth files give a single correct PID; scope filtering kept 34 of 13,437 write records |
| Controlled integration | Real watchdog and harmless writer processes, synthetic schema-2 stream | Exactly-once scoring (3 events); 2 single-PID and 1 multiple-PID candidate, all matching ground truth; process context with no identity claim, no home path and no command line |
| Mutation checks | Negative control | 10/10 guard removals caught by failing tests |
| Bounded resources | Synthetic, single host | All bounds hold under 100,000 in-scope writes; heap peak about 4 MiB |

None of these is a live ETW validation. The real capture is reported separately below.

## Live Windows validation (2026-12-05)

Evidence: `Research-Evidence/M5-LiveValidation-20261205`, with its own SHA-256 manifest. The raw capture stays in a protected, Administrator-only lab folder; only sanitised summaries and hashes are in the package.

**What was tested.** This was a real elevated Windows ETW capture followed by a non-elevated replay through the Controller.
- **Capture:** the owner started the pinned M5 collector from an authorized Administrator terminal. It ran from a folder writable only by Administrators and SYSTEM, wrote stdout to a file, and was scoped to one disposable project folder for 60 s.
- **Writers and watchdog:** two harmless PowerShell writer processes and the real watchdog recorder ran non-elevated during the capture.
- **Replay:** the capture was then replayed non-elevated with `LiveControllerHarness` (`replay_file`, alert-only).

It was **not** a simultaneous live end-to-end pipeline. The collector writes only to stdout, so piping it live into the Python application would have elevated the application too, and no authenticated cross-privilege transport exists.

| Observation | Result |
|---|---|
| Collector run | Exit 0; trailer `completed` |
| Write callbacks observed system-wide | 58,844 (3,352 unnamed, 55,470 outside the root, **22 inside the root**) |
| Stream integrity | Schema 2; sequence numbers 1–22 with no gaps; trailer reconciled (22 emitted = last sequence 22) |
| Queue drops | 0 reported |
| Kernel events lost | 0 reported (`TraceEventSession.EventsLost`) |
| Ground-truth writer operations | 12 (6 per writer). **12/12** have an ETW record carrying the expected reported PID, 2.5 ms before to 0.5 ms after the writer's own timestamp |
| System-context records | 10 PID 4 records, 14–1,229 ms after a writer write to the same file. Counted separately, never candidates |
| Watchdog notifications | 12 (3 created, 9 modified); 0 dropped; maximum lag 82 ms |
| Single-PID candidates matching the actual writer | **8/12 (66.7%)**, all on the two single-writer files |
| Ambiguous candidates {A, B} that contain the actual writer | **4/12 (33.3%)**, all on the file both writers appended to |
| Incorrect / unknown-PID / system-context candidates | 0 / 0 / 0 |
| Shared writes | 35 associations; 20 of 22 records referenced by more than one candidate; reported, not deduplicated |
| Ingestion | Exactly once: 12 notifications became 12 stored events and 12 risk-engine ingestions. ETW added no scored events |
| Scoring in the replay | **11 events late and Unscored, 1 scored Low.** The replay ran about 5 minutes after the capture, outside the 10 s engine window. No alerts |
| Identity and response | Every candidate: `verified_writer_pid` null, `containment_authorized` false, `risk_scored` false. Response stayed alert-only |

**How to read these results**
1. The 8/12 single-candidate and 4/12 ambiguous figures are controlled experimental results from one run with two known writers. They are **not** a general process-attribution accuracy.
2. Matching reported PIDs for all 12 writer operations shows that the event-header PID named the controlled writers in this workload. It does **not** independently verify writer identity for arbitrary applications, and PID 4 system-context writes were common.
3. Exactly-once ingestion means each watchdog notification entered the risk engine once. It does not mean every event received a risk score: in this replay, 11 historical observations were late and Unscored.
4. CipherSentry collected **no process metadata during the original capture**, because there was no live consumer. During the replay, all 16 metadata lookups returned `unavailable`, since the writers had already exited. Replay-time metadata would not describe the original writers in any case.
5. Because the candidates were resolved after the trailer, they show `completed` and `no_known_gaps`. In a live pipeline, candidates recorded before the trailer would show `unknown_until_stream_end`.
6. Zero reported queue and kernel losses describe this one session. They do not establish universal coverage of filesystem operations: only Write events are collected, unnamed writes cannot be scoped, and the run was short and lightly loaded.
7. A reconciled, gap-free stream shows internal consistency, not source authentication. The `live` mode in the start record is the collector's own claim. The replayed stream is labelled `historical_replay`.
8. Ordinary applications remain alert-only. ETW candidate PIDs never authorize process control.

## Limitations

- The live validation was one real capture on one Windows host, with two PowerShell writers and 60 s of activity, followed by a non-elevated replay. Still **not validated**:
  - a simultaneous live end-to-end pipeline into the non-elevated application;
  - kernel event-loss behaviour under heavy load;
  - attribution for arbitrary applications.
- An event-header PID can name a system or cache-manager context rather than the writing application (PID 4 is common). FileKey ambiguity and missing filenames still apply.
- Correlation is by path and time window only. A busy file shared by several processes produces `multiple_unverified_pids`. This is reported, not resolved.
- Only Write events are streamed, so renames and deletes have no ETW evidence.
- The 120 s live-start check guards against accidentally presenting a saved capture as live. It does not authenticate the collector; the stdin pipe itself is not authenticated.
- A structurally valid, recent stream is not authenticated telemetry. Any local process that can write to the consumer's stdin can produce schema-2 records. The labels `collector_reported_live` and `completed` describe what the stream claims and how consistent it is, not where it came from.
- **Scope matching is lexical.** Paths are case-folded and normalised strings compared against the root. This does not establish physical file identity:
  - hard links, junctions or symbolic links inside the root, and short (8.3) names, can make one file appear under different paths;
  - redirected writes can be reported outside the root.
  The collector refuses a reparse-point root, but it does not walk the tree for reparse points inside it.
- **Queue bounds.** The Python correlator's collections are bounded, and so is the collector's channel, which counts drops. The Qt cross-thread queues are not explicitly bounded. These are the queues that carry candidates and session status into the Controller, and watchdog notifications into the Controller. Their growth is limited only indirectly:
  - at most one candidate per correlated watchdog notification;
  - pending notifications capped at 1,024;
  - session status sent only on start, end and state changes;
  - the folder monitor's own queue of 2,048, which counts drops.
  A Controller blocked for a long time would still let these queues grow.
- Candidate process metadata is a snapshot of whichever process holds that PID when sampled. It does not verify which process wrote the file.
- The published RIFO dataset cannot validate ETW–watchdog attribution. It has no watchdog observations and no independent writer ground truth, and it uses a different provider and schema ([RIFO_DATASET_EVALUATION.md](RIFO_DATASET_EVALUATION.md#17-why-rifo-cannot-validate-etwwatchdog-attribution)). Attribution evidence remains the controlled M5 capture and replay.
- Results come from one Windows host and are indicative only.
