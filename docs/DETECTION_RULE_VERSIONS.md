# Detection-rule versions

CipherSentry's risk policy has two parts:

- **Numbers:** window, thresholds, weights and enabled indicators.
- **Rules:** how folder evidence becomes indicator values.

Rule versioning lets experimental rules be added, switched on and off, and compared without changing or contaminating the Milestone 3 baseline.

**Status (M3B Step 3B):** the versioning mechanism is **implemented and tested** (Step 0). Two opt-in experimental rules are now **implemented and tested** (Step 3B), and neither is enabled by default. `m3b-v2` with no rule named still scores exactly like `m3-v1`, and `m3-v1` is unchanged.

**Step 1:** the folder monitor also records [block-level entropy evidence](BLOCK_ENTROPY_EVIDENCE.md). It is evidence only. No rule version reads it, so scores under both versions are unchanged.

**Steps 1b and 2:** the folder monitor also records [file-header signature evidence](FILE_HEADER_EVIDENCE.md) and [operation-correlation evidence](OPERATION_CORRELATION_EVIDENCE.md). Both are evidence only. No rule version reads them, and the replay tests show identical scores with and without them.

**Step 3A:** the folder monitor can also record [chi-square content evidence](CHI_SQUARE_EVIDENCE.md) (off by default). It is evidence only. No rule version reads it, and the replay tests show identical scores with and without it under both versions. (Historical: no rule read it until Step 3B.)

**Step 3B:** two experimental rules read supplementary evidence, and only when named under `m3b-v2`. Full definitions, research basis and results are in [EXPERIMENTAL_SCORING_RULES.md](EXPERIMENTAL_SCORING_RULES.md).

| Rule | Indicator | What it adds |
| --- | --- | --- |
| `entropy-chi-square-transition-v1` | Entropy change | Distinct paths whose folder-monitor chi-square evidence moves from uniformity rejected (p ≤ 0.01) to not rejected (p > 0.01), united with the Shannon paths. Same tiers (1 / 2 / 3+ paths = 25% / 67% / 100%) and weight |
| `operations-related-paths-v1` | Repeated operations | Distinct paths whose current change is corroborated by an earlier change of the same path in the window (operation-correlation evidence). Uses the greater of the original and related-path fractions (3–5 paths = 50%, 6+ = 100%) |

- **Rule off:** its code path is exactly the `m3-v1` path, and the evidence has no effect.
- **Unchanged:** frequency, directory spread and process context (zero points). There is no sixth indicator, no extra weight and no renormalization.
- **Alert-only:** an assessment made with any experimental rule is never eligible for containment, and the response policy refuses it in every mode.
- **Registration (ESR-1B):** `m3b-v2` with no rule named still *scores* exactly like `m3-v1`. It is not a registered policy, however, so it is alert-only. Only a configuration exactly equal to a registered, non-experimental policy (today Policy A) can be eligible for a lab process action.
- **Collection:** when a selected rule needs evidence that is off by default (chi-square), the Controller turns it on for that monitoring session only. Selecting such a rule during a session that lacks that evidence is refused until monitoring is restarted.

### Step 3B development policies

| Policy | Evaluation name | Rules | Weights (frequency / entropy / operations / spread / context) | SHA-256 |
| --- | --- | --- | --- | --- |
| A | `m3-v1` (default) | none (frozen) | 30 / 35 / 25 / 10 / 0 | `dce51df451e15491ee075618bfe0c09c9268f8f8343686ce9102477f85d6bc97` |
| — | `m3b-v2` | none | 30 / 35 / 25 / 10 / 0 | `48dda602f933aef3e06e57d53dcb87d5637655aa21fa419e08559d380fb8da8c` (unchanged) |
| B | `m3b-v2-policy-b` | both | 30 / 35 / 25 / 10 / 0 | `757b522d05c24bee2e099b3e9f4a46b68ef8934e4dbf9d304c6866a4f9b660de` |
| C | `m3b-v2-policy-c` | both | 35 / 25 / 30 / 10 / 0 | `3c3cb991ff1309e9caaa44ad3438ccd8a69276523c1af005b9621daaa9e718a7` |
| D (Step 3C freeze candidate; registered in M6-C) | `m3b-v2-policy-d` | `entropy-chi-square-transition-v1` only | 30 / 35 / 25 / 10 / 0 | `77cb2e13bbc8c45924dfe04e321bb39bd79c30d71e97ce384aab9cac141e48a9` |

- **Common settings:** all five use a 10 s window and thresholds 40 / 75.
- **Step 3C:** policy D is recommended as the FYP 1 freeze candidate ([DETECTION_VALIDATION_STEP3C.md](DETECTION_VALIDATION_STEP3C.md)). It is **not** the default.
- **M6-C:** policy D is registered in the application (`DETECTION_POLICIES["D"]` in `ciphersentry/engine.py`) and in the evaluation harness (`m3b-v2-policy-d`). It is a named, explicitly selectable, experimental, alert-only policy, and it cannot authorize any process action in any mode ([ADAPTIVE_CONTAINMENT.md](ADAPTIVE_CONTAINMENT.md#detection-policies-m6-c)). No new rule version was added.
- **Status of B and C:** development candidates, not frozen and not defaults.
- **Policy C weights:** project-defined, not published research weights. With them, frequency, operations and spread alone can reach High (35 + 30 + 10 = 75) without any entropy evidence. A test demonstrates this on a benign bulk text rewrite.

## Versions

| Version | Status | Meaning |
| --- | --- | --- |
| `m3-v1` | Frozen | The rules evaluated in the [Milestone 3 pilot](EVALUATION_HARNESS.md#windows-pilot-18-november-2026). The default everywhere. Its behaviour must never change. |
| `m3b-v2` | Experimental | Identical to `m3-v1` except for the rules named in `experimental_rules`. Each rule is opt-in by name. |

The versions are defined in `ciphersentry/engine.py` (`RULE_VERSIONS`, `EXPERIMENTAL_RULES`). `RiskConfig` carries two fields:
- `rules_version`: default `"m3-v1"`;
- `experimental_rules`: default empty; only allowed with `m3b-v2`, and only names registered in `EXPERIMENTAL_RULES`.

Unknown versions, unregistered rules, duplicates, and rules under `m3-v1` are refused.

## Backward compatibility guarantees

- **Canonical serialization.** For `m3-v1`, `RiskConfig.to_dict()` is exactly the Milestone 3 dictionary, with no added keys. Settings files, stored assessments and evidence exports written with `m3-v1` are therefore unchanged.
- **M3 fingerprint.** The M3 policy SHA-256 is still `dce51df451e15491ee075618bfe0c09c9268f8f8343686ce9102477f85d6bc97`. It is pinned by a test against the committed pilot manifest.
- **Migration.** A configuration without rule fields (every existing `settings.json`, export or manifest) loads as `m3-v1`.
- **Fail closed.** A settings file naming an unknown rule version is not loaded. The app uses the `m3-v1` alert-only defaults and records a `settings_migration` warning.
- **No silent version change.** The GUI policy form has no rule controls. A weight or threshold change keeps the current rule version; only an explicit `rules_version` changes it.
- **Exact M3 reproduction.** A test replays all 1,278 observed events from the 32 committed pilot runs through the engine. Every recorded level and score is reproduced under `m3-v1`, and under `m3b-v2` with no rules enabled.
- **Older code** does not understand `m3b-v2` settings. It would reject them and fall back to its defaults, which are `m3-v1`.

## How a rule is added, enabled and disabled

1. Register the rule name and a one-line description in `EXPERIMENTAL_RULES`.
2. Implement it in the engine behind `config.uses_rule("<name>")`. With the rule off, the code path must be exactly the `m3-v1` path.
3. Add tests:
   - the rule changes the intended evidence when on;
   - nothing changes when it is off;
   - the M3 replay test still passes under `m3-v1`.
4. Enable it with `{"rules_version": "m3b-v2", "experimental_rules": ["<name>"]}` in the risk configuration: in an app settings file, an ablation `--config` file, or an evaluation policy entry. Remove the name to disable it.

Each combination of enabled rules has its own policy fingerprint, so results from different rule sets cannot be mixed unnoticed.

## How versions are compared

- **Live evaluation:** `python -m scripts.evaluate --output <new-dir> --policy m3b-v2`.
  - The default is `--policy m3-v1`, which runs exactly as in Milestone 3, using the app's built-in defaults.
  - Other policies are applied through the app's own settings file, in alert-only mode.
  - The harness refuses to run if the live policy differs from the selected one.
  - Output format 2 records `policy_version` in the manifest, every run record, the summary and the CSV. Format 1 records (the M3 pilot) have no policy version and used `m3-v1`.
- **Paired replay (preferred for comparisons):**
  - Record runs once with `--export-evidence`.
  - Replay the same evidence through each policy with `python -m scripts.ablation --config <policy.json>`.
  - Identical observations then differ only in the rules, so timing variation between live runs cannot affect the comparison.
- **Policy status:** `m3b-v2` is `experimental` in the harness's policy registry (`scripts/eval_workloads.py`), and manifests record that status. Its results are development evidence until the rules are frozen and evaluated on new held-out workloads, as planned for M3B.
