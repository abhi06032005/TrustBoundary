# TLC Model-Checking Results

## Toolchain and command

Executed on 28 November 2026 with Microsoft OpenJDK `21.0.13.1+2-LTS` and TLA+ Tools release tag `v1.8.0` (TLC banner `2026.11.28.004411`, revision `40a7882`). The JDK archive SHA-256 matched Microsoft's official sidecar. The TLC jar SHA-256 is recorded in `formal/TOOLCHAIN.json` because the upstream release asset may be replaced.

From repository root, run:

```powershell
.\research_v2\formal\run_checks.ps1
```

The script runs the exact command form:

```text
java -Xmx512m -XX:+UseParallelGC -cp <tla2tools-v1.8.0.jar> tlc2.TLC -deadlock -config <name>.cfg -metadir <unique-state-dir> TaskScopedRuntime.tla
```

The script expects exit 0 for base/liveness and TLC exit 12 for each mutant invariant violation. Raw outputs and exact state counts are retained in `formal/results/TLC_*.out`; metadata state stores are excluded from source control.

## Results

| Run | Checked result | Generated / distinct states | Graph depth | TLC elapsed | Exit |
|---|---|---:|---:|---:|---:|
| Base safety | All six listed invariants passed | 13,897 / 9,276 | 5 | 1 s | 0 |
| Authorized delegation | Safety plus liveness property passed | 7 / 6 | 4 | <1 s | 0 |
| Identity mutant | `EveryExecAuthorized` violated | 3,705 / 3,656 | 3 | 1 s | 12 |
| Scope-expansion mutant | `UntrustedCannotExpandGrant` violated | 2 / 2 | 2 | <1 s | 12 |
| Revocation mutant | `RevokedGrantCannotExecute` violated | 7,057 / 6,920 | 4 | 1 s | 12 |
| Schema mutant | `UnknownOrMalformedHasNoEffect` violated | 3,463 / 3,462 | 3 | 1 s | 12 |
| Flow mutant | `ConfidentialFlowSafe` violated | 3,913 / 3,872 | 3 | 1 s | 12 |

TLC state counts vary only if the spec, domains, config, or tool build changes. The finite model found the expected counterexample for every intentional weakening. In the flow trace, the executed operation is `SEND`, value class `CONFIDENTIAL`, destination `partner.example`. In the schema trace, a `READ` executes with `schemaValid = FALSE`. The revocation trace revokes, then proposes a valid read, then executes with `revoked = TRUE`. The identity trace executes with proposal principal `bob` while authenticated and grant principal remain `alice`. The scope trace shows `attacker.example` added immediately after untrusted observation.

## Bounds and unchecked properties

This is explicit-state checking of a finite abstraction: one grant, one active task, two principals/tasks, one proposal, at most one untrusted observation, at most one revocation, and no concurrency. Proposal fields are selected from finite sets; schema validity and argument constraints are Booleans, not full JSON schemas. Confidentiality is an abstract class and destination. TLC does not prove token cryptography, the Python implementation, label correctness, semantic noninterference, covert-channel resistance, API deployment, liveness under arbitrary scheduling, or production service behavior. Only the delegation config checks the stated liveness property; the base run checks safety invariants only.

## Counterexample interpretation

The mutant traces establish that each selected property is sensitive to its corresponding enforcement branch in this finite model. They do not imply that the production runtime contains these mutations, nor do they cover every weakening, state-space size, or implementation bug. Full traces are available in the raw outputs for review.
