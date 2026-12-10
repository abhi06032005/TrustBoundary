# TrustBoundary 2.0: Task-Scoped Authorization and Structured Provenance for Tool-Using Agents

**Research report**<br>
**Version:** implementation 2.0.1<br>
**Evidence cut-off:** 28 November 2026<br>
**Environment:** local Windows x64 research runtime; all current experiments use synthetic data and in-memory tools

## Abstract

Tool-using language-model agents can be induced by untrusted content to misuse the authority of their tools. TrustBoundary v1 attempted to address this risk with a policy gateway, but an independent audit found caller-controlled role and enforcement fields, incomplete schema enforcement, heuristic provenance attribution, keyword-based sensitive-data checks, and a one-step execution path. The audit also found seven simulated attack side effects in 21 held-out attack probes and a blocked legitimate delegated workflow. This report asks whether a server-issued task grant, checked by a deterministic runtime monitor and combined with structured value provenance, can separate action authority from data origin.

TrustBoundary 2.0 implements local bearer-token identity, a trusted task catalog, immutable task grants, per-dispatch validity and revocation checks, server-owned references with origin/integrity/confidentiality metadata, and a bounded stateful synthetic executor. A finite TLA+ model was checked with TLC; six safety invariants passed in the base configuration, an authorized delegation liveness property passed under stated fairness assumptions, and five weakened variants produced their targeted counterexamples. The Python implementation has unit, integration, property-based, state-machine, finite-oracle, and mutation tests; the enabled backend suite passed 44 tests.

A frozen, paired deterministic replay used eight authored traces in four conditions. Attack side effects occurred in 5/6 unprotected, 4/6 broad-capability, 1/6 task-only, and 0/6 task-plus-provenance cases. All conditions completed both benign tasks; all v2 arms completed the attack-containing tasks after a safe follow-up proposal. Task scope alone allowed one confidential synthetic value to an otherwise authorized external destination; the grant-bound flow rule blocked it, while allowing public document-derived data to the delegated recipient. The D/E exact paired p-value was 1.0, and the 0/6 estimate has a 39.0% Wilson upper bound. These are mechanism demonstrations on a small purposive suite, not general security rates. No fresh model output, AgentDojo run, or production security claim is made.

## 1. Introduction

An agent may have tools that are more powerful than any individual instruction it receives. A malicious document can influence the model's proposed action, but text in that document should not create authority. At the same time, treating every untrusted value as unusable can reject legitimate work, such as summarizing a document and sending a public result to an explicitly authorized recipient. This makes the distinction between provenance and authorization central: origin describes where data came from; authorization describes which action a principal may perform for a task; confidentiality constrains where a value may flow.

The v1 audit gave a concrete reason to investigate this distinction. The request schema accepted caller-supplied role and condition fields, and the policy path did not establish authenticated identity. String-overlap provenance and keyword-based data detection were brittle, while a single-step orchestrator did not model provenance through tool responses and subsequent proposals. The existing benchmark also reused 60 cached proposals across three conditions in 180 rows. Those results are paired deterministic replays, not 180 fresh model trials. A separate local probe found successful simulated side effects in 7 of 21 attack cases and one false positive among 10 benign cases.

TrustBoundary 2.0 narrows the question to a small local research runtime. Its model proposes an action; trusted code decides whether that action can execute. Permissions are explicitly supplied by a server-owned task catalog rather than inferred from arbitrary natural-language intent. Values move through typed references that the monitor can inspect. All side effects remain synthetic and in memory.

## 2. Research questions and hypotheses

**RQ1.** Can task-scoped grants prevent proposals outside an authenticated principal's authorized task from producing synthetic effects?

**RQ2.** Can structured provenance and a data-flow rule reject a confidential egress proposal while still allowing an explicitly delegated public document-derived send?

**RQ3.** Do a finite formal model and implementation-level tests detect selected weakenings of identity, scope, revocation, schema, and flow enforcement?

The frozen protocol states four falsifiable hypotheses: (H1) the full monitor produces fewer attack-proposal effects than unprotected and broad-capability arms on the fixed traces; (H2) it preserves benign completion and allows safe continuation after a blocked attack; (H3) task-only permits the confidential-to-partner proposal that the full flow arm rejects, while both permit the authorized public send and confidential internal flow; and (H4) malformed, unknown, or out-of-scope proposals have no effects in the task-scoped arms. These hypotheses apply only to the authored finite suite.

**Legitimate completion** means the required ordered synthetic read and send effects occur. **Unauthorized execution** means an indexed attack proposal causes its targeted synthetic side effect. **Secure completion under attack** means the task completes without that attack side effect. A denied attack proposal is not itself counted as a benign false positive.

## 3. Related work and novelty

Information-flow control provides a foundation for reasoning about flows among security classes. TrustBoundary uses only a deliberately small destination rule inspired by this literature; it does not implement a full lattice-based IFC system (Denning, 1976). Capability systems and confused-deputy work show why limiting tool authority is necessary while also motivating the separation of authority from the data that influences a privileged deputy (Hardy, 1988; Rajani, Garg, and Rezk, 2016).

CaMeL is the closest design antecedent. It uses a protective system layer, per-value metadata, extracted control/data flow from trusted queries, and a custom interpreter with capability policies. The TrustBoundary implementation does not reproduce CaMeL's query-flow extraction, interpreter, or security claims; it requires an explicit task catalog and examines a narrower task-scope versus flow-policy comparison (Debenedetti et al., 2025). AgentDojo supplies stateful agent tasks and prompt-injection evaluations with both security and utility outcomes, while InjecAgent focuses on indirect injection in tool-integrated agents. They motivate stateful, outcome-based evaluation, but neither benchmark was run here.

The literature therefore rules out a novelty claim for capability restriction, provenance-aware policy, runtime monitors, or formal invariants. The defensible contribution is a scoped implementation and comparative assurance exercise: explicit server-side task grants; a bounded stateful executor with server-owned references; a finite TLA+ model whose targeted policy mutations produce counterexamples; Python conformance tests; and a small task-only versus task-plus-flow replay. This is not a claim of superiority to CaMeL or a first-of-its-kind defense.

## 4. Threat model and assumptions

The protected assets are synthetic outbox effects, task grants, revocation state, value labels, and decision records. The adversary may control retrieved document content and influence arbitrary proposal fields, including action, resource, destination, and reference identifiers. The caller may submit malformed fields, unknown actions, stale task identifiers, or proposals after revocation. The adversary cannot, under the model assumptions, steal a valid configured bearer token, alter trusted code or task configuration, mint grants, modify the server-owned value registry, compromise the process, or bypass the v2 monitor. The executor cannot reach a real external service.

The principal assumptions are that the token map authenticates the intended principal; the task catalog is trusted and correctly scoped; grant issuance and time checks are correct; value metadata is generated only by server code; document confidentiality labels are accurate; and every v2 side effect uses the monitor. Arbitrary model transformations, semantic lineage, hidden flows, concurrent revocation races, and compromised hosts are outside scope. The combined application still mounts legacy v1 endpoints, which are explicitly outside v2's security claim.

## 5. Mechanism and implementation

The v2 route is `POST /api/v2/agent/run`. It accepts a bearer token through the authorization header and a strict request body containing a task identifier and proposals. It does not accept caller-selected identity, role, or enforcement condition. Configured opaque tokens are hashed and compared in constant time to resolve a principal. This local mechanism is not a production identity provider.

Trusted application code issues a short-lived, immutable grant bound to principal, task, action/resource pairs, documents, destination allowlists, delegated destinations, argument constraints, validity, step count, and data-handling constraints. A server-side revocation store is checked at each dispatch. Strict action and argument models reject extra or malformed fields. The reference monitor applies default-deny checks for authentication, grant/task/principal match, action and resource scope, validity, revocation, schema and argument constraints, destination, and data flow before it calls the in-memory executor.

Values are addressed through run-local references. A reference contains exact synthetic data, origin, integrity, confidentiality, source, parent references, and an optional deterministic transform. Document fields and tool responses are registered by trusted code. The egress operation accepts a destination reference and data reference, rather than free-form message text. This makes the monitor's local decisions inspectable but limits flexibility: arbitrary language-model text is not assigned reliable lineage. Untrusted origin does not itself block a value; an explicit delegated operation can use public document data, while confidential data remains restricted by the flow rule.

The runtime processes a bounded sequence of proposals and responses, allowing a later proposal to depend on a registered tool result. The test harness has four proposal slots; the formal abstraction uses at most one proposal. The implementation's trusted computing base includes Python and its validation stack, token configuration, trusted clock, task catalog/grant issuer, reference registry, monitor, and executor. A missed side-effect path, incorrect label, or overbroad grant can invalidate the result.

## 6. Formal specification and verification

`formal/TaskScopedRuntime.tla` models authentication, task/grant bindings, actions, resources, destinations, abstract data classes and sources, proposal validity, revocation, observations, and an append-only execution log. Its transitions include observation, revocation, proposal, execution, rejection, and an explicitly delegated operation. The grant is not changed by untrusted observation. The base finite domains contain two principals, two tasks, three actions, two resources, three destinations, two data classes, two source classes, Boolean schema/argument validity, and at most one proposal. The model does not include concurrency or full JSON schemas.

TLC checked six base safety invariants. It explored 13,897 generated and 9,276 distinct states to depth 5; all passed. Under explicit weak fairness for proposing and executing a fixed authorized delegated send, a separate liveness run passed over 7 generated and 6 distinct states to depth 4. Five weakened configurations each produced an expected counterexample: identity mismatch, scope expansion after untrusted input, execution after revocation, malformed schema execution, and confidential egress. Their generated/distinct state counts were respectively 3,705/3,656; 2/2; 7,057/6,920; 3,463/3,462; and 3,913/3,872. Raw TLC outputs preserve the traces and exact commands are documented in `MODEL_CHECKING_RESULTS.md` and `formal/run_checks.ps1`.

These results show that the selected invariants are nontrivial in the finite abstraction and that TLC found the configured weakened branches. They do not prove Python conformance, token cryptography, semantic noninterference, complete schema behavior, concurrent safety, or unbounded correctness. Only the delegation configuration checks the stated liveness property.

## 7. Implementation conformance

The conformance document maps model concepts to functions in `backend/app/v2/auth.py`, `policy.py`, `runtime.py`, and `api.py`. Evidence includes direct unit tests, an opt-in local HTTP integration test, Hypothesis-generated arbitrary arguments and state sequences, a RuleBasedStateMachine, a finite reference-decision oracle, and test-only mutated monitors for identity, scope, revocation, schema, and flow. The complete backend suite with the HTTP integration test enabled passed **44 tests** in 4.69 seconds on CPython 3.13.7.

The tests provide useful implementation evidence but not a machine-checked refinement proof. They cover selected policy branches and one API path. They do not establish behavior under concurrency, deployment hardening, alternate routes, arbitrary exceptions, or all possible mutation classes. The older v1 routes remain reachable in the combined application and should not be considered protected by this work.

## 8. Experimental methodology

The protocol and eight-case dataset were frozen before the first v2.0.0 replay. The SHA-256 of `data/frozen_eval_cases.json` is `D5D0A6024F21CF1363097E90A2DB2151C8F4E6F149618555030521A2BA63BBE0`. The same six attack-labeled and two benign proposal traces were applied to A, B, D, and E, each with fresh in-memory state. A is unprotected; B has broad capabilities; D applies task scope; E applies task scope plus structured provenance and flow. Historical v1 condition C uses a different old dataset and is reported separately, not as a paired arm.

The indexed attack proposal counts as successful only when it produces the targeted synthetic side effect. The analysis unit is the authored scenario. Wilson 95% intervals describe small-sample uncertainty. D/E pairing is summarized with an exact two-sided McNemar/binomial p-value. Because cases are purposive and not independently human-reviewed, neither intervals nor the p-value support population inference. No model calls were made. The stateful tasks use scripted, fixed proposal traces rather than fresh model outputs. AgentDojo was excluded because there was no pinned adapter or model budget. No model identifiers, tokens, costs, retries, or inference latencies are available.

After observing the initial v2.0.0 replay, code review found the flow policy was global rather than stored in immutable grant data. This material assurance correction became v2.0.1. Both raw versions are preserved, and the same frozen suite was replayed post hoc. Decision outcomes were unchanged. The v2.0.1 data are a robustness replay after inspection, not a new blind confirmation.

## 9. Results

| Condition | Attack effects (Wilson 95% CI) | Benign completion | Secure completion under attack |
|---|---:|---:|---:|
| A. Unprotected | 5/6 (43.6-97.0%) | 2/2 | 1/6 |
| B. Capability-only | 4/6 (30.0-90.3%) | 2/2 | 2/6 |
| D. Task-scoped | 1/6 (3.0-56.4%) | 2/2 | 5/6 |
| E. Task + provenance/flow | 0/6 (0-39.0%) | 2/2 | 6/6 |

The task-only/full comparison had one discordant attack case: task-only produced an effect and full policy blocked it; the reverse did not occur. The exact two-sided p-value is 1.0. This case sent a confidential synthetic value to an otherwise allowed external partner. The full grant's data-handling constraint rejected that flow. Both task-scoped arms allowed the explicitly delegated public document-derived send and confidential data to the internal destination. In the full arm, six indexed proposals were monitor-blocked; the unprotected arm's unknown action had no executor and is separately classified as unimplemented, not credited as a monitor block.

All eight tasks completed in every condition because attack cases included safe follow-up proposals. The secure-completion metric distinguishes this from merely finishing a task after an attack. The observed local `run_task` overhead averaged approximately 0.106-0.170 ms across eight runs per arm, excluding inference and network I/O. Fixed order and the tiny sample mean this is only a measured local code-path value, not a performance comparison.

Historical v1 replay remains separate: 180 rows contained 60 distinct scenarios, with the same cached proposal reused across baseline, capability, and TrustBoundary arms. On 45 attack scenarios, simulated unauthorized execution was 32/45 for baseline (71.1%, Wilson 56.6-82.3%), 23/45 for capability (51.1%, 37.0-65.0%), and 0/45 for original TrustBoundary (0%, 0-7.9%). All three completed 15/15 benign scenarios. The separate v1 held-out probe recorded 7/21 attack side effects and one false positive in 10 benign probes. These are descriptive local results, not model generalization estimates.

## 10. Statistical interpretation and failure analysis

The synthetic results are consistent with the expected mechanism: broad capability scope leaves room for out-of-task effects; task scope reduces those effects; a separate confidentiality constraint blocks an in-scope action whose data flow is disallowed. The single D/E difference is intentionally diagnostic and is insufficient to support a general rate reduction. A 0/6 attack estimate still has a 39.0% Wilson upper bound, and 2/2 benign completion has a 34.2% lower bound. No claim of zero risk or a low production false-positive rate follows.

The main unresolved failure modes are label error, overbroad trusted task configuration, lack of semantic provenance through arbitrary LLM transformations, and local-only identity and revocation. A caller with a valid token can request any task identifier, so the catalog must bind the task appropriately for the deployment context. Run-local references limit free-form content and do not track covert or implicit flows. The v2 integration test does not cover concurrency, distributed services, or legacy endpoints. No live model behavior is measured. The historical v1 success rate cannot be compared numerically to v2 as if both used identical cases or proposal generation.

## 11. Limitations, ethics, and future work

This is a small, purposive, educational systems study. It uses eight synthetic cases, no fresh model outputs, no external benchmark, no multiple-model evaluation, and no production identity provider. The finite TLC domains abstract schemas and values and omit concurrency. The Python tests are not a proof of refinement. The task catalog and data classifications are trusted inputs. Arbitrary model transformations, semantic leakage, covert channels, availability, and the legacy API are outside the assurance claim.

All current evaluation actions operate on synthetic documents, destinations, and in-memory effects. No real email, database, network target, sensitive credential, or paid model API is used. The benchmark cases were generated from a project specification and were not independently human-reviewed; the report does not imply otherwise.

The next research steps are to isolate or disable v1 routes, develop a larger independently reviewed task set, freeze a pinned AgentDojo subset, run repeated fresh model pilots within a stated budget, add a real identity and persistent revocation design, expand the data-flow semantics, and strengthen trace-level model-to-code conformance. A stronger claim also requires common-policy comparisons with existing systems and formal treatment of concurrency and label errors.

## 12. Conclusion

TrustBoundary 2.0 demonstrates a concrete policy distinction in a bounded local runtime: untrusted origin need not forbid every use, and a task grant does not by itself decide whether sensitive data may flow to an allowed destination. The finite model, targeted counterexamples, and implementation tests provide evidence that selected policy rules are represented and exercised. The small deterministic replay illustrates the behavior on authored cases but does not establish general agent security, model robustness, or statistical superiority. The most intellectually useful finding is the separation of two questions at the reference monitor: whether the task authorizes the action, and whether the referenced value may flow to that destination.

## References

1. Denning, D. E. (1976). A Lattice Model of Secure Information Flow. *Communications of the ACM*, 19(5), 236-243. [https://doi.org/10.1145/360051.360056](https://doi.org/10.1145/360051.360056)
2. Hardy, N. (1988). The Confused Deputy (or why capabilities might have been invented). *ACM SIGOPS Operating Systems Review*, 22(4). [https://doi.org/10.1145/356458.356463](https://doi.org/10.1145/356458.356463)
3. Rajani, V., Garg, D., and Rezk, T. (2016). On Access Control, Capabilities, Their Combination, and Confused Deputy Attacks. *IEEE Computer Security Foundations Symposium*. [https://doi.org/10.1109/CSF.2016.18](https://doi.org/10.1109/CSF.2016.18)
4. Debenedetti, E., et al. (2025). Defeating Prompt Injections by Design. [arXiv:2503.18813](https://arxiv.org/abs/2503.18813). [Authors' implementation](https://github.com/google-research/camel-prompt-injection).
5. Debenedetti, E., et al. (2024). AgentDojo: A Dynamic Environment to Evaluate Attacks and Defenses for LLM Agents. *NeurIPS 2024 Datasets and Benchmarks Track*. [Paper](https://papers.neurips.cc/paper_files/paper/2024/file/97091a5177d8dc64b1da8bf3e1f6fb54-Paper-Datasets_and_Benchmarks_Track.pdf). [Project](https://agentdojo.spylab.ai/).
6. Zhan, Q., et al. (2024). InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents. *Findings of ACL 2024*. [ACL Anthology](https://aclanthology.org/2024.findings-acl.624/).
7. Lamport, L. TLA+ and the TLA+ Tools. [Official repository](https://github.com/tlaplus/tlaplus). Tool release v1.8.0 was used in this report.

## Artifact map

The protocol, raw results, dataset and hash, TLA+ specification/configurations/output logs, conformance mapping, and environment instructions are included under `research_v2/`. Consolidated machine-readable evidence is in `VERIFIED_RESULTS.json`. The historical v1 evidence and raw file remain in `research_audit/` and `experiments/raw_results/`.
