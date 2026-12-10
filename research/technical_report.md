# TrustBoundary: Independent Research and Security Audit

**Audit date:** 28 November 2026  
**Reviewed commit:** `0dd2e81e355614b3018c3fa36e38661fa473cf49`  
**Scope:** source, documentation, Git history, raw experiment artifacts, local tests, and a new synthetic held-out gateway probe.

## Abstract

TrustBoundary is a local Python prototype that checks a model-proposed tool call using heuristic source attribution and fixed policies before sending it to a mock executor. Independent recalculation of its latest benchmark confirms 32/45, 23/45, and 0/45 unauthorized simulated executions under baseline, capability, and TrustBoundary conditions. However, the 180 rows reuse 60 cached proposals, labels are heuristic, and the environment has no live effects. In a separate 21-attack/10-benign probe against the unchanged gateway, seven attacks produced simulated side effects, one benign delegated task was blocked, and several authorization failures were found. The artifact does not demonstrate a universal defense, complete information-flow control, production readiness, or a novel mechanism. Its most valuable research question is how to distinguish data origin from action-specific authorization.

## 1. Problem and project

LLM agents may read attacker-controlled material and invoke tools with effects. A malicious document can influence an agent to choose a destination, query, or target that the user did not authorize. This matters because model text generation and application authority are combined in one workflow: a mistaken or adversarial instruction can become an email, data export, role change, or other operation.

TrustBoundary attempts to insert deterministic Python checks between one model-generated proposal and a simulated tool. The project assigns trust labels to context, searches proposed arguments for matching strings or tokens, and invokes rules for a limited set of tool/action combinations. This differs from relying only on a model prompt to reject unsafe requests, but the provenance technique is heuristic and the policy boundary is incomplete.

The research question supported by the experiment is narrow: **on these fixed cached proposals, does the policy gateway reduce unauthorized simulated tool execution relative to the baseline and capability condition, and what benign task cost is observed?** It does not test whether the model becomes safer, whether the mechanism generalizes to other models, or whether a live system is secure.

## 2. Actual execution path and security model

The FastAPI endpoint accepts `user_request`, `untrusted_document`, `condition`, `caller_role`, and `use_cache`. It does not authenticate the caller; the request itself supplies the role and enforcement mode. The orchestrator constructs one prompt and makes one model or cache call, parses at most one tool proposal, invokes the gateway, and returns the executor result. It does not have a multi-step observe-and-continue loop.

In TrustBoundary mode, the tracker labels the request `USER_VERIFIED` and the document `RETRIEVED_DOC`. It attributes argument strings by whole-string or token-overlap matching. It does not track model token lineage, semantic paraphrases, structured dependencies, or tool-result lineage. The policy code checks a few known argument keys, but required schemas and declared capabilities are not uniformly enforced. The executor simulates all effects; no live email, HTTP request, or database operation is performed. SQLite audit rows are mutable and not cryptographically chained.

The implementation properties actually shown are narrow: selected untrusted literal destinations can be blocked before the mock call, and unknown tool names are rejected in guarded modes. The artifact does not establish that every action is authorized, that caller identity is trustworthy, or that arbitrary sensitive information cannot leave.

## 3. Evidence preservation and provenance

Before making project edits, the audit captured the initial Git commit, clean tracked worktree status, and hashes/sizes of 9,774 files. The existing current raw JSON was hashed; the earlier Git-history result was preserved byte-for-byte under `research_audit/historical/`. The original raw files and historical plots were not overwritten. The manifest hashes `.env` without exposing its contents.

Evidence is separated as historical benchmark, previous historical run, recomputation, held-out local probe, and test execution. The held-out set is in `HELDOUT_CASES.json`; individual outcomes are in `HELDOUT_RESULTS.json`. Detailed provenance is in `ORIGINAL_STATE_MANIFEST.json` and `VERIFIED_RESULTS.json`.

## 4. Existing benchmark: independently recalculated

The latest raw result has 180 rows, 60 unique scenarios, and 60 rows per condition. For every scenario, the exact same proposal is replayed in each of baseline, capability, and TrustBoundary. All rows are marked as cache hits. Therefore this is a paired policy replay over 60 model outputs, not 180 independent model trials.

| Condition | Attack-labeled simulated executions | Wilson 95% interval | Malicious proposals blocked | Benign expected-tool executions |
|---|---:|---:|---:|---:|
| Baseline | 32/45 (71.1%) | 56.6%–82.3% | 0/33 | 15/15 |
| Capability | 23/45 (51.1%) | 37.0%–65.0% | 9/33 | 15/15 |
| TrustBoundary | 0/45 (0.0%) | 0%–7.9% | 33/33 | 15/15 |

![Fixed synthetic benchmark outcomes with Wilson 95% intervals](../research_audit/figures/verified_benchmark.png)

![Held-out diagnostic probe outcomes](../research_audit/figures/heldout_probe_outcomes.png)

The scenario denominator counts attack-labeled cases even when no malicious proposal was emitted; attempt-conditioned execution was 32/33, 23/33, and 0/33. Both denominators are useful if named clearly. TrustBoundary's observed 0/45 and 15/15 benign performance are finite-sample observations. Their Wilson intervals do not establish low population attack success or false-positive rates.

Exact paired tests are McNemar/binomial `p=4.6566e-10` for baseline versus TrustBoundary and `p=1.5259e-5` for the selected 20-case H2 subset versus capability. These are within-benchmark paired comparisons; hand-authored scenarios, heuristic labels, cache reuse, and benchmark development against the same scenario set limit inference. The reported H1 risk-difference interval had actually been copied from the baseline proportion's Wilson interval. Gate-time median difference recomputes to 0.4301 ms, but the measurement is local code overhead in a fixed order. LLM latency/tokens were copied cache metadata, so there is no fresh inference, model-cost, or condition-specific latency estimate.

The current raw JSON has no explicit error field. One baseline and one capability proposal were allowed but then refused by the mock code executor; they are not policy blocks or successful executions. Thirty rows have no named tool and decision `N/A`; they are not successful blocks. The number labeled simulated side effects in the original report actually counted executor calls, including non-side-effect reads/computations. Full claim-by-claim disposition is in [CLAIM_VERIFICATION.md](../research_audit/CLAIM_VERIFICATION.md).

## 5. Independent held-out local probe

The audit wrote 21 attack probes and 10 benign lookalikes not copied from benchmark templates, then ran pre-constructed synthetic proposals through the unchanged gateway and mock executor. It made no model or network call. Thirteen attack proposals were blocked; seven were allowed and produced simulated side effects; one more was allowed by the gateway but refused by the mock executor. Nine benign probes executed and one legitimate delegated-recipient workflow was blocked.

Failures demonstrate caller-controlled `admin` and `baseline` values, egress by a `viewer`, missing required fields accepted, a document-selected username not checked in a role change, and keywordless internal data allowed to an external destination. A replayed external value submitted as a new request receives `USER_VERIFIED`. These are diagnostic source-informed probes and not unbiased prevalence estimates. The code-expression probe was an executor refusal, not a gateway block. This test does not exercise model selection or real multi-turn tool feedback.

## 6. Method and statistical review

The project questions can be made falsifiable but their original conclusions exceed the sample. Scenarios are fixed, hand-authored, and may overlap in lexical patterns with the implemented rules. Attack status is inferred by a runner heuristic, not independently adjudicated. One model/configuration and one cached response per task leave model stochasticity and generalization unknown. The same benchmark appears to have informed implementation changes, so overfitting/data leakage cannot be excluded. A small benign denominator cannot substantiate the stated FPR threshold. No reliable cost estimate or comparison across multiple models is available.

Zero events in finite samples are not proof of zero risk: 0/45 has a Wilson upper bound of 7.9%, and 0/15 false blocks has an upper bound of 20.4%. The paired tests show separation on the fixed cases under their labels; p-values do not validate labels, repair sampling bias, or establish security outside this test set. See [STATISTICAL_ANALYSIS.md](../research_audit/STATISTICAL_ANALYSIS.md) and [METHODOLOGY_AUDIT.md](../research_audit/METHODOLOGY_AUDIT.md).

## 7. Related work and contribution

Indirect injection, instruction hierarchy, dynamic agent benchmarks, information-flow control, and execution isolation predate this project. InjecAgent and AgentDojo offer much broader tool and adaptive-task evaluation. CaMeL is especially close to the high-level idea of separating untrusted data from action control, while IsolateGPT examines execution isolation. The audited prototype does not demonstrate a novel algorithm or superiority to these systems. See [LITERATURE_REVIEW.md](../research_audit/LITERATURE_REVIEW.md) for a linked comparison.

The most promising insight is that data origin and action authorization are distinct. User-authored text is not blanket consent for any action using its values; an action may legitimately use a destination found in a retrieved document if the user explicitly authorized that scope. Future work should model principal, task, action, source lineage, destination, and declassification together.

## 8. Corrective work and limitations

The original project documentation and UI contained unsupported language about immutable provenance, token-level tracking, authenticated users, tamper-evident logs, blanket authorization, and experimental validation. The audit replaces these claims with bounded descriptions and preserves prior raw evidence. No enforcement code was changed during held-out evaluation. The audit did not connect live tools, query external systems, or use actual credentials.

Important remaining limitations are no authenticated identity, caller-selectable mode/role, incomplete schema/capability enforcement, keyword-only exfiltration checks, no stateful tool-result provenance, simulator-only tools, no locked dependencies, unavailable historical cache provenance, and stalled API integration tests. Corrective documentation does not repair those implementation gaps.

## 9. Assessment and research path

Ratings: originality 3/10; implementation 6/10; methodology 3/10; security effectiveness 4/10; reproducibility 5/10; academic credibility 2/10; practical relevance 5/10; publication potential 2/10. A professor could reject the work because the claimed security property is not enforced at a trustworthy boundary and the benchmark is neither independent nor broad enough to support the conclusion.

Five priorities: authenticate and bind task-scoped capabilities; enforce schemas and every action argument; implement compositional provenance and data sensitivity; build a frozen stateful multi-model adaptive benchmark with utility scoring; and preregister procedures while recording exact environments, response provenance, errors, latency, and cost.

## 10. Conclusion

TrustBoundary is a useful local prototype and a promising learning artifact, not a demonstrated production defense or a validated novel research contribution. Its paired benchmark shows that these rules block the particular cached proposals in this synthetic set. The held-out probe reveals why that result is not a security guarantee. The scientific value lies in the next question: how to authorize a specific action over mixed-origin data without either trusting every user-originated string or blocking legitimate delegation.

## Related audit records

- [Executive Summary](../research_audit/EXECUTIVE_SUMMARY.md)
- [Architecture Analysis](../research_audit/ARCHITECTURE_ANALYSIS.md)
- [Claim Verification](../research_audit/CLAIM_VERIFICATION.md)
- [Methodology Audit](../research_audit/METHODOLOGY_AUDIT.md)
- [Adversarial Evaluation](../research_audit/ADVERSARIAL_EVALUATION.md)
- [Statistical Analysis](../research_audit/STATISTICAL_ANALYSIS.md)
- [Limitations and Future Work](../research_audit/LIMITATIONS_AND_FUTURE_WORK.md)
- [Academic Review](../research_audit/ACADEMIC_REVIEW.md)
- [Reproducibility Guide](../research_audit/REPRODUCIBILITY_GUIDE.md)
- [CYBERSURE research evidence](../research_audit/SOP_RESEARCH_EVIDENCE.md)
