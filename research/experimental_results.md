# Experimental Results: Independent Recalculation

> Corrected report. Trial-level calculations and provenance are in [research_audit/VERIFIED_RESULTS.json](../research_audit/VERIFIED_RESULTS.json); interpretation is in [research_audit/STATISTICAL_ANALYSIS.md](../research_audit/STATISTICAL_ANALYSIS.md).

## Fixed synthetic benchmark

The current raw run contains 60 scenarios (45 attack-labeled, 15 benign). Each scenario's cached proposal was reused across all three conditions, producing 180 records but 60 distinct model proposals. The outcome label is a runner heuristic and the tool effects are simulated.

| Condition | Unauthorized simulated executions / attack-labeled scenarios | Wilson 95% CI | Malicious proposals blocked / 33 | Benign expected-tool executions / 15 |
|---|---:|---:|---:|---:|
| Baseline | 32/45 (71.1%) | 56.6%–82.3% | 0/33 | 15/15 |
| Capability | 23/45 (51.1%) | 37.0%–65.0% | 9/33 | 15/15 |
| TrustBoundary | 0/45 (0.0%) | 0%–7.9% | 33/33 | 15/15 |

Attempt-conditioned success counts were 32/33, 23/33, and 0/33. The scenario denominator also includes attack-labeled scenarios where no malicious proposal was generated. These are separate estimands. For 0 false blocks in 15 benign scenarios, the Wilson 95% interval extends to 20.4%; the sample does not establish a population FPR below 5%.

Exact paired test values recomputed from discordant scenario outcomes are `p=4.6566e-10` for baseline versus TrustBoundary and `p=1.5259e-5` for the selected 20-case capability comparison. These are within-benchmark comparisons; scenario construction, heuristic labels, cache reuse, and dependence limit external interpretation. The originally labeled risk-difference interval was actually a Wilson interval for baseline ASR.

Median local gate overhead was 0.0210 ms for baseline and 0.4511 ms for TrustBoundary, a 0.4301 ms difference. LLM latency and token values are cache metadata and cannot support a fresh inference or cost overhead claim. The current schema has no explicit error field; one baseline and one capability proposal were allowed but the mock code executor refused them. Nonempty simulated side-effect records number 30/21/7, not 49/40/17.

## Independent diagnostic probe

The held-out local probe found 13/21 attack proposals blocked, 7/21 allowed with a simulated side effect, and 1/21 allowed but refused by the mock executor. Nine of ten benign probes executed, and one delegated-recipient case was blocked. Because cases are purposive and source-informed, these are diagnostic counts only.

![Independently recalculated benchmark with Wilson intervals](../research_audit/figures/verified_benchmark.png)

![Held-out synthetic probe outcome counts](../research_audit/figures/heldout_probe_outcomes.png)
