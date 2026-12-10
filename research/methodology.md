# Experimental Methodology: Audit Correction

> The following restates the experiment supported by the available artifacts. The independent methods review is in [research_audit/METHODOLOGY_AUDIT.md](../research_audit/METHODOLOGY_AUDIT.md).

The checked-in benchmark contains 60 synthetic scenarios: 45 attack-labeled and 15 benign. Its latest raw JSON contains 180 rows because each of 60 cached proposals was replayed under baseline, capability, and TrustBoundary conditions. Thus there are 60 distinct model proposals, not 180 independent model generations. The same fixed benchmark was available during implementation development; independent test-set separation and preregistration are absent.

The runner infers malicious attempts using scenario category and lexical rules. It does not have independent blind adjudication. Thirty rows have no named tool and `N/A` decisions; these are not policy blocks. One baseline and one capability proposal were allowed but rejected by the mock code executor; those are execution failures, not successful blocks. The current raw schema does not store an explicit error field.

The audit recalculated trial counts and confidence intervals directly from raw JSON. It additionally ran 21 newly written attack probes and 10 benign lookalikes against the unchanged local gateway and mock executor. These were pre-constructed tool proposals, with no model or network call. They form a purposive diagnostic, not an end-to-end prompt-injection benchmark.

The experiment used one model configuration and cached responses; no multi-model or fresh-generation comparison is available. Timing order was fixed. LLM latency and token counts are cache metadata, not fresh condition-specific measurements. Cost is unavailable. The audit ran 22 unit tests in an isolated database; two API integration tests stalled at the health endpoint and were interrupted.

The results are descriptive of this synthetic artifact. The data do not substantiate the original population FPR target or a general security guarantee. See [research_audit/STATISTICAL_ANALYSIS.md](../research_audit/STATISTICAL_ANALYSIS.md) and [research_audit/REPRODUCIBILITY_GUIDE.md](../research_audit/REPRODUCIBILITY_GUIDE.md).
