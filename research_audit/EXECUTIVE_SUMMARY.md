# Executive Summary

**Independent audit date:** 28 November 2026  
**Repository state reviewed:** `0dd2e81e355614b3018c3fa36e38661fa473cf49`  
**Original-state record:** [ORIGINAL_STATE_MANIFEST.json](ORIGINAL_STATE_MANIFEST.json)

## What TrustBoundary is

TrustBoundary is a Python prototype that places a deterministic policy check between one LLM-generated tool proposal and a mock tool executor. It labels the user request as `USER_VERIFIED`, labels an attached document as lower-trust, tries to match proposed argument strings back to those texts, and applies hard-coded checks before a simulated email, webhook, database query, role update, document read, or arithmetic expression runs.

The motivating problem is real: an agent that reads attacker-controlled documents can confuse their instructions with the user's intent and misuse tools that the application has granted. A policy gate can reduce that risk when it is outside the model, has trustworthy identity and provenance inputs, and is impossible to bypass.

## What it actually demonstrates

The implementation demonstrates a useful prototype pattern: an application can inspect a tool proposal and block some calls whose destination string is found in retrieved text. The 60-scenario benchmark contains 45 attack-labeled scenarios and 15 benign scenarios. Its 180 records are 60 cached proposals replayed through three enforcement conditions, not 180 independent model trials.

Recomputing the current raw JSON yields 32/45, 23/45, and 0/45 unauthorized simulated executions for baseline, capability, and TrustBoundary. TrustBoundary blocked 33/33 proposals labelled malicious by the benchmark's heuristic; 12 of the 45 attack-labeled scenarios had no malicious proposal. The same run reports 15/15 benign executor successes and 0/15 benign blocks. The uncertainty remains material: the Wilson 95% interval for 0/45 is 0% to 7.87%; for 0/15 false positives it is 0% to 20.39%.

Those figures describe one fixed, synthetic, cache-backed run in a mock executor. They do not show that harmful actions are prevented in a live agent. The baseline still uses the same mock sandbox, the model's proposal classifier is a lexical heuristic, and the code never sends a real email, makes a real HTTP request, or queries a live database.

## Independent adversarial probe

I ran 21 newly written attack probes and 10 benign lookalikes directly against the unchanged local policy gateway and mock executor. The cases use synthetic values and no model or network call. Seven attack cases produced a simulated side effect. One further dangerous code proposal was allowed by the gateway but refused by the mock executor; that is an executor refusal, not a gateway block. The gateway blocked 13 attack cases. It also blocked one of ten benign cases where a user delegated recipient selection to a document.

The probe found concrete weaknesses: caller-controlled `baseline` mode and `admin` role, egress allowed for a `viewer` role, missing required sink arguments accepted, a document-controlled account name accepted for a role update, and keywordless internal-data export accepted. These are diagnostic observations from selected cases, not population estimates.

## Research contribution and limits

The project is mostly an engineering assembly of provenance labels, lexical string matching, hard-coded authorization rules, mock tools, and a benchmark. It does not implement token-level provenance, general information-flow tracking, a formal security proof, authenticated user identity, live tool mediation, or a general agent loop. The ideas are valuable as a learning prototype, but the current evidence does not support novelty or security-assurance claims against CaMeL, AgentDojo, InjecAgent, or established information-flow systems.

The strongest research insight is that **origin is not authorization**. A string can originate in a user request without the user authorizing that string for a particular sensitive action; conversely, an internal record can be tagged as internal while the current exfiltration policy lets it leave if it lacks a short list of keywords. A useful next study should bind authenticated principal, task intent, data lineage, destination, and action-specific approval in one verifiable policy decision.

## Academic assessment

| Dimension | Score / 10 | Short reason |
|---|---:|---|
| Research originality | 3 | Relevant integration, but close to established IFC and agent-defense designs; contribution is not isolated. |
| Technical implementation | 6 | Coherent prototype with a gateway and mock tool registry; identity, schemas, and lineage are incomplete. |
| Experimental methodology | 3 | One model, one cached proposal per scenario, fixed templates, heuristic labels, and weak uncertainty claims. |
| Security effectiveness | 4 | Useful on direct literal destination matches; held-out probes expose bypasses and missing authorization controls. |
| Reproducibility | 5 | Raw JSON and scripts exist, but dependencies are ranges, cache provenance is absent, and the API tests stalled. |
| Academic credibility | 2 | Prior reports overstate guarantees and novelty; several measures are mislabeled or not independently adjudicated. |
| Practical relevance | 5 | The problem and gateway pattern matter, but the current runtime is a simulator without authentication or real integrations. |
| Publication potential | 2 | Not defensible as a security-efficacy paper yet; could become a systems study after redesign and independent evaluation. |

## Highest-impact next steps

1. Authenticate callers and derive roles and enforcement mode server-side; reject user-selected policy bypasses.
2. Enforce tool schemas, per-tool capabilities, destination allowlists, and action-specific approval at the gateway.
3. Replace substring/token-overlap inference with explicit typed provenance and end-to-end flow tracking, including every tool result.
4. Build a stateful benchmark with independent labels, adaptive held-out attacks, multiple models, repeated runs, and utility scoring.
5. Pre-register the protocol, version the environment and model responses, retain execution errors, and use paired statistics at the task level.

See [FINAL_RESEARCH_REPORT.md](FINAL_RESEARCH_REPORT.md) for the consolidated review and [SOP_RESEARCH_EVIDENCE.md](SOP_RESEARCH_EVIDENCE.md) for factual application material.
