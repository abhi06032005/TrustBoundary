# Contribution and Novelty Assessment

## What is established already

Capabilities, reference monitors, information-flow labels, provenance tracking, confused-deputy analysis, and formal runtime properties predate this project. CaMeL already combines per-value metadata, extracted control/data flow, and capability-based tool policies for prompt-injection defense. AgentDojo and InjecAgent already establish stateful and attack-oriented evaluation of tool-using agents. This work does not claim to be first, does not supersede those systems, and has not run a head-to-head comparison with them.

## Defensible contribution

The research artifact contributes:

1. A compact local implementation that issues explicit task-bound grants from trusted code instead of inferring permissions from caller role or model text.
2. A separation of authenticated identity, task/action/resource authorization, source integrity, confidentiality flow, and explicit recipient delegation.
3. A stateful synthetic execution loop with server-owned references for document fields and tool results.
4. A finite TLA+ model whose identity, scope, revocation, schema, and flow invariants each find a targeted weakened-policy counterexample; an authorized delegated action is reachable under stated fairness.
5. A code-to-model mapping, property/state-machine tests, a finite reference oracle, and test-only Python policy mutants.
6. A frozen small deterministic ablation showing that, in the authored examples, task scope blocks out-of-task actions and a flow rule blocks a confidential egress that task scope alone permits, while an explicitly authorized public delegated send remains usable.

## Narrow claim

The contribution is a scoped educational systems implementation and comparative assurance exercise. Its intellectually useful observation is that untrusted provenance need not imply “never use this value”: authority may permit a specific operation with an untrusted public value while a separate flow rule still rejects a confidential value. This is a testable policy distinction, but it is not new in the broader literature and the empirical evidence here is too small for general claims.

## What would be needed for a stronger research claim

A future study would need an independently reviewed and larger frozen task suite, an external stateful benchmark such as AgentDojo, fresh model outputs from multiple models or at least repeated controlled runs, a production-grade identity and revocation service, a stronger provenance semantics, and a formal refinement argument or systematic implementation/model trace comparison. Comparisons to CaMeL would require a common task/policy mapping and equivalent model access, not a comparison of published percentages.
