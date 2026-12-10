# Future Work

The audit found that provenance origin and authorization intent are different facts. The most useful next study would model action-specific authorization over mixed-origin agent data and measure both security and legitimate delegation.

## Engineering priorities

1. Authenticate the principal; derive role and capabilities server-side; remove caller-selectable policy-bypass modes.
2. Validate every tool schema and argument before dispatch. Enforce capabilities, destination rules, and explicit confirmation for sensitive actions.
3. Track typed source and sensitivity labels through structured transformations and tool results; fail closed when lineage is unknown.
4. Replace keyword-only exfiltration checks with explicit data-to-sink policies and narrowly scoped declassification.
5. Treat every tool adapter as part of a reference monitor and isolate execution at the operating-system or container boundary.
6. Protect audit evidence with per-run IDs, durable error classifications, and append-only or signed integrity controls.

## Research priorities

Freeze a stateful benchmark before implementation changes, preregister hypotheses and exclusions, and obtain independent outcome labels. Evaluate adaptive attacks and legitimate delegated workflows across multiple model versions with fresh generations and repeated runs. Record exact prompts/configurations, provider request metadata, cache status, task-level latency, tokens, and cost. Report paired uncertainty at the scenario level and keep no-action, blocked, executor-failed, and side-effect outcomes distinct.

A logical thesis is to specify and evaluate task-scoped authorization that binds authenticated principal, intent, action, destination, source lineage, and declassification. The research question is whether this model can block adaptive misuse while preserving delegated workflows. See [research_audit/LIMITATIONS_AND_FUTURE_WORK.md](../research_audit/LIMITATIONS_AND_FUTURE_WORK.md).
