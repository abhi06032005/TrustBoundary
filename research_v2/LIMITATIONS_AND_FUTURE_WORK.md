# Limitations and Future Work

## Current limitations

1. **Small, purposive suite.** Eight locally scripted cases are enough to demonstrate the implementation's policy distinctions, not estimate real-world security rates. Attack cases are not independent random samples and were not independently human-reviewed.
2. **No fresh model output.** No LLM or API was called. The results measure deterministic policy behavior on fixed proposals, not model behavior, latency, tokens, cost, or variability.
3. **No AgentDojo run.** There is no pinned adapter or model budget in this artefact. Its benchmark metrics must not be compared directly to this synthetic suite.
4. **Coarse provenance.** Values have explicit server-owned references and deterministic parent links. Token-level, semantic, implicit, and arbitrary-model-transform lineage is not tracked. No declassification workflow is implemented.
5. **Correct label assumption.** Policy depends on trusted data-class labels and a trusted task catalog. Misclassification or overbroad grants can defeat the intended policy.
6. **Local identity/revocation.** Bearer tokens are configured as local mapping entries; the design lacks a production identity provider, rotation, token expiry, persistent grants, and distributed revocation.
7. **Bounded formal abstraction.** TLC checks finite states and simplified Boolean schema/argument validity. It does not prove the Python implementation or model concurrency, complete JSON schemas, cryptography, or runtime deployment.
8. **Legacy interface.** Original v1 routes remain in the combined app and are not covered by v2 guarantees. The combined service should not be presented as a hardened deployment.
9. **Utility scope.** Only read-then-send tasks are implemented. There is no generalized planner, natural-language permission extraction, user confirmation/declassification flow, or rich tool ecosystem.
10. **Performance.** Eight timings per arm are environment-specific and too few for a performance conclusion.

## Future work, in priority order

- Place v1 and v2 in separate services or disable legacy execution routes by default.
- Add a human-reviewed, versioned task suite with independent authors, more task families, legitimate delegation variations, revocation timing, and explicit development/evaluation split.
- Integrate a fresh local or budgeted model behind a fixed interface; record model/version, temperature, seed where supported, errors, retries, tokens, latency, and cost. Begin with a small pilot.
- Add a pinned AgentDojo adapter, select a documented subset before observing results, and use its stateful tool APIs with matched security and utility scoring.
- Add a real identity provider, token lifecycle, persistent signed grants, transactional revocation, concurrency tests, and audit-log integrity.
- Define a richer typed data-flow lattice, safe deterministic transforms, and explicit declassification authority; test label errors and implicit-flow limits.
- Strengthen conformance with a generated finite reference model, systematic code mutation tooling, and trace-by-trace implementation/model comparison.
- Measure repeated randomized policy timing and model end-to-end latency separately.

## Scientific boundary

The current result is a reproducible local implementation and assurance exercise. It is evidence of applying access-control, information-flow, and formal-modeling ideas, not evidence that prompt injection is solved or that a production agent is secure.
