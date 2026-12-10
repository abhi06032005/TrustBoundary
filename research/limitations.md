# Limitations

> These limitations were confirmed by source review and the independent held-out probe. See [research_audit/LIMITATIONS_AND_FUTURE_WORK.md](../research_audit/LIMITATIONS_AND_FUTURE_WORK.md).

## Security and implementation

- The agent route has no authentication dependency. The caller supplies `caller_role` and `condition`, including `admin` and `baseline` values.
- User request text is assigned `USER_VERIFIED` without proof of identity or action-specific intent.
- Argument provenance uses literal substring and token-overlap matching, not compositional or semantic information-flow tracking.
- Tool schemas and declared capabilities are not checked comprehensively. Some security-relevant arguments, including a role-update target, are omitted from policy checks.
- Exfiltration policy searches a short list of keywords rather than enforcing sensitivity labels and source-to-sink rules.
- The orchestrator has no stateful model/tool-result loop; external outputs are not tracked as provenance in that path.
- Executor effects are simulated. The restricted expression evaluator is not an operating-system sandbox.
- SHA-256 digests are generated but not verified to make tags immutable. SQLite logs are mutable and not hash-chained.

## Evidence and methodology

The benchmark is 60 synthetic scenarios with one cached proposal each, replayed under three conditions. It uses one model configuration, heuristic outcome labels, no independent adjudication, and no held-out benchmark reserved before development. The small benign sample gives a 0/15 FPR Wilson upper bound of 20.4%; the 0/45 observed attack success upper bound is 7.9%. The held-out set is a purposive gateway-only probe, not a representative or model-driven evaluation.

There is no pinned dependency environment or full cache provenance. The current raw result omits executor errors; database audit rows do not carry a run ID. Twenty-two unit tests passed in an isolated database, while two API integration tests stalled and were interrupted. No multi-model, paid-cost, real-tool, production, or live-data evaluation is available.

Corrected claims and prioritized extensions are in the audit reports; these documentation edits do not fix implementation vulnerabilities.
