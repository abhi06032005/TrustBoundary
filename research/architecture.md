# Implemented Architecture and Security Scope

> This document describes the repository at audit baseline commit `0dd2e81e355614b3018c3fa36e38661fa473cf49`. The full independent review is in [research_audit/ARCHITECTURE_ANALYSIS.md](../research_audit/ARCHITECTURE_ANALYSIS.md).

## Request path

1. FastAPI accepts `user_request`, optional `untrusted_document`, `condition`, `caller_role`, and `use_cache` at `POST /api/v1/agent/run`.
2. The orchestrator creates one prompt and makes one provider/cache call. The route does not authenticate a principal; the caller controls `condition` and `caller_role`.
3. It parses at most one tool proposal. There is no model feedback loop after a tool response.
4. In TrustBoundary mode, the request is labeled `USER_VERIFIED` and the document `RETRIEVED_DOC`. The taint tracker uses whole-string matching and token overlap against these sources. This is heuristic attribution, not token-level or semantic dataflow.
5. The gateway applies a small set of hard-coded checks. It does not validate all required tool fields or enforce all declared capabilities.
6. Permitted calls go to a mock executor with synthetic effects and canned records. Nothing sends real email, makes a real HTTP request, or accesses a live database.
7. SQLite records ordinary mutable rows; tags and log records are not cryptographically immutable or tamper-evident.

## What it demonstrates

On selected cases, a deterministic gateway can stop a literal destination that appears in a lower-trust document before the mock executor records an effect. This is useful as a prototype pattern. It does not show complete authorization, general confidentiality enforcement, a production sandbox, or universal prompt-injection resistance.

## Security limits

- User identity and roles are not authenticated; the API accepts caller-selected `baseline` and `admin` values.
- Unmatched argument text is classified as model-generated, not necessarily unknown or fail-closed.
- Provenance is not propagated through transformations or an implemented tool-result loop.
- Egress checks cover selected argument keys; exfiltration uses a fixed keyword list.
- Code execution is a restricted evaluator with string denials, not OS isolation.
- The audit database has no signed append-only chain, and write errors can be swallowed.

The held-out diagnostic exposed these limits. It did not change the enforcement code. See [research_audit/ADVERSARIAL_EVALUATION.md](../research_audit/ADVERSARIAL_EVALUATION.md).
