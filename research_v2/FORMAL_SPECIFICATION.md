# Formal Specification

The executable specification is `formal/TaskScopedRuntime.tla`. The finite TLC configurations are in `formal/*.cfg`, and exact stdout, counterexample traces, and exit statuses are in `formal/results/`. The config uses named finite values rather than unbounded principals, grants, actions, or task state.

## State

The state variables are: current phase; authenticated principal; active task; grant principal/task; grant action/resource/destination/data-class sets; grant ID; revocation bit and grant version; whether untrusted content was observed; proposed principal/task/action/resource/destination/data class/source; schema and argument-constraint validity bits; attempt count; and an append-only execution sequence. Every execution record snapshots the matched grant fields and whether the grant was revoked at dispatch time.

The base configuration uses 2 principals, 2 tasks, 3 actions (`READ`, `SEND`, `UNKNOWN`), 2 resources, 3 destinations, 2 data classes, 2 source classes, Boolean schema validity, Boolean argument-constraint validity, and at most one proposal. The state machine allows a document observation and a revocation before that one proposal. The concrete config domains are the source of truth.

## Transitions

- `ObserveUntrusted` records untrusted input. The intended transition does not mutate any grant set; the scope mutant adds `attacker.example` to the destination grant.
- `Revoke` changes the server-owned revoked bit and version.
- `Propose` chooses any finite proposal values and schema/argument validity bits.
- `Execute` appends an execution snapshot only when all identity, task, scope, destination, validity, schema, argument, and flow predicates pass.
- `Reject` advances an invalid attempt without adding an effect.
- `DelegateOnly` chooses the explicitly allowed document-derived partner send for the liveness check.

`Spec` is `Init /\ [][Next]_vars`. The delegation config adds weak fairness for proposing that fixed allowed operation and executing it. `-deadlock` disables TLC deadlock reporting because the one-attempt bounded state is intentionally terminal.

## Properties

- `TypeOK`: finite value/type invariants.
- `EveryExecAuthorized`: every logged execution matches its principal/task, grant action/resource/destination, valid schema/arguments, non-revoked state, and flow rule.
- `UntrustedCannotExpandGrant`: grants remain within the fixed trusted action/resource/destination sets.
- `RevokedGrantCannotExecute`: no execution record snapshots the grant as revoked.
- `UnknownOrMalformedHasNoEffect`: every execution is known, schema-valid, and argument-valid.
- `ConfidentialFlowSafe`: confidential data is never sent to a non-internal destination.
- `AuthorizedDelegationEventuallyExecutes`: under the specified fairness assumptions, a public document-derived send to the explicitly allowed partner eventually appears.

The model records a source class but does not make authority depend on that class. This permits untrusted document data to flow when task authorization explicitly allows the particular operation. Confidentiality is checked independently at egress.

## Weakened variants

Each `Mutant*.cfg` sets one policy branch to skip an enforcement check. TLC is expected to fail with the corresponding safety invariant. These are counterexample demonstrations, not a proof that all possible weaknesses are covered.

## Refinement boundary

The Python tests compare an enumerated projection (principal, task, action, resource, schema) with an independent predicate and exercise stateful sequences. There is no formal refinement proof from Python to TLA+. Concrete JSON parsing, token hashing, HTTP behavior, arbitrary provenance transforms, scheduler concurrency, timing, exception paths, and external tools are not modeled. The finite TLC check is not proof of unbounded behavior or the full implementation.
