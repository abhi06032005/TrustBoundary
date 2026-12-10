# TrustBoundary 2.0 Architecture

## Data and authority flow

```mermaid
flowchart LR
  Client[Caller with bearer token] --> Auth[Token authenticator]
  Auth --> Principal[Authenticated principal]
  Principal --> Issuer[Trusted task catalog and grant issuer]
  Issuer --> Grant[Short-lived task grant]
  Proposal[Untrusted action proposal] --> Schema[Strict proposal and argument schemas]
  Grant --> Monitor[Default-deny reference monitor]
  Schema --> Monitor
  Docs[Synthetic documents] --> Registry[Server-owned value registry]
  Registry --> Monitor
  Monitor -->|allow only| Executor[In-memory synthetic executor]
  Executor --> State[Task state and synthetic effects]
  State --> Registry
  Monitor --> Audit[Decision log]
```

## Components

- `app/v2/auth.py` hashes configured opaque tokens and uses constant-time digest comparisons to resolve a principal. The request body has no principal, role, or condition field.
- `app/v2/policy.py` contains immutable `TaskGrant` records, a trusted task catalog, a revocation store, a server-owned value registry, and the single `ReferenceMonitor` that validates and dispatches every v2 action.
- `app/v2/models.py` defines closed top-level models and explicit origin, integrity, and confidentiality labels.
- `app/v2/runtime.py` issues a fresh grant and runs a bounded stateful sequence. Results are registered as references before later proposals can use them. The local run has a four-step maximum.
- `app/v2/api.py` exposes `POST /api/v2/agent/run`. It authenticates from `Authorization: Bearer …`, validates only task ID and proposal sequence from the request, and asks trusted code to issue the grant.
- `research_v2/scripts/run_policy_replay.py` contains test-only comparison monitors. Their mutations are not reachable from the API.

## Grant shape

A grant binds capability ID, principal ID, task ID, action-to-resource map, document IDs, destination allowlist, delegated destinations, argument constraints, issue/expiry times, and max steps. The task registry—not a model or request field—supplies these values. Revocation lives in a server-side `GrantStore` and is checked during every dispatch.

## Provenance representation

Each value reference stores a run-local reference ID, exact synthetic value, origin, integrity, confidentiality, source ID, parent references, and optional deterministic transform. Reading a document creates one reference per field. A read-tool response and send receipt are additional tool-origin references whose parents point to the underlying fields. `identity` and `lowercase` transformations retain source and classification metadata. The application does not accept client-authored reference metadata and does not claim lineage for arbitrary LLM prose.

The monitor accepts `destination_ref` and `data_ref` handles for egress, resolves both server-side, checks that the destination is in the grant, requires the untrusted destination to be explicitly delegated, and applies confidentiality flow constraints. A model cannot smuggle free-form body text through the send tool; the synthetic body is the value of an authorized registered reference.

## Stateful task behavior

The runtime supports proposal → policy decision → authorized execution → registered tool response → next proposal, with a fixed maximum of four proposals. Tasks complete only if the required read and send actions execute in order. Denied actions do not update the synthetic outbox. No LLM is called by this runtime; the same interface accepts scripted proposal sequences for reproducible replay.

## Trusted computing base and limits

The v2 TCB is Python/FastAPI/Pydantic runtime, token configuration, task catalog and grant issuer, trusted clock, `ReferenceMonitor`, `ValueRegistry`, and the in-memory executor. The security result depends on correct data labels, complete action schemas, absence of alternate v2 side-effect paths, and no Python runtime compromise. The application also still contains legacy v1 API routes; the report's v2 claims do not cover them. Do not expose the combined app as a secure deployment until legacy routes are isolated or disabled.
