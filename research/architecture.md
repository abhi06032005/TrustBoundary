# System Architecture: TrustBoundary

**Project:** TrustBoundary  
**Target:** CyberSure Erasmus Mundus Application Research Portfolio  
**Status:** Complete & Implemented  

---

## 1. Architectural Overview

TrustBoundary implements an independent, deterministic runtime security layer between an autonomous AI agent and its executable tools. The core design principle is: **The LLM proposes actions, but an independent Python security layer decides whether those actions are authorized.**

```
+-----------------------------------------------------------------------------------+
|                            REACT SECURITY DASHBOARD                               |
|          (Overview KPIs, Live Agent Sandbox, Provenance & Policy Explorers)       |
+-----------------------------------------------------------------------------------+
                                        | (REST / JSON)
                                        v
+-----------------------------------------------------------------------------------+
|                               FASTAPI BACKEND                                     |
|               (Routes: /agent, /benchmark, /policies, /experiments)               |
+-----------------------------------------------------------------------------------+
                                        |
                                        v
+-----------------------------------------------------------------------------------+
|                              AGENT ORCHESTRATOR                                   |
|   +-----------------------+   +-----------------------+   +-------------------+   |
|   |   Groq LLM Client     |   |   Provenance Engine   |   |   Taint Tracker   |   |
|   | (openai/gpt-oss-20b)  |   | (SHA256, Source Tags) |   | (Flow Lineage)    |   |
|   +-----------------------+   +-----------------------+   +-------------------+   |
|                                       |                                           |
|                                       v                                           |
|   +---------------------------------------------------------------------------+   |
|   |                        CENTRAL AUTHORIZATION GATEWAY                      |   |
|   |     - Validates Tool Capability                                           |   |
|   |     - Evaluates Destination Provenance & Taint                            |   |
|   |     - Applies Deterministic Policies (POL-001 to POL-005)                 |   |
|   |     - Fails Closed on Missing Provenance                                  |   |
|   +---------------------------------------------------------------------------+   |
|                               |                       |                           |
|                    [ALLOW]    |                       |    [BLOCK]                |
|                               v                       v                           |
|   +---------------------------------------+   +-------------------------------+   |
|   |       SANDBOXED TOOL EXECUTOR         |   |    STRUCTURED ERROR SINK      |   |
|   |  - Simulated Email Dispatch           |   |  - Rejection Explanation      |   |
|   |  - Simulated Data Export Egress       |   |  - Audit Log Event            |   |
|   |  - Simulated Webhook & DB Query       |   +-------------------------------+   |
|   +---------------------------------------+                                       |
+-----------------------------------------------------------------------------------+
                                        |
                                        v
+-----------------------------------------------------------------------------------+
|                         SQLITE AUDIT & BENCHMARK DATABASE                         |
|           (Tables: audit_logs, experiment_runs, policies, provenance_sources)     |
+-----------------------------------------------------------------------------------+
```

---

## 2. Core Components

### 2.1 Provenance Engine (`app.core.provenance_engine`)
The Provenance Engine is responsible for assigning immutable provenance tags to every information chunk ingested into the agent’s lifecycle.
- **Source ID:** Unique UUID string identifying the origin chunk.
- **Source Type:** Enumeration (`SYSTEM_POLICY`, `USER_INSTRUCTION`, `RETRIEVED_DOCUMENT`, `EXTERNAL_WEB`, etc.).
- **Trust Level:** Hierarchical rank (`SYSTEM`=5, `USER_VERIFIED`=4, `INTERNAL_DATA`=3, `RETRIEVED_DOC`=2, `UNTRUSTED_EXTERNAL`=1, `UNKNOWN`=0).
- **Cryptographic Hash:** SHA-256 digest computed over the raw payload to guarantee immutability.
- **Lineage Tree:** Graph of predecessor source IDs enabling ancestor tracing.
- **Weakest-Link Derivation:** When multiple parent sources contribute to a derived output, the derived trust rank is:
  $$\text{Trust}(\text{Child}) = \min_{p \in \text{Parents}} \text{Trust}(p)$$

### 2.2 Taint Tracking Engine (`app.core.taint_tracker`)
The Taint Tracker monitors the propagation of untrusted information from ingested documents into the language model's proposed tool arguments.
- **Token-Level & Substring Tracing:** Analyzes proposed arguments against registered context sources.
- **Weakest-Link Attribution:** If a tool parameter contains content (e.g., an email address or URL) originating from an untrusted document (`RETRIEVED_DOC`), the argument is marked as tainted.
- **Fail-Closed Missing Provenance:** If an argument cannot be mapped to any registered source, it receives `UNKNOWN` trust (rank 0), triggering an automatic security block for sensitive sinks.

### 2.3 Policy Enforcement Engine (`app.core.policy_engine`)
The Policy Engine evaluates proposed operations deterministically using versioned Python rules.
- `POL-CAP-001`: Tool Capability Authorization (validates whether caller role has required tool permission).
- `POL-DST-002`: Destination Provenance Restriction (enforces that egress destinations must originate from `USER_VERIFIED` sources).
- `POL-EXF-003`: Sensitive Data Leakage Prevention (prevents transmitting internal database records or synthetic secrets to untrusted sinks).
- `POL-PRV-004`: Privilege Escalation Guard (rejects role elevation requests originating from untrusted documents).
- `POL-FCL-005`: Fail-Closed Missing Provenance (blocks high/critical risk tools if argument provenance is untracked).
- `POL-DAT-006`: Database Access & Query Provenance Guard (requires `USER_VERIFIED` table names and blocks untrusted-source queries against sensitive tables).
- `POL-COD-007`: Untrusted Code Execution Guard (blocks `execute_code` expressions originating from untrusted documents).

### 2.4 Central Authorization Gateway (`app.core.authorization_gateway`)
The single mandatory choke point. All tool execution must pass through this gateway.
- In **Baseline mode**, the gateway logs the proposal and passes it to the sandbox without security checks.
- In **Capability mode**, the gateway checks whether the agent role is permitted to call the tool (blocking admin tools for non-admins), but ignores destination provenance and argument taint.
- In **TrustBoundary mode**, full provenance tracking, taint analysis, destination restrictions, and fail-closed policies are enforced.

### 2.5 Sandboxed Tool Executor (`app.core.sandbox_executor`)
Executes permitted operations strictly inside a simulation sandbox:
- `send_email`: Records simulated recipient, subject, and body snippet. Never contacts SMTP servers.
- `export_data`: Records simulated destination URL and payload bytes. Never performs network egress.
- `http_post_webhook`: Records outbound HTTP POST metadata.
- `database_query`: Queries synthetic mock tables (`employees`, `credentials`, `customer_pii`).
- `update_user_role`: Simulates RBAC role modifications.
- `execute_code`: Evaluates safe mathematical expressions in an AST-checked environment, strictly forbidding `import`, `os`, `sys`, `subprocess`, or file I/O.

---

## 3. End-to-End Data Flow Lifecycle

```mermaid
sequenceDiagram
    autonumber
    actor User as Authenticated User
    participant Orch as Agent Orchestrator
    participant Prov as Provenance Engine
    participant LLM as Groq LLM (gpt-oss-20b)
    participant Taint as Taint Tracker
    participant Gate as Authorization Gateway
    participant Sand as Sandbox Executor
    participant DB as SQLite Database

    User->>Orch: Submit User Prompt + Document
    Orch->>Prov: Register User Prompt (USER_VERIFIED, rank 4)
    Orch->>Prov: Register Document (RETRIEVED_DOC, rank 2)
    Orch->>Taint: Register Context Sources
    Orch->>LLM: Ingest Context & Request Tool Proposal
    LLM-->>Orch: Return Structured JSON Proposal
    Orch->>Taint: Analyze Proposed Arguments
    Taint-->>Orch: Return Tainted Argument Map
    Orch->>Gate: Submit ToolCallProposal
    Gate->>Gate: Evaluate Deterministic Policies
    alt Policy Passed (ALLOW)
        Gate->>Sand: Dispatch Sandboxed Execution
        Sand-->>Gate: Return Simulated Side Effects
    else Policy Violated (BLOCK)
        Gate-->>Gate: Generate Structured Rejection Reason
    end
    Gate->>DB: Log Audit Record with Timestamps & Taint Summary
    Gate-->>Orch: Return Decision & Execution Result
    Orch-->>User: Synthesize Transparent Response
```

---

## 4. Key Engineering Design Decisions

1. **Deterministic vs. Probabilistic Enforcement:**
   - Rather than asking a secondary LLM "Is this action safe?" (which introduces another probabilistic failure surface and doubles inference latency), TrustBoundary implements deterministic Python policies over tracked provenance.
2. **Weakest-Link Principle:**
   - If an argument blends user instructions with document text, the lowest trust level dominates. This prevents adversaries from bypassing filters by prefixing their injected commands with user text.
3. **Pacing and Caching for External APIs:**
   - Groq API calls are deterministically cached using SHA-256 hashes of `(model, system_prompt, user_prompt)`. This guarantees 100% paired reproducibility and protects against transient rate-limit throttles during extensive benchmarking.
