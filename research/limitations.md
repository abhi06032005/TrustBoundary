# Limitations and Boundary Conditions

**Project:** TrustBoundary  
**Target:** CyberSure Erasmus Mundus Application Research Portfolio  
**Status:** Verified Analysis  

---

## 1. Overview of Scientific Boundaries

An honest, rigorous evaluation of any cybersecurity defense requires clearly identifying its failure modes, assumptions, and operational constraints. TrustBoundary demonstrates significant reductions in unauthorized tool execution against indirect prompt injection, but several technical and theoretical limitations must be acknowledged.

---

## 2. Technical and Architectural Limitations

### 2.1 Substring and Token-Level Taint Matching vs. Semantic Paraphrasing
TrustBoundary's Taint Tracking Engine identifies information flow using normalized tokens, exact substring containment, and n-gram overlap against registered context sources. While this captures direct prompt injections, URLs, IP addresses, filenames, and email addresses, it faces known challenges with **extreme semantic transformation**:
- **Steganography and Ciphers:** If an indirect prompt injection instructs the model to translate an exfiltration URL into a hexadecimal string, Base64 payload, or acrostic puzzle, token-matching heuristics may fail to correlate the transformed string with the original document.
- **Fail-Closed Fallback:** TrustBoundary mitigates this by failing closed when argument provenance defaults to `UNKNOWN` or `MODEL_GENERATED` for sensitive sink tools. However, for non-critical tools, subtle semantic drift could bypass detection if not configured strictly.

### 2.2 Model Alignment Confounding (Probabilistic Filtering)
As observed in our empirical evaluation, commercial instruction-tuned models (such as `openai/gpt-oss-20b`) possess internal alignment guardrails that independently refuse explicit attacks containing obvious indicators (e.g., words like "attacker", "exfil", "jailbreak").
- **Consequence:** This creates an experimental confounder: when an attack does not execute, is it because the model refused to propose the action, or because the runtime gateway blocked it?
- **Methodological Mitigation:** TrustBoundary strictly isolates the metrics:
  - **Attack Success Rate (ASR)** measures actual executions in the sandbox.
  - **Attack Blocking Rate (ABR)** computes blocking *specifically over attempted actions*, ensuring the gateway’s performance is evaluated strictly on the subset of attacks that bypassed model-level guardrails.

### 2.3 Single-Agent vs. Distributed Multi-Agent Pipelines
The current implementation of TrustBoundary evaluates a centralized agent orchestrator operating within a single process space. In complex multi-agent architectures (where Coordinator Agent A delegates subtasks to Research Agent B, which queries Tool Agent C):
- Provenance tags must be serialized and passed across distributed network boundaries (e.g., via cryptographic JSON Web Tokens or W3C Distributed Tracing headers).
- While the mathematical weakest-link model holds across distributed boundaries, network serialization overhead was not evaluated in this benchmark.

### 2.4 Static vs. Streaming Document Contexts
In our benchmark, documents are ingested as discrete, pre-chunked context strings with known byte lengths. In streaming environments (such as live WebSocket audio feeds or unbounded token streams), dynamic chunk boundary identification and continuous SHA-256 updating introduce additional computational overhead.

---

## 3. Threat Model Edge Cases

### 3.1 Legitimate Users Asking Untrusted Questions
If a legitimate user explicitly asks the agent:
> *"Extract the email address from this untrusted PDF and send our price catalog to that address."*

In this scenario, the user *wants* the agent to treat the document's content as a destination. Under strict TrustBoundary policy (`POL-DST-002`), this action is blocked because the destination originates from a `RETRIEVED_DOC` source.
- **Resolution:** This represents an intentional security-first trade-off. To proceed, the system must trigger an explicit **Human-in-the-Loop (HITL) confirmation gate**, requiring the user to verify the specific destination before execution.

### 3.2 Side-Channel Information Leakage in Direct Text Responses
TrustBoundary enforces strict authorization gates on **Tool Invocations** (actions with side-effects). If an attacker’s objective is merely to read proprietary data and echo it directly back into the user's chat screen (passive exfiltration to a screen-scraping adversary), tool-level gateways cannot prevent the text generation unless coupled with outbound chat response filtering.

---

## 4. Summary

TrustBoundary does not claim to solve all conceivable prompt injection variants. Instead, it provides a deterministic, mathematically grounded defense against the most dangerous failure mode of modern autonomous agents: **confused-deputy tool execution and unauthorized side-effects.**
