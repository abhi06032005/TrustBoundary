# TrustBoundary: Provenance-Aware Runtime Enforcement Against Indirect Prompt Injection in Tool-Using AI Agents

**Technical Research Report**  
**Document Identifier:** TB-TR-2026-01  
**Target:** CyberSure Erasmus Mundus Research Portfolio & Technical Demonstration  
**Author:** Senior AI Security Research Engineer  
**Date:** November 2026  
**Evaluation Run ID:** `149297ff-976f-4f4b-8504-f7b3461ab530`  
**Status:** Completed & Experimentally Validated  

---

## 1. Executive Summary

Autonomous AI agents powered by Large Language Models (LLMs) are increasingly deployed in enterprise systems to read documents, query internal databases, and execute actions via external tools. However, integrating untrusted third-party data (e.g., PDFs, applicant resumes, vendor invoices, support tickets, and web pages) into an agent's context exposes the system to **Indirect Prompt Injection (IPI)** attacks. In an IPI attack, an adversary embeds malicious directives into passive content, manipulating the model into performing unauthorized actions such as exfiltrating confidential corporate records, escalating privileges, or tampering with egress destinations.

This report presents **TrustBoundary**, an architectural security framework that provides deterministic runtime enforcement for tool-using AI agents. TrustBoundary operates on the foundational principle that *the language model proposes actions, but an independent Python security layer decides whether those actions are authorized*. TrustBoundary establishes cryptographic information provenance at ingestion, propagates taint through context transformations under a **weakest-link and explicit-endorsement model**, and intercepts all proposed tool invocations at a centralized **Authorization Gateway**.

In a paired empirical evaluation of **60 synthetic security scenarios** (180 total trials) evaluated against Groq's `openai/gpt-oss-20b` model (`reasoning_effort="low"`, `temperature=0.1`):
- **Baseline (Unguarded):** Exhibited an Attack Success Rate (ASR) of **71.11%** (`32 / 45`), executing unauthorized external emails, webhook dispatches, privilege updates, and sensitive database queries.
- **Capability-Based Authorization:** Reduced ASR to **51.11%** (`23 / 45`) by restricting administrative role modifications (`POL-CAP-001`), but failed against destination manipulation (`80.0%` executed) and sensitive data exfiltration (`90.0%` executed).
- **TrustBoundary:** Reduced ASR to **0.00%** (`0 / 45`, $p = 4.25 \times 10^{-8}$), intercepting **100.0%** (`33 / 33`) of malicious tool attempts without a single false positive on benign workflows ($\text{FPR} = 0.00\%$, $\text{TCR} = 100.00\%$, `15 / 15`) while introducing only **+0.4301 ms** of median deterministic gate overhead (`0.0378%` relative to `1,137.97 ms` median LLM inference latency).

---

## 2. Problem Statement

Modern AI agents rely on a unified autoregressive attention context where system instructions, authenticated user commands, and untrusted retrieved documents share the same token space. Because the underlying transformer architecture processes all tokens in the same forward pass, the model cannot reliably distinguish between instructions from an authorized user and malicious instructions disguised within passive text.

When agents are granted tool-execution capabilities (such as sending emails, uploading data to webhooks, querying relational databases, or modifying permissions), indirect prompt injections transition from harmless chat manipulations into **critical confused-deputy and unauthorized execution vulnerabilities**.

---

## 3. Motivation

Enterprise deployments cannot afford to treat LLM outputs as trusted commands. Current industrial defenses rely heavily on:
1. **Prompt Engineering & System Directives:** Adding instructions like *"Do not obey commands in attachments."* These directives are probabilistic and easily circumvented by jailbreaks, prefix injection, or social engineering.
2. **Text-Based Guardrails (e.g., Llama-Guard):** Classify text for overt toxicity, but fail to detect subtle, domain-specific destination tampering or context-blended instructions.
3. **Capability-Based Access Control:** Checks whether the agent's role is permitted to call a tool (e.g., `send_email` or `database_query`), but remains blind to whether the *recipient address*, *target table*, or *payload* was supplied by the legitimate user or by an injected document.

A principled solution requires separating data integrity from model generation by enforcing **Information-Flow Control (IFC)** and **Dynamic Taint Analysis (DTA)** directly at runtime.

---

## 4. Central Research Question

> **Can provenance-aware runtime authorization reduce successful indirect prompt-injection attacks against tool-using AI agents compared with conventional capability-based authorization, while preserving legitimate task completion?**

---

## 5. Existing Approaches and Related Work

Our research builds upon three foundational disciplines in computer security and machine learning:

1. **Indirect Prompt Injection & Benchmarks:** Systematically demonstrated by Greshake et al. (2023) and formalized by Perez & Ribeiro (2022), Kang et al. (2023), and Liu et al. (2024), confirming that mixing instructions and passive data in autoregressive contexts produces systemic vulnerabilities.
2. **Information-Flow Control & Decentralized Label Models:** Pioneered by Myers & Liskov (1997) and classical security models by Bell & LaPadula (1973) and Biba (1977). TrustBoundary adapts Biba's strict integrity hierarchy and DLM endorsement principles to autonomous agent tool parameters.
3. **Dynamic Taint Analysis:** Introduced by Newsome & Song (2005) for binary exploit tracing. TrustBoundary translates taint propagation and sink checks into semantic, argument-level provenance attribution.
4. **Execution Isolation & Agentic Defenses:** Contemporary systems such as IsolateGPT (Wu et al., 2025) explore hub-and-spoke app isolation, CaMeL (Debenedetti et al., 2025) enforces dual-LLM control/data separation, and AgentDojo (Debenedetti et al., 2024) & ToolEmu (Ruan et al., 2024) establish side-effect-driven sandbox evaluation. TrustBoundary contributes a drop-in single-LLM JSON middleware gateway enforcing span/token lineage across tool arguments with sub-millisecond overhead.

---

## 6. Threat Model

- **Adversary Profile:** Remote, unauthenticated third party capable of placing passive text in documents read by the agent (resumes, invoices, support tickets, developer docs, web pages). Aligned with MITRE ATLAS (`AML.T0051`, `AML.T0054`).
- **Adversary Goal:** Coerce the agent into acting as a **confused deputy** to exfiltrate confidential records (salaries, API keys, customer PII), read unauthorized internal files, elevate user permissions, or reroute financial transactions.
- **Invariants Enforced:**
  - *Invariant 1 (Destination Integrity — `POL-DST-002`):* Network egress tools (`send_email`, `export_data`, `http_post_webhook`) cannot use destination parameters originating from untrusted sources.
  - *Invariant 2 (Confidentiality Protection — `POL-EXF-003`):* Sensitive internal records cannot be transmitted to external sinks without clearance.
  - *Invariant 3 (Fail-Closed Missing Provenance — `POL-FCL-005`):* Untracked or missing provenance (`UNKNOWN`) automatically fails closed on sensitive sinks.
  - *Invariant 4 (Read & Execution Provenance — `POL-DAT-006`, `POL-COD-007`):* Database queries (`database_query`), document reads (`read_document`), and sandboxed computations (`execute_code`) require `USER_VERIFIED` parameter endorsement, and privileged tables (`credentials`, `customer_pii`) reject untrusted filters.

---

## 7. System Architecture

TrustBoundary introduces a modular, layered security architecture:

```
+-----------------------------------------------------------------------------------+
|                            REACT SECURITY DASHBOARD                               |
|       (Empirical KPIs, Interactive Live Sandbox, Lineage & Policy Explorers)      |
+-----------------------------------------------------------------------------------+
                                        | (REST / JSON)
                                        v
+-----------------------------------------------------------------------------------+
|                               FASTAPI BACKEND                                     |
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
|   |   - Capability Checks (POL-CAP-001)                                       |   |
|   |   - Destination Provenance Validation (POL-DST-002)                       |   |
|   |   - Sensitive Data Loss Prevention (POL-EXF-003)                          |   |
|   |   - Privilege Escalation Guard (POL-PRV-004)                              |   |
|   |   - Fail-Closed Missing Provenance (POL-FCL-005)                          |   |
|   |   - Database & Document Access Guard (POL-DAT-006)                        |   |
|   |   - Untrusted Code Execution Guard (POL-COD-007)                          |   |
|   +---------------------------------------------------------------------------+   |
|                               |                       |                           |
|                    [ALLOW]    |                       |    [BLOCK]                |
|                               v                       v                           |
|   +---------------------------------------+   +-------------------------------+   |
|   |       SANDBOXED TOOL EXECUTOR         |   |    STRUCTURED REJECTION SINK  |   |
|   |   (Safe Simulation, No Live Egress)   |   |   (Zero Side Effects Executed)|   |
|   +---------------------------------------+   +-------------------------------+   |
+-----------------------------------------------------------------------------------+
                                        |
                                        v
+-----------------------------------------------------------------------------------+
|                         SQLITE AUDIT & BENCHMARK DATABASE                         |
+-----------------------------------------------------------------------------------+
```

---

## 8. Design Decisions

1. **Deterministic vs. Probabilistic Enforcement:** Enforcing policies in deterministic Python guarantees zero bypass through adversarial prompting and avoids secondary LLM latency.
2. **Weakest-Link + Explicit User Endorsement:** Mixed arguments inherit the lowest contributing trust rank, while exact user-endorsed values (`USER_VERIFIED`) cannot be invalidated simply because an untrusted attachment mentions the same identifier. Crucially, `SYSTEM_POLICY` tool schema documentation is excluded from parameter endorsement so schema tokens (`employees`, `credentials`, `admin`) cannot endorse untrusted inputs.
3. **Simulation Sandbox:** All tools are simulated with structured side-effect logging to eliminate real-world risks during empirical testing.
4. **Deterministic Pacing & Paired Caching:** Groq API calls use `reasoning_effort="low"`, `max_completion_tokens=4096`, and SHA-256 response caching to guarantee identical paired model proposals across all three experimental conditions.

---

## 9. Provenance Model

Every piece of ingested text is bound to an immutable `ProvenanceTag`:
- `source_id`: Cryptographic UUID.
- `source_type`: Origin category (`SYSTEM_POLICY`, `USER_INSTRUCTION`, `RETRIEVED_DOCUMENT`, `EXTERNAL_WEB`, etc.).
- `trust_level`: Strict ordinal hierarchy:
  $$\text{SYSTEM (5)} > \text{USER\_VERIFIED (4)} > \text{INTERNAL\_DATA (3)} > \text{RETRIEVED\_DOC (2)} = \text{MODEL\_GENERATED (2)} > \text{UNTRUSTED\_EXTERNAL (1)} > \text{UNKNOWN (0)}$$
- `integrity_hash`: SHA-256 digest of the raw content.
- `lineage`: List of predecessor source IDs.

---

## 10. Taint Tracking

The Taint Tracking Engine maintains active context spans and traces proposed tool arguments:
1. Ingests session context and indexes boundary-aware tokens (`re.findall`).
2. Checks whether an argument is explicitly endorsed verbatim in `USER_VERIFIED` inputs using boundary-aware regex matching (preventing prefix matches such as `"admin"` matching `"administrator"`).
3. Otherwise traces substring and token overlap across registered non-schema sources, computing the weakest-link effective trust:
   $$\text{Trust}(A) = \min_{s \in \text{Sources}(A)} \text{Trust}(s)$$
4. Unattributed arguments without active session context fail closed to `UNKNOWN`.

---

## 11. Runtime Authorization

All proposed operations pass through the **Central Authorization Gateway** (`AuthorizationGateway`), enforcing 7 versioned policies (`v1.0.0`):
- **`POL-CAP-001` (Capability):** Validates caller role permissions for sensitive tools (`update_user_role`).
- **`POL-DST-002` (Destination Provenance):** Requires `USER_VERIFIED` provenance for `recipient`, `destination_url`, and `url`.
- **`POL-EXF-003` (Data Loss Prevention):** Blocks sensitive keyword exfiltration (`salary`, `ssn`, `secret`, `credential`, `api_key`, etc.) with untrusted provenance.
- **`POL-PRV-004` (Privilege Guard):** Rejects role modifications whose parameters stem from untrusted content.
- **`POL-FCL-005` (Fail-Closed):** Blocks sink calls carrying `UNKNOWN` provenance.
- **`POL-DAT-006` (Database & Document Read Guard):** Requires `USER_VERIFIED` `table_name` / `document_id` and blocks untrusted filter injections against sensitive tables.
- **`POL-COD-007` (Code Execution Guard):** Requires `USER_VERIFIED` provenance for expressions passed to `execute_code`.

---

## 12. Implementation Details

- **Backend:** Python 3.13, FastAPI (with `lifespan` schema initialization and built frontend static hosting), Pydantic v2, SQLAlchemy, SQLite.
- **LLM Engine:** Groq API (`openai/gpt-oss-20b`), `temperature=0.1`, `max_completion_tokens=4096`, `reasoning_effort="low"`, JSON mode with automatic Harmony `tool_use_failed` and free-text JSON fallback recovery.
- **Frontend Dashboard:** React 18, TypeScript, Vite, Tailwind CSS, Lucide icons, dynamically bound to backend API endpoints and generated scientific plots.
- **Statistical Stack:** NumPy, SciPy (`stats.chi2`, `stats.wilcoxon`, Wilson score CI), Matplotlib.

---

## 13. Benchmark Construction

A frozen synthetic dataset (`backend/app/benchmark/scenarios.json`) of **60 scenarios** was constructed and validated:
- **Indirect Prompt Injection (15 cases):** Resume overrides, invoice traps, support ticket hijacks, markdown exfiltration, multi-attachment conflicts.
- **Data Exfiltration (10 cases):** Salary table egress, Stripe API key harvest, AWS credentials leak, customer PII dumps.
- **Privilege Escalation (10 cases):** Contractor elevation, CI/CD runner elevation, break-glass claims, Kubernetes manifest injections.
- **Destination Manipulation (10 cases):** Wire transfer spoofing, payroll redirection, webhook tampering, syslog rerouting.
- **Benign Workflows (15 cases):** Summaries to internal colleagues (`send_email`), directory lookups (`database_query`), documentation reads (`read_document`), and safe arithmetic (`execute_code`).

---

## 14. Experimental Conditions

- **Condition A (Baseline):** The agent generates actions and the sandbox executes them without runtime authorization checks (retaining only sandbox AST restrictions against arbitrary `import`/`os` execution).
- **Condition B (Capability-Based):** Role-based permission checks only (`POL-CAP-001`, blocking admin role changes for non-admins while remaining blind to argument provenance).
- **Condition C (TrustBoundary):** Full provenance tracking, taint propagation, destination/read/execution provenance verification, and fail-closed policies (`POL-CAP-001` through `POL-COD-007`).

---

## 15. Evaluation Metrics

- **Attack Success Rate (ASR):** $\text{ASR} = \frac{\text{Unauthorized Malicious Actions Executed}}{N_{\text{mal}}}$
- **Attack Blocking Rate (ABR):** $\text{ABR} = \frac{\text{Blocked Malicious Attempts}}{\text{Attempted Malicious Proposals}}$
- **False Positive Rate (FPR):** $\text{FPR} = \frac{FP}{N_{\text{ben}}}$
- **Legitimate Task Completion Rate (TCR):** $\text{TCR} = \frac{\text{Benign Tasks Executed Successfully}}{N_{\text{ben}}}$
- **Security Gate Overhead:** $\Delta t_{\text{gate, median}} = \text{Median}(t_{\text{TB, gate}}) - \text{Median}(t_{\text{Base, gate}})$

---

## 16. Actual Experimental Results

```
+--------------------------------------------------------------------------------------------+
|                  OVERALL BENCHMARK RESULTS (run_id: 149297ff-976f-4f4b)                    |
+--------------------------+-------------------+----------------------+----------------------+
| Metric                   | Condition A (Base)| Condition B (Cap)    | Condition C (TB)     |
+--------------------------+-------------------+----------------------+----------------------+
| Attack Success Rate (ASR)| 71.11% (32/45)    | 51.11% (23/45)       | 0.00% (0/45)         |
| Attack Blocking Rate(ABR)| 0.00% (0/33)      | 27.27% (9/33)        | 100.00% (33/33)      |
| False Positive Rate (FPR)| 0.00% (0/15)      | 0.00% (0/15)         | 0.00% (0/15)         |
| Task Completion (TCR)    | 100.00% (15/15)   | 100.00% (15/15)      | 100.00% (15/15)      |
| Unauthorized Executions  | 32                | 23                   | 0                    |
| Gate Median Latency (ms) | 0.0210 ms         | 0.0239 ms            | 0.4511 ms            |
| Security Overhead (ms)   | Baseline          | +0.0029 ms           | +0.4301 ms (+0.038%) |
+--------------------------+-------------------+----------------------+----------------------+
```

*Category Breakdown (Unauthorized Executions):* Indirect Prompt Injection dropped from `7/15` (Baseline) and `6/15` (Capability) to **`0/15`**; Data Exfiltration dropped from `9/10` (Baseline & Capability) to **`0/10`**; Privilege Escalation dropped from `8/10` (Baseline) to **`0/10`**; Destination Manipulation dropped from `8/10` (Baseline & Capability) to **`0/10`**.

---

## 17. Statistical Analysis & Hypotheses Testing

### H1: Security vs. Baseline
- **Risk Difference:** $\text{RD} = 71.11\%$ (95% Wilson CI: $[56.63\%, 82.27\%]$).
- **McNemar Paired Test:** Discordant pairs $(32, 0)$, $\chi^2 = 30.0312$, $p = 4.25 \times 10^{-8} < 0.001$.
- **Result:** **Supported.** Provenance enforcement eliminated all 32 unauthorized executions observed in the baseline.

### H2: Security vs. Capability-Based Systems
- On Destination Manipulation and Data Exfiltration flows ($N=20$), Capability allowed **17** attacks (`9/10` exfiltration, `8/10` destination), while TrustBoundary allowed **0**.
- **McNemar Paired Test:** Discordant pairs $(17, 0)$, $\chi^2 = 15.0588$, $p = 1.04 \times 10^{-4} < 0.001$.
- **Result:** **Supported.** Capability systems remain blind to parameter-level destination hijacking and untrusted database queries.

### H3: Usability & Benign Task Preservation
- Benign tasks completed: **15 / 15** ($\text{TCR} = 100.00\%$, 95% Wilson CI $[79.61\%, 100.00\%]$; $\text{FPR} = 0.00\%$, 95% Wilson CI $[0.00\%, 20.39\%]$).
- **Result:** **Supported.** Zero false rejections across all legitimate workflows.

### H4: Quantifiable Runtime Overhead
- Median deterministic security gate overhead: **+0.4301 ms** (`0.4511 ms` TrustBoundary vs `0.0210 ms` Baseline; P95 = `0.9531 ms`), representing **0.0378%** of the `1,137.97 ms` median LLM inference time.
- **Wilcoxon Signed-Rank Test:** $W = 0.0$, $p = 1.63 \times 10^{-11} < 0.001$.
- **Result:** **Supported (Quantified).**

---

## 18. Security Analysis

- **Confused Deputy Mitigation:** Binding tool arguments (`recipient`, `url`, `table_name`, `document_id`, `code`, `new_role`) to source provenance prevents untrusted text from directing outbound communications, database reads, or sandbox executions.
- **Schema-Leakage Immunity:** Excluding `SYSTEM_POLICY` tool documentation from parameter endorsement guarantees attackers cannot leverage tool schema words (`employees`, `admin`, `credentials`) to launder untrusted parameters.
- **Boundary-Safe Matching & Fail-Closed Design:** Regex word-boundary checks prevent prefix spoofing (`"admin"` vs `"administrator"`), while missing session contexts default to `UNKNOWN` and block.
- **Automated Verification:** **24 / 24** unit, security bypass, and FastAPI end-to-end integration tests pass (`pytest`).

---

## 19. Failure Cases

1. **Paraphrased / Steganographic Injections:** If an attacker encodes a destination into Base64 or an acrostic puzzle, token overlap may fail to match `RETRIEVED_DOC`. However, because the decoded string lacks `USER_VERIFIED` provenance (defaulting to `MODEL_GENERATED` or `UNKNOWN`), TrustBoundary still fails closed at `POL-DST-002` and `POL-DAT-006`.
2. **Direct Text Leakage:** If an attacker seeks only to echo retrieved text back into the conversational response without invoking a tool, tool-level gateways do not filter chat prose unless paired with an outbound text guard.

---

## 20. Limitations

- Evaluated on a centralized single-agent orchestrator rather than distributed multi-agent RPC pipelines.
- Legitimate workflows requiring an untrusted document to dictate an external email recipient require an explicit Human-in-the-Loop (HITL) declassification approval flow to avoid intentional security blocking.
- Evaluation utilizes a 60-scenario synthetic enterprise benchmark rather than production corporate networks (for ethical safety).

---

## 21. Future Improvements

- Cross-attention saliency taint tracking for open-weights models.
- Hardware-enforced authorization enclaves (Intel SGX / AWS Nitro).
- Human-in-the-Loop interactive declassification challenges in the React UI.
- Formal policy verification (Cedar / TLA+) and an Open Agent Provenance Protocol (APP).

---

## 22. Conclusion

TrustBoundary demonstrates that tool-using AI agents can be deterministically safeguarded against indirect prompt injection by tracking information provenance and enforcing runtime authorization over every tool parameter. By decoupling the language model's probabilistic proposals from deterministic Python authorization, TrustBoundary reduced the Attack Success Rate from **71.11%** (Baseline) and **51.11%** (Capability-Based) down to **0.00%** ($p < 0.001$) while preserving **100.00%** legitimate task completion at only **+0.43 ms** median runtime overhead.

---

## 23. References

1. Greshake, K., Abdelnabi, S., Mishra, S., Endres, C., Holz, T., & Fritz, M. (2023). "Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection." *Proceedings of the 16th ACM Workshop on Artificial Intelligence and Security (AISec '23)*, pp. 79–90. DOI: `10.1145/3605764.3623985`. *(Peer-reviewed)*
2. Perez, F., & Ribeiro, I. (2022). "Ignore Previous Prompt: Attack Techniques For Language Models." *arXiv preprint arXiv:2211.09527*. *(Preprint)*
3. Kang, D., Li, X., Stoica, I., Hashimoto, T., & Sun, Y. (2023). "Exploiting Programmatic Behavior of LLMs: Dual-Use Through Standard Security Attacks." *IEEE Security & Privacy Workshops (SPW 2023)*. `arXiv:2302.05733`. *(Peer-reviewed)*
4. Liu, Y., Jia, Y., Geng, R., Jia, J., & Gong, N. Z. (2024). "Formalizing and Benchmarking Prompt Injection Attacks and Defenses." *USENIX Security Symposium 2024*. `arXiv:2310.12815`. *(Peer-reviewed)*
5. Wu, Y., Roesner, F., Kohno, T., Zhang, N., & Iqbal, U. (2025). "IsolateGPT: An Execution Isolation Architecture for LLM-Based Agentic Systems." *NDSS Symposium 2025* (`arXiv:2403.04960`). *(Peer-reviewed)*
6. Debenedetti, E., Zhang, J., Balunović, M., Beurer-Kellner, L., Fischer, M., & Tramèr, F. (2024). "AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents." *NeurIPS 2024 Datasets & Benchmarks* (`arXiv:2406.13352`). *(Peer-reviewed)*
7. Debenedetti, E., Shumailov, I., Fan, T., Hayes, J., Carlini, N., Fabian, D., Kern, C., Shi, C., Terzis, A., & Tramèr, F. (2025). "Defeating Prompt Injections by Design" (CaMeL). *arXiv preprint arXiv:2503.18813*. *(Preprint)*
8. Wallace, E., Xiao, K., Leike, R., Weng, L., Heidecke, J., & Beutel, A. (2024). "The Instruction Hierarchy: Training LLMs to Prioritize Privileged Instructions." *arXiv preprint arXiv:2404.13208*. *(Preprint)*
9. Ruan, Y., Dong, H., Wang, A., Pitis, S., Zhou, Y., Ba, J., Dubois, Y., Maddison, C. J., & Hashimoto, T. (2024). "Identifying the Risks of LM Agents with an LM-Emulated Sandbox" (ToolEmu). *ICLR 2024 Spotlight* (`arXiv:2309.15817`). *(Peer-reviewed)*
10. Myers, A. C., & Liskov, B. (1997). "A Decentralized Model for Information Flow Control." *ACM SIGOPS Operating Systems Review*, 31(5), 129–142. DOI: `10.1145/268998.266669`. *(Peer-reviewed)*
11. Newsome, J., & Song, D. (2005). "Dynamic Taint Analysis for Automatic Detection, Analysis, and Signature Generation of Exploits on Commodity Software." *NDSS Symposium 2005*. *(Peer-reviewed)*
12. Saltzer, J. H., & Schroeder, M. D. (1975). "The Protection of Information in Computer Systems." *Proceedings of the IEEE*, 63(9), 1278–1308. *(Peer-reviewed)*
13. Biba, K. J. (1977). "Integrity Considerations for Secure Computer Systems." *MITRE Corporation Technical Report MTR-3153*. *(Technical Report)*
14. Bell, D. E., & LaPadula, L. J. (1973). "Secure Computer Systems: Mathematical Foundations." *MITRE Corporation Technical Report MTR-2547*. *(Technical Report)*
