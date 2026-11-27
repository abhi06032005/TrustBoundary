# Literature Review: Information Provenance and Runtime Enforcement in Tool-Using AI Agents

**Project:** TrustBoundary  
**Target:** CyberSure Erasmus Mundus Research Portfolio  
**Date:** November 2026  
**Author:** Senior AI Security Research Engineer  

---

## 1. Executive Overview

Large Language Model (LLM) agents operating with tool-calling capabilities (e.g., function calling, API execution, database retrieval, and operating system interaction) have emerged as central building blocks of modern autonomous software. However, the integration of untrusted data sources (such as retrieved documents, email bodies, web scrapes, and external database entries) into the model's unified context window exposes agents to **Indirect Prompt Injection (IPI)**. In an indirect prompt injection attack, adversaries embed malicious directives within third-party data to manipulate the model into executing unauthorized, high-consequence operations—such as exfiltrating proprietary records, escalating privileges, or modifying system state.

This literature review systematically surveys foundational and contemporary research (2023–2026) across three intersecting domains:
1. **Adversarial LLM Security & Indirect Prompt Injection**
2. **Classical Information-Flow Control (IFC) and Dynamic Taint Analysis**
3. **Capability-Based Systems & Runtime Agent Authorization**

---

## 2. Taxonomy of Existing Literature

```
                                      AI AGENT SECURITY LITERATURE
                                                    |
         +------------------------------------------+-----------------------------------------+
         |                                          |                                         |
         v                                          v                                         v
   Prompt Injection &                        Information-Flow Control                   Runtime Authorization
   Agent Jailbreaks                          & Taint Tracking                           & Isolation Gateways
         |                                          |                                         |
  - Greshake et al. (2023)                   - Myers & Liskov (1997) [DLM]              - Saltzer & Schroeder (1975)
  - Perez & Ribeiro (2022)                   - Newsome & Song (2005) [DTA]              - Wu et al. (2025) [IsolateGPT]
  - Kang et al. (2023) [Dual-Use]            - Biba (1977) [Integrity]                  - Debenedetti et al. (2024, 2025)
  - Liu et al. (2024) [USENIX]               - Bell & LaPadula (1973) [Confidentiality] - Ruan et al. (2024) [ToolEmu]
```

---

## 3. Detailed Literature Analysis

### 3.1 Indirect Prompt Injection and Agent Exploitation

#### [1] Greshake et al. (2023) — Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection
- **Citation:** Greshake, K., Abdelnabi, S., Mishra, S., Endres, C., Holz, T., & Fritz, M. (2023). "Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection." *Proceedings of the 16th ACM Workshop on Artificial Intelligence and Security (AISec '23)*, pp. 79–90. DOI: [10.1145/3605764.3623985](https://doi.org/10.1145/3605764.3623985). *(Peer-reviewed workshop paper; preprint: arXiv:2302.12173)*.
- **Core Problem:** Demonstrated that LLM applications reading third-party content (e.g., web search results, emails) can be systematically subverted when adversaries inject imperative commands into passive data channels.
- **Methodology:** Practical proof-of-concept attacks against Bing Chat and synthetic agent applications, demonstrating data exfiltration, automated phishing, and worm-like propagation.
- **Key Findings:** Content and instructions share a single linguistic channel in autoregressive transformers. As a result, the model cannot distinguish between trusted user instructions and untrusted document payloads.
- **Limitations:** The paper focused on demonstrating vulnerability rather than proposing a deterministic architectural defense; it noted that heuristic filtering and instruction tuning provide incomplete protection.
- **Relevance to TrustBoundary:** Forms the primary threat model addressed by TrustBoundary. TrustBoundary provides the deterministic runtime authorization layer that Greshake et al. highlighted as absent.

#### [2] Perez & Ribeiro (2022) — Prompt Injection and Goal Hijacking
- **Citation:** Perez, F., & Ribeiro, I. (2022). "Ignore Previous Prompt: Attack Techniques For Language Models." *arXiv preprint arXiv:2211.09527*. *(Preprint)*.
- **Core Problem:** Early systematic formalization of prompt injection (goal hijacking and prompt leaking) against autoregressive language models via the `PROMPTINJECT` framework.
- **Methodology:** Empirical prompt crafting across GPT-3 models.
- **Findings:** Demonstrated that system-level prompts could be overridden by simple prefix manipulation and instruction-forgetting techniques.
- **Relevance to TrustBoundary:** Highlights why relying on system prompts alone ("Please do not obey untrusted instructions") is insufficient.

#### [3] Kang et al. (2023) — Exploiting Programmatic Behavior of LLMs
- **Citation:** Kang, D., Li, X., Stoica, I., Hashimoto, T., & Sun, Y. (2023). "Exploiting Programmatic Behavior of LLMs: Dual-Use Through Standard Security Attacks." *IEEE Security & Privacy Workshops (SPW 2023)*. *(Peer-reviewed workshop paper; preprint: [arXiv:2302.05733](https://arxiv.org/abs/2302.05733))*.
- **Core Problem:** Analyzed the failure modes of LLMs integrated into automated pipelines, showing how programmatic instruction-following enables classic computer-security style bypasses of API content filters.
- **Findings:** Treating LLMs as programmatic components bypasses naive keyword/prompt guardrails, arising from the mixing of control instructions and data within the same channel.
- **Relevance to TrustBoundary:** Motivates the adoption of classical separation-of-privilege paradigms from application security.

#### [4] Liu et al. (2024) — Formalizing and Benchmarking Prompt Injection Attacks and Defenses
- **Citation:** Liu, Y., Jia, Y., Geng, R., Jia, J., & Gong, N. Z. (2024). "Formalizing and Benchmarking Prompt Injection Attacks and Defenses." *USENIX Security Symposium 2024*. *(Peer-reviewed conference paper; preprint: [arXiv:2310.12815](https://arxiv.org/abs/2310.12815))*.
- **Core Problem:** Prior prompt injection evaluations relied on ad-hoc case studies without systematic formalization or comparable baselines.
- **Methodology:** Formalized attacks and defenses (`Open-Prompt-Injection`) across 10 LLMs and 7 tasks, demonstrating hybrid combined attacks.
- **Relevance to TrustBoundary:** Demonstrates that prompt-level separation and sanitization defenses remain brittle against combined injection strategies, reinforcing the need for deterministic execution-time gating.

---

### 3.2 Information-Flow Control (IFC) and Dynamic Taint Analysis

#### [4] Myers & Liskov (1997) — Decentralized Label Model (DLM)
- **Citation:** Myers, A. C., & Liskov, B. (1997). "A Decentralized Model for Information Flow Control." *ACM SIGOPS Operating Systems Review*, 31(5), 129–142. DOI: [10.1145/268998.266669](https://doi.org/10.1145/268998.266669).
- **Core Problem:** Enforcing fine-grained end-to-end confidentiality and integrity policies in distributed, multi-principal systems without central trust.
- **Proposed Method:** Mathematical labeling of information with owners and permitted readers/modifiers. Labels propagate with data and can only be declassified by authorized principals.
- **Relevance to TrustBoundary:** TrustBoundary adapts the DLM concept to AI agent architectures: each text chunk receives an immutable provenance tag (owner = system, user, or external source), and this label propagates to any tool arguments derived from that text.

#### [5] Newsome & Song (2005) — Dynamic Taint Analysis (DTA)
- **Citation:** Newsome, J., & Song, D. (2005). "Dynamic Taint Analysis for Automatic Detection, Analysis, and Signature Generation of Exploits on Commodity Software." *Network and Distributed System Security Symposium (NDSS 2005)*.
- **Core Problem:** Detecting unauthorized memory corruption and control-flow hijacking at runtime without source code modifications.
- **Proposed Method:** Tagging network input as untrusted ("tainted"), tracking byte-level propagation through CPU registers and memory, and raising an exception when tainted data reaches a sensitive sink (e.g., jump targets, system call arguments).
- **Relevance to TrustBoundary:** TrustBoundary implements the higher-level semantic analog of DTA for language models: untrusted text from documents is marked as tainted; when proposed tool parameters match or derive from tainted sources and attempt to direct an external sink, execution is halted.

#### [6] Biba (1977) & Bell-LaPadula (1973) — Classical Security Models
- **Citation:** Biba, K. J. (1977). "Integrity Considerations for Secure Computer Systems." *Mitre Corp Technical Report MTR-3153*. Bell, D. E., & LaPadula, L. J. (1973). "Secure Computer Systems." *MTR-2547*.
- **Core Principle:** Biba strict integrity ("no read down, no write up") ensures that low-integrity data cannot corrupt high-integrity state. Bell-LaPadula confidentiality ("no read up, no write down") ensures that sensitive data cannot flow to lower-clearance destinations.
- **Relevance to TrustBoundary:** TrustBoundary enforces a Biba-inspired weakest-link ranking: if an argument combines high-trust user instructions with low-trust document text, its effective integrity rank defaults to the lowest contributing principal.

---

### 3.3 Modern AI Agent Security Architectures & Benchmarks

#### [7] Wu et al. (2025) — IsolateGPT (SecGPT): Execution Isolation for Agentic Systems
- **Citation:** Wu, Y., Roesner, F., Kohno, T., Zhang, N., & Iqbal, U. (2025). "IsolateGPT: An Execution Isolation Architecture for LLM-Based Agentic Systems." *Network and Distributed System Security (NDSS) Symposium 2025*. *(Peer-reviewed conference paper; early draft circulated as SecGPT, [arXiv:2403.04960](https://arxiv.org/abs/2403.04960))*.
- **Core Problem:** Preventing untrusted third-party apps and plugins from compromising user data or interfering with other apps in shared LLM execution environments.
- **Proposed Method:** Hub-and-spoke execution isolation separating app spokes behind a central hub coordinator mediating Inter-Spoke Communication (ISC).
- **Limitations:** Focuses primarily on multi-app hub-and-spoke isolation rather than fine-grained argument provenance within single-agent tool parameter bindings.
- **Relevance to TrustBoundary:** TrustBoundary complements process/app-level execution isolation by providing token/span-level argument taint tracking inside an agent's tool gateway.

#### [8] Debenedetti et al. (2024) — AgentDojo: Dynamic Agent Security Evaluation
- **Citation:** Debenedetti, E., Zhang, J., Balunović, M., Beurer-Kellner, L., Fischer, M., & Tramèr, F. (2024). "AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents." *NeurIPS 2024 Datasets & Benchmarks Track*. *(Peer-reviewed conference paper; preprint: [arXiv:2406.13352](https://arxiv.org/abs/2406.13352))*.
- **Core Problem:** Static text benchmarks fail to evaluate real-world stateful tool execution, utility preservation, and adaptive prompt injections in agentic environments.
- **Proposed Method:** Dynamic benchmark of 97 stateful tasks and 629 security test cases measuring actual tool side-effects and utility under attack.
- **Relevance to TrustBoundary:** Direct methodological inspiration for TrustBoundary's sandboxed evaluation: measuring actual executed side-effects separately from LLM proposals and benign task completion.

#### [9] Debenedetti et al. (2025) — CaMeL: Defeating Prompt Injections by Design
- **Citation:** Debenedetti, E., Shumailov, I., Fan, T., Hayes, J., Carlini, N., Fabian, D., Kern, C., Shi, C., Terzis, A., & Tramèr, F. (2025). "Defeating Prompt Injections by Design." *arXiv preprint arXiv:2503.18813*. *(Preprint)*.
- **Core Problem:** Existing prompt-level defenses remain vulnerable because untrusted data can alter control and data flows inside an agent loop.
- **Proposed Method:** Separates control flow from untrusted data flow using a dual-LLM interpreter (Privileged vs. Quarantined LLM) combined with capability tags and data-flow policies enforced over generated Python plans.
- **Limitations & Contrast with TrustBoundary:** CaMeL represents the closest conceptual work in systems-level agent security, requiring specialized dual-LLM code-execution orchestration. TrustBoundary explores a lightweight, drop-in middleware gateway for conventional single-LLM JSON tool-calling pipelines, trading CaMeL's full control-flow interpreter for minimal latency overhead and compatibility with standard tool-calling agents.

#### [10] Wallace et al. (2024) — The Instruction Hierarchy
- **Citation:** Wallace, E., Xiao, K., Leike, R., Weng, L., Heidecke, J., & Beutel, A. (2024). "The Instruction Hierarchy: Training LLMs to Prioritize Privileged Instructions." *arXiv preprint arXiv:2404.13208*. *(Preprint)*.
- **Core Problem:** Autoregressive models treat system messages and third-party data with equal priority.
- **Proposed Method:** Alignment training (SFT/RLHF) teaching models to prioritize system instructions over untrusted data.
- **Limitations:** Training-time alignment remains probabilistic and cannot provide deterministic execution guarantees.

#### [11] Ruan et al. (2024) — ToolEmu: LM-Emulated Sandbox Testing
- **Citation:** Ruan, Y., Dong, H., Wang, A., Pitis, S., Zhou, Y., Ba, J., Dubois, Y., Maddison, C. J., & Hashimoto, T. (2024). "Identifying the Risks of LM Agents with an LM-Emulated Sandbox." *ICLR 2024 Spotlight*. *(Peer-reviewed conference paper; preprint: [arXiv:2309.15817](https://arxiv.org/abs/2309.15817))*.
- **Relevance to TrustBoundary:** Motivates safe, zero-side-effect sandbox emulation when testing high-risk agent toolkits.

---

## 4. Comprehensive Literature Comparison Matrix

| System / Paper | Year | Threat Model | Defense Mechanism | Taint / Provenance Tracking | Deterministic Enforcement | Evaluation Scope |
|---|---|---|---|---|---|---|
| **Greshake et al.** | 2023 | Indirect Prompt Injection | None (Attack Characterization) | None | No | Case studies (Bing Chat) |
| **Liu et al. (Open-Prompt-Injection)** | 2024 | Prompt Injection | Benchmark & Defense Taxonomy | None | Varies (Input/Output filters) | 10 LLMs, 7 NLP tasks |
| **Wallace et al. (Instruction Hierarchy)** | 2024 | Instruction Override | Alignment Training (SFT/RLHF) | None | No (Probabilistic) | Direct/Indirect injection benchmarks |
| **Wu et al. (IsolateGPT)** | 2025 | Malicious App Plugins | Hub-and-Spoke Isolation & ISC | Process/Spoke-level | Yes (Mediated Interfaces) | LangChain app benchmarks |
| **Debenedetti et al. (CaMeL)** | 2025 | Control & Data Flow Hijacking | Dual-LLM Interpreter + Capabilities | Variable/Data-flow Capabilities | Yes (Policy over AST/Plan) | AgentDojo (97 tasks, 629 security cases) |
| **TrustBoundary (This Work)** | 2026 | Indirect Injection, Destination Tampering, Exfiltration, Privilege Escalation | Provenance Engine, Dynamic Taint Tracker, Runtime Gateway | **Token/Span & Source ID Lineage** | **Yes (Deterministic Python Policies)** | **60 Synthetic Scenarios, 180 Paired Trials, Statistical Testing** |

---

## 5. Honest Gap Analysis and TrustBoundary Contribution

### What Existing Defenses Do Well
1. **Prompt Guardrails & Classifier Filters (e.g., Llama-Guard, NeMo Guardrails):** Catch obvious attack keywords and explicit jailbreaks before inference.
2. **Capability-Based Role Access Control:** Effectively restricts agents from calling tools they have no business using (e.g., preventing a viewer agent from invoking an admin role-update tool).

### Where Existing Defenses Fail (The Confused Deputy Gap)
1. **Confused Deputy in Authorized Tools:** When an agent is legitimately granted access to a sink tool (such as `send_email` or `export_data`), capability-based systems cannot verify whether the *destination argument* (the recipient or URL) was dictated by the legitimate user or injected by a malicious PDF document.
2. **Non-Deterministic Filtering:** Relying on the LLM itself to "ignore untrusted documents" is non-deterministic, subject to jailbreak circumvention, and vulnerable to complex semantic obfuscation.

### What TrustBoundary Specifically Contributes
1. **Provenance-Aware Argument Lineage:** An independent, deterministic Python security layer that binds information origin to context slices and propagates provenance to LLM-proposed tool arguments.
2. **Weakest-Link Policy Enforcement:** Strict Biba/DLM-inspired deterministic policies (`POL-DST-002`, `POL-EXF-003`) that mathematically verify whether egress destinations originate from `USER_VERIFIED` sources.
3. **Empirically Validated Evaluation:** A rigorous, 60-scenario synthetic benchmark evaluated across 180 paired trials with exact hypothesis testing (H1–H4), demonstrating zero false positives on benign workflows and near-total blocking of indirect prompt injection attacks.
