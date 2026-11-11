# Future Research Directions

**Project:** TrustBoundary  
**Target:** CyberSure Erasmus Mundus Application Research Portfolio  
**Status:** Complete  

---

## 1. Overview

TrustBoundary demonstrates that provenance-aware runtime authorization successfully bridges the gap between probabilistic LLM generation and deterministic application security. As autonomous agents become deeply integrated into critical infrastructure, financial institutions, and healthcare systems, several promising avenues for future research emerge.

---

## 2. High-Priority Research Directions

### 2.1 Attention-Weight & Latent Representation Taint Tracking
Currently, TrustBoundary operates in a black-box or grey-box setting, tracking information flow at the text and token level outside the model. For locally hosted or open-weights models (such as Llama-3, Mistral, or Qwen):
- **Cross-Attention Saliency:** We can compute the gradient or attention-weight attribution matrix during autoregressive decoding to determine the exact mathematical contribution of each input context token to each generated output token:
  $$\alpha_{t, i} = \text{Softmax}\left(\frac{Q_t K_i^T}{\sqrt{d_k}}\right)$$
- **Latent Taint Propagation:** Propagating continuous taint vectors through the transformer layers could enable sub-token provenance tracking, eliminating heuristic string matching entirely.

### 2.2 Hardware-Enforced Authorization Enclaves (TEE)
In hostile deployment environments where even the host operating system or cloud provider may be untrusted:
- **Intel SGX / AWS Nitro Enclaves:** The Provenance Engine, Policy Rules, and Authorization Gateway can be compiled into a secure, hardware-isolated enclave.
- **Cryptographic Attestation:** Every tool execution result could be cryptographically signed by the enclave, proving to downstream APIs that the action satisfied all provenance policies before leaving the boundary.

### 2.3 Standardized Agent Provenance Protocol (APP)
Multi-agent systems require cross-framework interoperability. We propose the development of an open **Agent Provenance Protocol (APP)**:
- Standardized HTTP/gRPC metadata headers:
  ```http
  X-Agent-Provenance-ID: 7a9f2b8c-44e1-4c92-9b21-4f81014e3b12
  X-Agent-Provenance-Trust: USER_VERIFIED
  X-Agent-Provenance-Lineage: sha256:e3b0c442... -> sha256:8f14e45...
  X-Agent-Integrity-Sig: MEYCIQC...
  ```
- Native integrations for modern agent orchestration frameworks including LangChain, LlamaIndex, AutoGen, and CrewAI.

### 2.4 Human-in-the-Loop (HITL) Verifiable Declassification
When an operation requires untrusted data to control a destination (such as a legitimate user requesting: *"Email the vendor at the address listed in this PDF"*):
- Rather than an outright block, the Authorization Gateway can issue a **Declassification Challenge**.
- The user dashboard displays an interactive provenance graph highlighting the exact untrusted text chunk that supplied the destination parameter, allowing informed, cryptographically logged user clearance.

### 2.5 Formally Verified Policy Specifications
While our Python policies are deterministic, future iterations could express security rules in formally verified specification languages (such as Cedar or TLA+):
- Mathematical proofs that no execution trace can violate confidentiality or integrity invariants.
- Automated static policy conflict detection.
