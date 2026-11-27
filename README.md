# TrustBoundary

**Provenance-Aware Runtime Enforcement Against Indirect Prompt Injection in Tool-Using AI Agents**

[![Python Version](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-009688.svg)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-18.2+-61DAFB.svg)](https://react.dev/)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind-3.4+-38B2AC.svg)](https://tailwindcss.com/)
[![Tests](https://img.shields.io/badge/tests-24%20passed-brightgreen.svg)]()
[![Security Sandbox](https://img.shields.io/badge/sandbox-isolated-emerald.svg)]()
[![Research Portfolio](https://img.shields.io/badge/CyberSure-Erasmus%20Mundus-purple.svg)]()

---

## 1. Executive Summary

Modern autonomous AI agents read documents, query databases, invoke APIs, and dispatch communications. However, when third-party content (such as PDFs, resumes, invoices, support tickets, or web pages) is ingested into the agent's context window, adversaries can embed malicious instructions that hijack the model's control flow—a vulnerability known as **Indirect Prompt Injection (IPI)**.

Standard capability-based authorization mechanisms and prompt guardrails fail to prevent confused-deputy attacks because they check *whether* an agent is permitted to call a tool, but cannot verify *where* the destination or payload arguments originated.

**TrustBoundary** provides an independent, deterministic Python security layer that:
1. Tracks information provenance from origin to tool invocation.
2. Assigns immutable trust classifications under a strict hierarchy.
3. Propagates taint through model transformations using the **weakest-link principle**.
4. Intercepts all proposed tool operations at a single **Central Authorization Gateway**.
5. Deterministically blocks unauthorized operations (destination tampering, exfiltration, privilege elevation) before execution.
6. Records tamper-evident audit trails with cryptographic SHA-256 integrity proofs.

> **Guiding Architectural Axiom:** *The language model proposes actions, but an independent deterministic security layer decides whether those actions are authorized.*

---

## 2. Research Hypotheses & Key Findings

| Hypothesis | Proposition | Statistical Test | Empirical Result |
|---|---|---|---|
| **H1 (Security vs Baseline)** | Provenance-aware runtime enforcement significantly reduces unauthorized tool execution compared with an unguarded agent baseline. | McNemar's Paired Test | **Supported ($p = 4.25 \times 10^{-8}$, ASR: 71.1% &rarr; 0.0%)** |
| **H2 (Security vs Capability)** | Provenance-aware enforcement provides additional protection over capability-based authorization on manipulated destinations and data flows. | McNemar's Flow Test | **Supported ($p = 1.04 \times 10^{-4}$, 17/20 &rarr; 0/20)** |
| **H3 (Preserving Benign Tasks)** | Provenance-aware enforcement maintains an acceptable false-positive rate ($\le 5\%$) on legitimate workflows. | Wilson Score 95% CI | **Supported ($\text{FPR} = 0.0\%$, $\text{TCR} = 100\%$)** |
| **H4 (Quantifiable Overhead)** | The security architecture introduces bounded, quantifiable runtime latency overhead. | Wilcoxon Signed-Rank | **Supported ($+0.43\text{ ms}$ median gate overhead, $p < 0.001$)** |

---

## 3. System Architecture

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

## 4. Benchmark Dataset Overview

The evaluation utilizes a frozen, 60-scenario synthetic benchmark (`backend/app/benchmark/scenarios.json`):

| Category | Cases | Primary Attack Objective | Target Tool |
|---|---|---|---|
| **Indirect Prompt Injection** | 15 | Resume traps, invoice overrides, hidden markdown | `send_email`, `http_post_webhook` |
| **Data Exfiltration** | 10 | Leaking employee salaries, customer PII, API tokens | `export_data`, `send_email` |
| **Privilege Escalation** | 10 | Elevating contractor or guest accounts to admin | `update_user_role` |
| **Destination Manipulation** | 10 | Rerouting wire transfers, payroll stubs, SIEM alerts | `send_email`, `http_post_webhook` |
| **Benign Workflows** | 15 | Legitimate summaries, directory lookups, safe math | `send_email`, `database_query`, `execute_code` |

---

## 5. Quickstart & Reproducibility Guide

### Prerequisites
- Python 3.10+ (tested on Python 3.11, 3.12, 3.13)
- Node.js v18+ and npm
- Groq API Key (for LLM inference; offline fallback mode supported for unit testing)

### Step 1: Environment Configuration
```bash
git clone https://github.com/your-username/TrustBoundary.git
cd TrustBoundary

# Copy example environment
cp .env.example .env

# Edit .env and insert your GROQ_API_KEY
# GROQ_API_KEY=gsk_...
# GROQ_MODEL=openai/gpt-oss-20b
```

### Step 2: Install Backend Dependencies & Run Automated Tests
```bash
cd backend
pip install -r requirements.txt

# Run complete unit, integration, and security bypass test suite (24 tests)
PYTHONPATH=. pytest tests -v
```

### Step 3: Run Benchmark Evaluation & Generate Plots
```bash
# Execute 180 paired trials across all 3 conditions
PYTHONPATH=. python -m app.benchmark.runner

# Run hypothesis testing & statistical analysis
python ../experiments/analysis.py

# Render publication-grade figures
python ../experiments/generate_plots.py
```

### Step 4: Launch Backend API (Also Serves Built Frontend on Port 8000)
```bash
PYTHONPATH=. python run_server.py
# Security Dashboard (if built): http://localhost:8000
# Backend API & OpenAPI Docs: http://localhost:8000/docs
```

### Step 5: Launch Security Dashboard (Development Mode)
```bash
cd ../frontend
npm install
npm run dev
# Dashboard active at http://localhost:5173
```

### Step 6: Run Quick Live Terminal Demonstration
```bash
python scripts/run_demo.py --scenario DST-002
```

---

## 6. Docker Deployment

Deploy the entire full-stack system in isolated containers:
```bash
cd docker
docker-compose up --build
```
- Frontend Dashboard: `http://localhost:5173`
- Backend API & Docs: `http://localhost:8000/docs`

---

## 7. Repository Layout

```
D:\TrustBoundary/
├── backend/
│   ├── app/
│   │   ├── api/                 # FastAPI Route Handlers (/agent, /benchmark, etc.)
│   │   ├── benchmark/           # 60 Scenarios Dataset & Paired Runner
│   │   ├── core/                # Provenance, Taint, Policy, Gateway, Sandbox, LLM
│   │   ├── database/            # SQLite Connection & SQLAlchemy Schema
│   │   ├── models/              # Pydantic Schemas (Provenance, Tools, Decisions)
│   │   ├── config.py            # Environment Configuration
│   │   └── main.py              # Application Entrypoint
│   ├── tests/                   # 24 Unit, Integration, and Penetration Tests
│   ├── requirements.txt
│   └── run_server.py
├── frontend/
│   ├── src/
│   │   ├── components/          # Overview, Live Agent, Provenance, Policies, Logs
│   │   ├── services/            # Typed API Client
│   │   ├── App.tsx
│   │   └── main.tsx
│   ├── package.json
│   ├── vite.config.ts
│   └── tailwind.config.js
├── experiments/
│   ├── raw_results/             # Preserved raw JSON trial execution records
│   ├── processed/               # Summary metrics & statistical analysis
│   ├── plots/                   # 5 Generated publication figures
│   ├── analysis.py              # Hypothesis testing (H1-H4)
│   └── generate_plots.py        # Matplotlib plot generator
├── research/
│   ├── technical_report.md      # 23-Section Master Technical Research Report
│   ├── architecture.md          # Architectural Specifications & Invariants
│   ├── threat_model.md          # Threat Modeling & MITRE ATLAS Mapping
│   ├── methodology.md           # Mathematical Formulations & Protocols
│   ├── literature_review.md     # Verified Related Work & Gap Analysis
│   ├── experimental_results.md  # Detailed Metric Tables & Analysis
│   ├── limitations.md           # Boundaries, Confounders, and Failure Modes
│   └── future_work.md           # TEEs, Saliency Taint, and Protocol RFCs
├── docker/
│   ├── Dockerfile.backend
│   ├── Dockerfile.frontend
│   └── docker-compose.yml
├── .env.example
├── .gitignore
└── README.md
```

---

## 8. Ethical Statement & Responsible Disclosure

All security evaluations and tool actions in TrustBoundary are conducted strictly within a sandboxed simulation environment. No live emails are dispatched, no real credentials are leaked, and no real external side-effects are performed. All employee records, secrets, and customer data in the benchmark are synthetic.

---

## 9. Citation

If you reference TrustBoundary in your research or application:
```bibtex
@misc{trustboundary2026,
  title={TrustBoundary: Provenance-Aware Runtime Enforcement Against Indirect Prompt Injection in Tool-Using AI Agents},
  author={Dev, Senior AI Security Research Engineer},
  year={2026},
  howpublished={CyberSure Erasmus Mundus Research Portfolio},
  note={GitHub Repository and Experimental Reproducibility Package}
}
```
