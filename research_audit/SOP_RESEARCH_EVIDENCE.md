# CYBERSURE Application: Verified Research Evidence

**Applicant evidence only.** This document is deliberately limited to what the repository and local audit support. It does not claim deployment, user impact, a novel defense, or a security guarantee.

## Evidence-based answers

### What exactly did I build?

A Python prototype that assigns trust labels to user text and retrieved documents, heuristically matches tool arguments to those sources, applies fixed authorization rules, and executes permitted proposals in a local mock-tool environment.

### What motivated the research?

The risk that instructions embedded in third-party content can influence a tool-using language-model agent to propose actions the user did not intend, such as changing a destination or exporting synthetic data.

### What research question did I investigate?

Whether a deterministic provenance-aware policy gateway can reduce unauthorized simulated tool execution compared with a baseline and a capability-rule condition on a fixed synthetic benchmark.

### What was the experimental methodology?

The repository contains 60 synthetic scenarios: 45 attack-labeled and 15 benign. One cached proposal per scenario was replayed under baseline, capability, and TrustBoundary conditions, for 180 serialized condition rows. I independently recalculated metrics from trial-level JSON. I also wrote 21 attack probes and 10 benign lookalikes and evaluated pre-constructed synthetic proposals against the unchanged local gateway and mock executor, without model or network calls.

### What was the strongest verified finding?

In that specific cached benchmark, the gateway blocked all 33 proposals marked malicious by the benchmark's heuristic, producing 0 unauthorized simulated executions among 45 attack-labeled scenarios. The 95% Wilson interval for 0/45 extends to 7.9%, and the proposals were reused across conditions, so this is evidence about a fixed sample, not a general guarantee.

### What unexpected result or failure did the experiments reveal?

The held-out gateway probe allowed several actions under caller-supplied admin or baseline settings, accepted an egress action from a viewer role, and permitted keywordless synthetic internal data to an external destination. It also blocked one benign workflow that delegated recipient selection to a retrieved document. These outcomes exposed the distinction between tracking where a value came from and authorizing the action that uses it.

### What did I learn about security assurance?

A favorable attack-blocking percentage is meaningful only if the identity boundary, policy coverage, outcome labels, execution model, and uncertainty are also sound. Provenance labels do not prove consent, a deterministic check can be deterministically incomplete, and zero observed failures in a small benchmark does not establish universal security.

### What remains scientifically unresolved?

Whether a complete, authenticated, task-scoped policy can preserve legitimate delegated workflows while preventing adaptive attacks across multiple models, multi-step tool interactions, transformations, and tool-result feedback. The present artifact does not test those questions.

### Why would formal cybersecurity and research-methods training help?

The project raised questions about threat modeling, reference monitors, authorization semantics, information-flow control, secure runtime boundaries, benchmark design, statistical uncertainty, and reproducibility. Training in systems security and rigorous experimental design would help turn the prototype's observed gaps into precise properties and a testable research plan.

### What is a logical master's thesis extension?

Design and evaluate task-scoped authorization for tool-using agents that represents authenticated principal, task intent, action, destination, source lineage, and explicit declassification separately. Implement it in a stateful synthetic environment with adaptive held-out attacks and legitimate delegated tasks; compare against baseline and existing agent defenses with independent outcome labels, multiple models, repetitions, and utility measures.

### Connection to the stated CYBERSURE and KTH preference

The project surfaced systems-level questions: whether the API knows who is acting, whether a tool destination is authorized, and whether every operation is mediated. For the stated CYBERSURE application and KTH Networks and Systems Security preference, a grounded motivation is to learn how to specify, implement, and evaluate these controls in networked software systems. This is a forward-looking study goal, not a result already established by the prototype.

## A research insight worth emphasizing

The most interesting finding is not the observed 0/45. It is that **origin and authorization answer different questions**. A string may be present in a user request without the user authorizing a particular sensitive action; a legitimate task may rely on a destination found in an external document. Treating provenance as consent either misses attacks or blocks valid work. A security policy should represent action-specific authority and data lineage as separate facts.

## Three factual descriptions

### Academic CV — 50 words

Built TrustBoundary, a Python prototype that labels user and retrieved text, heuristically matches tool arguments, and applies policy checks before simulated execution. Recalculated a 60-scenario benchmark and ran 31 held-out probes. Results exposed authorization gaps, uncertainty limits, and a distinction between data origin and action-specific user consent in agent security.

### Statement of purpose — 80 words

I built TrustBoundary, a Python prototype that checks model-proposed tool calls using heuristic source attribution and deterministic rules before invoking mock tools. I independently recalculated its 60-scenario benchmark, where the same cached proposal was replayed across three conditions, and designed 31 synthetic held-out probes without model or network access. The audit found blocked attacks and authorization failures, including caller-controlled roles and a delegated workflow that was blocked. This taught me that data provenance alone cannot establish consent for an action.

### Research portfolio — 150 words

TrustBoundary is my Python research prototype for examining how untrusted content can influence tool-using language-model agents. It labels user requests and retrieved documents, heuristically matches proposed tool arguments to those sources, and applies deterministic rules before a mock executor runs. I carefully audited the source, Git history, documentation, and trial-level JSON, preserving the repository manifest and prior results. The benchmark contains 60 synthetic scenarios; one cached proposal per scenario was replayed under three conditions, yielding 180 records but only 60 distinct proposals. Recalculation found zero unauthorized simulated executions among 45 attack-labeled cases in the TrustBoundary condition, with a 95% Wilson upper bound of 7.9%. I evaluated 21 attack probes and 10 benign lookalikes against the unchanged local gateway. The probes exposed caller-controlled role and mode settings, incomplete capability and schema checks, keyword-based data-loss rules, and one blocked delegated task. This shifted my focus toward action-specific authorization and evidence-backed security assurance.
