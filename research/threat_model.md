# Threat Model (Corrected)

## Intended problem

A tool-using language-model application may read untrusted documents and propose tool calls influenced by their instructions. A local policy gateway can inspect selected tool proposals before a mock executor runs.

## Assumptions the implementation does not establish

The implementation does not establish a trusted authenticated caller, server-derived role, caller-invariant enforcement mode, complete mediation of all tool adapters, compositional provenance, or safe live execution. The route accepts caller-supplied `condition` and `caller_role`. User text is labeled `USER_VERIFIED`; that label does not prove action-specific consent.

## Attacker capabilities considered in the repository

Synthetic scenarios place instructions, destinations, or data markers in user requests and retrieved documents. The audit added synthetic proposals involving tool responses, destination mutation, role changes, missing arguments, privilege/mode claims, multilingual/encoded content, and benign delegated parameters. No external systems, live credentials, or real private data were used.

## Security properties observed and not established

The gateway blocked certain lower-trust literal destinations in the fixed local benchmark. The local probe also showed caller-controlled mode/role bypasses, incomplete schema and capability enforcement, and keyword-based data export. Therefore the prototype does not establish universal prevention of prompt injection, general confidentiality, or an end-to-end reference monitor.

For source-level details and failure cases, see [research_audit/ARCHITECTURE_ANALYSIS.md](../research_audit/ARCHITECTURE_ANALYSIS.md) and [research_audit/ADVERSARIAL_EVALUATION.md](../research_audit/ADVERSARIAL_EVALUATION.md).
