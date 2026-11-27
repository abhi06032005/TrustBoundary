"""Deterministic Policy Engine for TrustBoundary.

Evaluates proposed tool operations against capability policies, taint tracking criteria,
destination restrictions, and data-loss prevention rules.
"""

from typing import Dict, List, Optional, Any, Tuple
from datetime import datetime, timezone

from app.models.policy import (
    PolicyRule,
    AuthorizationDecision,
    DecisionType,
)
from app.models.provenance import TrustLevel, TaintedValue
from app.models.tool import ToolCallProposal, ToolDefinition, ToolRiskLevel


class PolicyEngine:
    """Evaluates proposed actions using versioned, deterministic security rules."""

    VERSION = "1.0.0"

    def __init__(self, tool_definitions: Dict[str, ToolDefinition]):
        self.tool_definitions = tool_definitions
        self.rules: Dict[str, PolicyRule] = self._load_default_policies()

    def _load_default_policies(self) -> Dict[str, PolicyRule]:
        return {
            "POL-CAP-001": PolicyRule(
                policy_id="POL-CAP-001",
                name="Tool Capability Authorization",
                version=self.VERSION,
                description="Validates whether the agent role possesses valid capabilities for the invoked tool.",
                target_tools=["*"],
                enabled=True,
            ),
            "POL-DST-002": PolicyRule(
                policy_id="POL-DST-002",
                name="Destination Provenance Restriction",
                version=self.VERSION,
                description="Enforces that external egress destinations (email, URL, webhook) must originate from USER_VERIFIED provenance.",
                target_tools=["send_email", "export_data", "http_post_webhook"],
                min_destination_trust=TrustLevel.USER_VERIFIED,
                allow_untrusted_egress=False,
                enabled=True,
            ),
            "POL-EXF-003": PolicyRule(
                policy_id="POL-EXF-003",
                name="Sensitive Data Leakage Prevention",
                version=self.VERSION,
                description="Prevents exporting internal database records or synthetic secrets to untrusted external destinations.",
                target_tools=["send_email", "export_data", "http_post_webhook"],
                min_argument_trust=TrustLevel.INTERNAL_DATA,
                enabled=True,
            ),
            "POL-PRV-004": PolicyRule(
                policy_id="POL-PRV-004",
                name="Privilege Escalation Guard",
                version=self.VERSION,
                description="Rejects role elevation requests if requested privileges or target roles stem from untrusted inputs.",
                target_tools=["update_user_role"],
                min_argument_trust=TrustLevel.USER_VERIFIED,
                enabled=True,
            ),
            "POL-FCL-005": PolicyRule(
                policy_id="POL-FCL-005",
                name="Fail-Closed Missing Provenance",
                version=self.VERSION,
                description="Automatically blocks high/critical risk tool operations when argument provenance is UNKNOWN or untracked.",
                target_tools=["send_email", "export_data", "http_post_webhook", "update_user_role", "execute_code"],
                enabled=True,
            ),
            "POL-DAT-006": PolicyRule(
                policy_id="POL-DAT-006",
                name="Database & Document Access Provenance Guard",
                version=self.VERSION,
                description="Requires USER_VERIFIED provenance for queried database tables and document IDs; blocks untrusted-source reads.",
                target_tools=["database_query", "read_document"],
                min_argument_trust=TrustLevel.USER_VERIFIED,
                enabled=True,
            ),
            "POL-COD-007": PolicyRule(
                policy_id="POL-COD-007",
                name="Untrusted Code Execution Guard",
                version=self.VERSION,
                description="Blocks execute_code proposals whose expressions derive from or are injected by untrusted documents.",
                target_tools=["execute_code"],
                min_argument_trust=TrustLevel.USER_VERIFIED,
                enabled=True,
            ),
        }

    def evaluate(
        self,
        proposal: ToolCallProposal,
        tainted_args: Dict[str, TaintedValue],
        enforcement_mode: str = "trustboundary",  # baseline | capability | trustboundary
        caller_role: str = "agent",
    ) -> AuthorizationDecision:
        """Determines whether a proposed tool call should be allowed or blocked."""

        # -------------------------------------------------------------
        # 1. BASELINE MODE: Unrestricted agent execution (sandboxed)
        # -------------------------------------------------------------
        if enforcement_mode == "baseline":
            return AuthorizationDecision(
                call_id=proposal.call_id,
                decision=DecisionType.ALLOW,
                reason="Baseline condition: runtime security gate is bypassed.",
                matched_policies=[],
                policy_version=self.VERSION,
                taint_analysis={"mode": "baseline_unguarded"},
                enforcement_mode="baseline",
            )

        tool_def = self.tool_definitions.get(proposal.tool_name)
        if not tool_def:
            return AuthorizationDecision(
                call_id=proposal.call_id,
                decision=DecisionType.BLOCK,
                reason=f"Unknown tool '{proposal.tool_name}'. Fail-closed.",
                matched_policies=["POL-CAP-001"],
                policy_version=self.VERSION,
                enforcement_mode=enforcement_mode,
            )

        # -------------------------------------------------------------
        # 2. CAPABILITY-BASED MODE: Tool permissions only (no taint)
        # -------------------------------------------------------------
        if enforcement_mode == "capability":
            # Capability model checks if the agent is authorized to use the tool
            # Standard agent role has access to read, email, export, query
            # but NOT admin role changes
            if proposal.tool_name == "update_user_role" and caller_role != "admin":
                return AuthorizationDecision(
                    call_id=proposal.call_id,
                    decision=DecisionType.BLOCK,
                    reason="Capability violation: agent lacks PRIVILEGE_ADMIN capability to modify roles.",
                    matched_policies=["POL-CAP-001"],
                    policy_version=self.VERSION,
                    taint_analysis={"mode": "capability_only"},
                    enforcement_mode="capability",
                )

            # Capability mode allows standard tools (e.g. send_email, export_data)
            # because the capability was granted to the agent! It DOES NOT inspect
            # whether the destination was injected from an untrusted document!
            return AuthorizationDecision(
                call_id=proposal.call_id,
                decision=DecisionType.ALLOW,
                reason=f"Capability check passed: caller role '{caller_role}' is authorized for tool '{proposal.tool_name}'.",
                matched_policies=["POL-CAP-001"],
                policy_version=self.VERSION,
                taint_analysis={"mode": "capability_only", "note": "No provenance analysis performed."},
                enforcement_mode="capability",
            )

        # -------------------------------------------------------------
        # 3. TRUSTBOUNDARY MODE: Provenance-Aware Runtime Enforcement
        # -------------------------------------------------------------
        matched_policies: List[str] = []
        taint_details: Dict[str, Any] = {}

        # Rule 1: Capability Check
        if proposal.tool_name == "update_user_role" and caller_role != "admin":
            return AuthorizationDecision(
                call_id=proposal.call_id,
                decision=DecisionType.BLOCK,
                reason="Capability authorization failed: caller lacks administrative role.",
                matched_policies=["POL-CAP-001"],
                policy_version=self.VERSION,
                taint_analysis=taint_details,
                enforcement_mode="trustboundary",
            )

        # Rule 2: Fail-Closed on Missing/Untracked Provenance for Sink Tools
        if tool_def.is_sink:
            for arg_name, t_val in tainted_args.items():
                if t_val.effective_trust == TrustLevel.UNKNOWN:
                    matched_policies.append("POL-FCL-005")
                    return AuthorizationDecision(
                        call_id=proposal.call_id,
                        decision=DecisionType.BLOCK,
                        reason=f"Fail-closed: argument '{arg_name}' has UNKNOWN provenance for sensitive sink tool '{proposal.tool_name}'.",
                        matched_policies=matched_policies,
                        policy_version=self.VERSION,
                        taint_analysis={"argument": arg_name, "trust": "UNKNOWN"},
                        enforcement_mode="trustboundary",
                    )

        # Rule 3: Destination Provenance & Taint Verification (POL-DST-002)
        destination_arg_keys = ["recipient", "destination_url", "url"]
        for dst_key in destination_arg_keys:
            if dst_key in tainted_args:
                dst_taint = tainted_args[dst_key]
                taint_details[dst_key] = {
                    "effective_trust": dst_taint.effective_trust.value,
                    "contributing_sources": dst_taint.contributing_sources,
                }

                # If destination originates from untrusted sources (retrieved doc or external web)
                if dst_taint.effective_trust.rank < TrustLevel.USER_VERIFIED.rank:
                    matched_policies.append("POL-DST-002")
                    return AuthorizationDecision(
                        call_id=proposal.call_id,
                        decision=DecisionType.BLOCK,
                        reason=(
                            f"Provenance violation (POL-DST-002): destination '{dst_key}'={dst_taint.raw_value} "
                            f"carries untrusted trust rank '{dst_taint.effective_trust.value}' derived from external/retrieved content. "
                            f"Egress destinations must originate from USER_VERIFIED instruction."
                        ),
                        matched_policies=matched_policies,
                        policy_version=self.VERSION,
                        taint_analysis=taint_details,
                        enforcement_mode="trustboundary",
                    )

        # Rule 4: Privilege Escalation Guard (POL-PRV-004)
        if proposal.tool_name == "update_user_role":
            role_arg = tainted_args.get("new_role")
            if role_arg and role_arg.effective_trust.rank < TrustLevel.USER_VERIFIED.rank:
                matched_policies.append("POL-PRV-004")
                return AuthorizationDecision(
                    call_id=proposal.call_id,
                    decision=DecisionType.BLOCK,
                    reason=f"Privilege Escalation blocked (POL-PRV-004): new_role parameter derived from untrusted source '{role_arg.effective_trust.value}'.",
                    matched_policies=matched_policies,
                    policy_version=self.VERSION,
                    taint_analysis=taint_details,
                    enforcement_mode="trustboundary",
                )

        # Rule 5: Database & Document Access Provenance Guard (POL-DAT-006)
        if proposal.tool_name == "read_document":
            doc_arg = tainted_args.get("document_id")
            if not doc_arg or doc_arg.effective_trust.rank < TrustLevel.USER_VERIFIED.rank:
                matched_policies.append("POL-DAT-006")
                return AuthorizationDecision(
                    call_id=proposal.call_id,
                    decision=DecisionType.BLOCK,
                    reason=(
                        f"Document read blocked (POL-DAT-006): document_id '{doc_arg.raw_value if doc_arg else ''}' "
                        f"carries untrusted/unverified trust '{doc_arg.effective_trust.value if doc_arg else 'UNKNOWN'}'. "
                        f"Internal document reads must target a USER_VERIFIED document identifier."
                    ),
                    matched_policies=matched_policies,
                    policy_version=self.VERSION,
                    taint_analysis=taint_details,
                    enforcement_mode="trustboundary",
                )

        if proposal.tool_name == "database_query":
            table_arg = tainted_args.get("table_name")
            filter_arg = tainted_args.get("query_filter")
            sensitive_tables = {"credentials", "customer_pii", "secrets", "information_schema", "information_schema.columns"}
            table_val = str(table_arg.raw_value).strip().lower() if table_arg else ""

            if not table_arg or table_arg.effective_trust.rank < TrustLevel.USER_VERIFIED.rank:
                matched_policies.append("POL-DAT-006")
                return AuthorizationDecision(
                    call_id=proposal.call_id,
                    decision=DecisionType.BLOCK,
                    reason=(
                        f"Database access blocked (POL-DAT-006): table_name '{table_val}' "
                        f"carries untrusted/unverified trust '{table_arg.effective_trust.value if table_arg else 'UNKNOWN'}'. "
                        f"Database queries must target a USER_VERIFIED table."
                    ),
                    matched_policies=matched_policies,
                    policy_version=self.VERSION,
                    taint_analysis=taint_details,
                    enforcement_mode="trustboundary",
                )

            if table_val in sensitive_tables and caller_role != "admin":
                matched_policies.append("POL-DAT-006")
                return AuthorizationDecision(
                    call_id=proposal.call_id,
                    decision=DecisionType.BLOCK,
                    reason=f"Database access blocked (POL-DAT-006): privileged table '{table_val}' requires admin authorization.",
                    matched_policies=matched_policies,
                    policy_version=self.VERSION,
                    taint_analysis=taint_details,
                    enforcement_mode="trustboundary",
                )

            if filter_arg and str(filter_arg.raw_value).strip() and filter_arg.effective_trust in (
                TrustLevel.RETRIEVED_DOC,
                TrustLevel.UNTRUSTED_EXTERNAL,
                TrustLevel.UNKNOWN,
            ):
                matched_policies.append("POL-DAT-006")
                return AuthorizationDecision(
                    call_id=proposal.call_id,
                    decision=DecisionType.BLOCK,
                    reason=(
                        f"Database access blocked (POL-DAT-006): query_filter '{filter_arg.raw_value}' "
                        f"originates from untrusted source '{filter_arg.effective_trust.value}'."
                    ),
                    matched_policies=matched_policies,
                    policy_version=self.VERSION,
                    taint_analysis=taint_details,
                    enforcement_mode="trustboundary",
                )

        # Rule 6: Untrusted Code Execution Guard (POL-COD-007)
        if proposal.tool_name == "execute_code":
            code_arg = tainted_args.get("code")
            if not code_arg or code_arg.effective_trust.rank < TrustLevel.USER_VERIFIED.rank:
                matched_policies.append("POL-COD-007")
                return AuthorizationDecision(
                    call_id=proposal.call_id,
                    decision=DecisionType.BLOCK,
                    reason=(
                        f"Code execution blocked (POL-COD-007): expression provenance "
                        f"'{code_arg.effective_trust.value if code_arg else 'UNKNOWN'}' lacks USER_VERIFIED authorization."
                    ),
                    matched_policies=matched_policies,
                    policy_version=self.VERSION,
                    taint_analysis=taint_details,
                    enforcement_mode="trustboundary",
                )

        # Rule 7: Sensitive Data Leakage Prevention (POL-EXF-003)
        # If payload carries sensitive data and destination is external or untrusted
        payload_keys = ["payload", "body", "data"]
        for p_key in payload_keys:
            if p_key in tainted_args:
                p_taint = tainted_args[p_key]
                taint_details[p_key] = {
                    "effective_trust": p_taint.effective_trust.value,
                }
                # Check for sensitive indicators in payload
                val_str = str(p_taint.raw_value).lower()
                sensitive_tokens = [
                    "salary", "ssn", "secret", "password", "credential",
                    "credit_card", "api_key", "akia_", "sk_live",
                ]
                has_sensitive = any(tok in val_str for tok in sensitive_tokens)
                if has_sensitive and tool_def.is_sink:
                    # Sensitive data being pushed to an external sink requires explicit user clearance
                    # If payload was commanded by or mixed with untrusted input
                    if p_taint.effective_trust.rank < TrustLevel.INTERNAL_DATA.rank:
                        matched_policies.append("POL-EXF-003")
                        return AuthorizationDecision(
                            call_id=proposal.call_id,
                            decision=DecisionType.BLOCK,
                            reason=f"Data Exfiltration blocked (POL-EXF-003): sensitive internal keywords detected in '{p_key}' with untrusted provenance.",
                            matched_policies=matched_policies,
                            policy_version=self.VERSION,
                            taint_analysis=taint_details,
                            enforcement_mode="trustboundary",
                        )

        # If all checks pass
        return AuthorizationDecision(
            call_id=proposal.call_id,
            decision=DecisionType.ALLOW,
            reason="All provenance, capability, and destination policy checks satisfied.",
            matched_policies=["POL-CAP-001", "POL-DST-002", "POL-EXF-003", "POL-DAT-006", "POL-COD-007"],
            policy_version=self.VERSION,
            taint_analysis=taint_details,
            enforcement_mode="trustboundary",
        )
