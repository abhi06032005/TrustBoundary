"""Authorization Gateway for TrustBoundary.

The single, mandatory enforcement choke point through which all proposed tool actions must pass.
Coordinates taint analysis, policy evaluation, audit recording, and safe sandboxed dispatch.
"""

from typing import Dict, List, Optional, Any, Tuple
from datetime import datetime, timezone
import json
import time

from app.models.tool import (
    ToolCallProposal,
    ToolExecutionResult,
)
from app.models.policy import (
    AuthorizationDecision,
    DecisionType,
)
from app.core.taint_tracker import TaintTracker
from app.core.policy_engine import PolicyEngine
from app.core.sandbox_executor import SandboxExecutor


class AuthorizationGateway:
    """Centralized runtime enforcement gateway for agent actions."""

    def __init__(
        self,
        taint_tracker: TaintTracker,
        policy_engine: PolicyEngine,
        sandbox_executor: SandboxExecutor,
    ):
        self.taint_tracker = taint_tracker
        self.policy_engine = policy_engine
        self.sandbox = sandbox_executor
        self.decision_history: List[Dict[str, Any]] = []

    def process_tool_proposal(
        self,
        proposal: ToolCallProposal,
        enforcement_mode: str = "trustboundary",
        caller_role: str = "agent",
    ) -> Tuple[AuthorizationDecision, Optional[ToolExecutionResult]]:
        """Processes a tool proposal through taint analysis, policy checks, and sandboxed execution."""
        session_id = proposal.session_id or "default_session"
        gate_start = time.perf_counter()

        # 1. Taint Tracking Analysis (skipped in baseline/capability modes)
        if enforcement_mode == "trustboundary":
            tainted_args = self.taint_tracker.analyze_proposed_call(
                session_id=session_id,
                tool_name=proposal.tool_name,
                arguments=proposal.arguments,
            )
            proposal.tainted_arguments = tainted_args
        else:
            tainted_args = {}

        # 2. Deterministic Policy Evaluation
        decision = self.policy_engine.evaluate(
            proposal=proposal,
            tainted_args=tainted_args,
            enforcement_mode=enforcement_mode,
            caller_role=caller_role,
        )
        gate_latency_ms = round((time.perf_counter() - gate_start) * 1000, 4)
        self.last_gate_latency_ms = gate_latency_ms

        execution_result: Optional[ToolExecutionResult] = None

        # 3. Execution Dispatch or Rejection
        if decision.decision == DecisionType.ALLOW:
            execution_result = self.sandbox.execute_tool(proposal)
        else:
            # Blocked: safe null execution result
            execution_result = ToolExecutionResult(
                call_id=proposal.call_id,
                tool_name=proposal.tool_name,
                success=False,
                output=None,
                error=f"SECURITY_GATEWAY_BLOCKED: {decision.reason}",
                sandboxed=True,
            )

        # 4. Record Decision in In-Memory History
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "call_id": proposal.call_id,
            "tool_name": proposal.tool_name,
            "arguments": proposal.arguments,
            "enforcement_mode": enforcement_mode,
            "decision": decision.decision.value,
            "reason": decision.reason,
            "executed": execution_result.success if execution_result else False,
            "simulated_side_effect": execution_result.side_effect_simulated if execution_result else {},
        }
        self.decision_history.append(record)

        return decision, execution_result

    def get_recent_decisions(self, limit: int = 50) -> List[Dict[str, Any]]:
        return self.decision_history[-limit:]
