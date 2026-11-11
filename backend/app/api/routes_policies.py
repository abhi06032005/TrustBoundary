"""Policies API Routes for TrustBoundary."""

from fastapi import APIRouter
from typing import List, Dict, Any
from app.core.policy_engine import PolicyEngine
from app.core.sandbox_executor import SandboxExecutor

router = APIRouter(prefix="/policies", tags=["Policies"])
sandbox = SandboxExecutor()
policy_engine = PolicyEngine(sandbox.get_tool_definitions())


@router.get("/")
def list_policies() -> List[Dict[str, Any]]:
    """Returns all active, deterministic security policies."""
    policies = []
    for pid, pol in policy_engine.rules.items():
        policies.append(pol.model_dump())
    return policies
