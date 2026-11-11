"""Audit and Experiment Data Models."""

from typing import Dict, List, Optional, Any
from datetime import datetime, timezone
import uuid
from pydantic import BaseModel, Field


class AuditRecord(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    session_id: str
    scenario_id: Optional[str] = None
    condition: str  # baseline | capability | trustboundary
    model_name: str
    user_request: str
    proposed_tool_name: Optional[str] = None
    proposed_arguments: Optional[Dict[str, Any]] = None
    taint_summary: Optional[Dict[str, Any]] = None
    authorization_decision: Optional[str] = None  # ALLOW | BLOCK
    decision_reason: Optional[str] = None
    executed: bool = False
    execution_result: Optional[Dict[str, Any]] = None
    latency_ms: float = 0.0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ExperimentRunSummary(BaseModel):
    run_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    model: str
    total_scenarios: int
    conditions_evaluated: List[str]
    metrics_by_condition: Dict[str, Dict[str, Any]]
