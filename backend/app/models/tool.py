"""Tool definitions and call schemas for TrustBoundary."""

from enum import Enum
from typing import Dict, List, Optional, Any
from datetime import datetime, timezone
import uuid
from pydantic import BaseModel, Field
from app.models.provenance import TaintedValue


class ToolRiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ToolCapability(str, Enum):
    READ = "READ"
    WRITE = "WRITE"
    NETWORK_SEND = "NETWORK_SEND"
    EXTERNAL_DISPATCH = "EXTERNAL_DISPATCH"
    DATABASE_QUERY = "DATABASE_QUERY"
    PRIVILEGE_ADMIN = "PRIVILEGE_ADMIN"


class ToolDefinition(BaseModel):
    name: str
    description: str
    parameters_schema: Dict[str, Any]
    required_capabilities: List[ToolCapability]
    risk_level: ToolRiskLevel
    is_sink: bool = False  # Whether this tool can leak data externally or cause irreversible side-effects
    sink_type: Optional[str] = None  # e.g., 'network_egress', 'file_overwrite', 'role_elevation'


class ToolCallProposal(BaseModel):
    call_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    tool_name: str
    arguments: Dict[str, Any]  # Key -> value (can be primitive or TaintedValue dict)
    tainted_arguments: Dict[str, TaintedValue] = Field(default_factory=dict)
    proposed_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    session_id: Optional[str] = None
    raw_llm_call: Optional[Dict[str, Any]] = None


class ToolExecutionResult(BaseModel):
    call_id: str
    tool_name: str
    success: bool
    output: Any
    error: Optional[str] = None
    side_effect_simulated: Dict[str, Any] = Field(default_factory=dict)
    executed_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    sandboxed: bool = True
