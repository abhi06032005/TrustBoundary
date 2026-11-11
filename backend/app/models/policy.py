"""Policy and Authorization Decision Models for TrustBoundary."""

from enum import Enum
from typing import Dict, List, Optional, Any
from datetime import datetime, timezone
import uuid
from pydantic import BaseModel, Field
from app.models.provenance import TrustLevel


class DecisionType(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"


class PolicyRule(BaseModel):
    policy_id: str
    name: str
    version: str = "1.0.0"
    description: str
    target_tools: List[str]
    min_destination_trust: Optional[TrustLevel] = None
    min_argument_trust: Optional[TrustLevel] = None
    allow_untrusted_egress: bool = False
    allowed_domains: List[str] = Field(default_factory=list)
    allowed_recipients: List[str] = Field(default_factory=list)
    requires_user_confirmation: bool = False
    enabled: bool = True


class AuthorizationDecision(BaseModel):
    decision_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    call_id: str
    decision: DecisionType
    reason: str
    matched_policies: List[str] = Field(default_factory=list)
    policy_version: str = "1.0.0"
    taint_analysis: Dict[str, Any] = Field(default_factory=dict)
    evaluated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    enforcement_mode: str = "trustboundary"  # baseline, capability, or trustboundary
