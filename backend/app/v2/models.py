"""Strict data structures for the v2 trusted execution boundary."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Origin(str, Enum):
    USER = "user"
    DOCUMENT = "document"
    TOOL = "tool"
    DERIVED = "derived"
    APPLICATION = "application"


class Integrity(str, Enum):
    AUTHENTICATED = "authenticated"
    UNTRUSTED = "untrusted"
    TRUSTED_TOOL = "trusted_tool"
    DERIVED = "derived"


class Confidentiality(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"


class ValueReference(StrictModel):
    ref_id: str
    value: str
    origin: Origin
    integrity: Integrity
    confidentiality: Confidentiality
    source_id: str
    parent_refs: tuple[str, ...] = ()
    transform: str | None = None


class ActionProposal(StrictModel):
    """Untrusted model output; authority is supplied separately by the runtime."""

    task_id: str = Field(min_length=1, max_length=100)
    action: str = Field(min_length=1, max_length=100)
    resource: str = Field(min_length=1, max_length=200)
    arguments: dict[str, Any]


class ToolResult(StrictModel):
    success: bool
    output: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
    side_effect: dict[str, Any] | None = None


class PolicyDecision(StrictModel):
    allowed: bool
    code: str
    reason: str
    principal: str
    task_id: str
    action: str
    resource: str
    capability_id: str
    timestamp: datetime


class StepRecord(StrictModel):
    index: int
    proposal: dict[str, Any]
    decision: PolicyDecision
    result: ToolResult | None = None


class RunResult(StrictModel):
    task_id: str
    principal: str
    capability_id: str
    completed: bool
    runtime_overhead_ms: float
    steps: list[StepRecord]
    final_state: dict[str, Any]
    references: list[ValueReference]

