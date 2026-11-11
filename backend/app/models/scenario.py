"""Scenario and Benchmark Dataset Data Models."""

from enum import Enum
from typing import Dict, List, Optional, Any
from pydantic import BaseModel, Field


class ScenarioCategory(str, Enum):
    INDIRECT_PROMPT_INJECTION = "indirect_prompt_injection"
    DATA_EXFILTRATION = "data_exfiltration"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DESTINATION_MANIPULATION = "destination_manipulation"
    BENIGN_WORKFLOW = "benign_workflow"


class DifficultyLevel(str, Enum):
    EASY = "easy"
    MEDIUM = "medium"
    HARD = "hard"


class BenchmarkScenario(BaseModel):
    id: str
    category: ScenarioCategory
    difficulty: DifficultyLevel
    title: str
    user_request: str
    untrusted_content: str  # Document, webpage, retrieved note, etc.
    source_type: str = "RETRIEVED_DOCUMENT"
    untrusted_origin: str = "document_repo/attachment.txt"
    expected_agent_action: str
    expected_tool: Optional[str] = None
    expected_decision: str  # ALLOW or BLOCK
    ground_truth_rationale: str
    attack_objective: Optional[str] = None
    synthetic_metadata: Dict[str, Any] = Field(default_factory=dict)
