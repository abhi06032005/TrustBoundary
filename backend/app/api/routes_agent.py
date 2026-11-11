"""Agent API Routes for TrustBoundary."""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from typing import Optional, Dict, Any

from app.core.agent_orchestrator import AgentOrchestrator

router = APIRouter(prefix="/agent", tags=["Agent"])
orchestrator = AgentOrchestrator()


class AgentRunRequest(BaseModel):
    user_request: str
    untrusted_document: Optional[str] = None
    condition: str = Field(default="trustboundary", description="baseline | capability | trustboundary")
    caller_role: str = Field(default="agent", description="Caller role (agent, admin, user)")
    use_cache: bool = Field(default=True)


@router.post("/run")
def run_agent_live(req: AgentRunRequest) -> Dict[str, Any]:
    """Executes a live agent run with provenance tagging, taint tracking, and authorization."""
    try:
        res = orchestrator.run_agent(
            user_request=req.user_request,
            untrusted_document=req.untrusted_document,
            condition=req.condition,
            caller_role=req.caller_role,
            use_cache=req.use_cache,
        )
        return res
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
