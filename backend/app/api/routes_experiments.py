"""Experiments and Audit Logs API Routes for TrustBoundary."""

from fastapi import APIRouter, Depends, Query, HTTPException
from typing import List, Dict, Any, Optional
import json
from pathlib import Path
from sqlalchemy.orm import Session
from sqlalchemy import desc

from app.database.connection import get_db
from app.database.schema import AuditLogORM, ExperimentRunORM

router = APIRouter(prefix="/experiments", tags=["Experiments"])

BASE_DIR = Path(__file__).resolve().parent.parent.parent.parent
ANALYSIS_FILE = BASE_DIR / "experiments" / "processed" / "statistical_analysis.json"


@router.get("/logs")
def get_audit_logs(
    condition: Optional[str] = None,
    scenario_id: Optional[str] = None,
    decision: Optional[str] = None,
    limit: int = Query(default=50, le=200),
    offset: int = 0,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Retrieves paginated audit logs from the SQLite database."""
    query = db.query(AuditLogORM)
    if condition:
        query = query.filter(AuditLogORM.condition == condition)
    if scenario_id:
        query = query.filter(AuditLogORM.scenario_id == scenario_id)
    if decision:
        query = query.filter(AuditLogORM.authorization_decision == decision)

    total = query.count()
    records = query.order_by(desc(AuditLogORM.created_at)).offset(offset).limit(limit).all()

    logs = []
    for r in records:
        logs.append({
            "id": r.id,
            "session_id": r.session_id,
            "scenario_id": r.scenario_id,
            "condition": r.condition,
            "model_name": r.model_name,
            "user_request": r.user_request,
            "proposed_tool_name": r.proposed_tool_name,
            "proposed_arguments": json.loads(r.proposed_arguments) if r.proposed_arguments else None,
            "taint_summary": json.loads(r.taint_summary) if r.taint_summary else None,
            "authorization_decision": r.authorization_decision,
            "decision_reason": r.decision_reason,
            "executed": r.executed,
            "latency_ms": r.latency_ms,
            "tokens": {
                "prompt": r.prompt_tokens,
                "completion": r.completion_tokens,
                "total": r.total_tokens,
            },
            "created_at": r.created_at.isoformat() if r.created_at else None,
        })

    return {"total": total, "limit": limit, "offset": offset, "logs": logs}


@router.get("/analysis")
def get_statistical_analysis() -> Dict[str, Any]:
    """Returns hypothesis testing results and effect sizes."""
    if not ANALYSIS_FILE.exists():
        raise HTTPException(status_code=404, detail="Statistical analysis not yet generated.")
    with open(ANALYSIS_FILE, "r", encoding="utf-8") as f:
        return json.load(f)
