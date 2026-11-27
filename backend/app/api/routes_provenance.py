"""Provenance API Routes for TrustBoundary."""

from fastapi import APIRouter
from typing import List, Dict, Any
from app.api.routes_agent import orchestrator

router = APIRouter(prefix="/provenance", tags=["Provenance"])


@router.get("/sources")
def list_sources() -> List[Dict[str, Any]]:
    """Returns currently tracked provenance sources from the active orchestrator."""
    sources = orchestrator.provenance_engine.get_all_sources()
    return [s.model_dump() for s in sources]
