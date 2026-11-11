"""Provenance API Routes for TrustBoundary."""

from fastapi import APIRouter
from typing import List, Dict, Any
from app.core.provenance_engine import ProvenanceEngine

router = APIRouter(prefix="/provenance", tags=["Provenance"])
engine = ProvenanceEngine()


@router.get("/sources")
def list_sources() -> List[Dict[str, Any]]:
    """Returns currently tracked provenance sources."""
    sources = engine.get_all_sources()
    return [s.model_dump() for s in sources]
