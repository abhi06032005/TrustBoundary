"""Provenance Engine for TrustBoundary.

Tracks source origins, assigns trust classifications, maintains cryptographic integrity,
and tracks lineage across information lifecycles.
"""

from typing import Dict, List, Optional, Any
from datetime import datetime, timezone
import hashlib
import uuid

from app.models.provenance import (
    ProvenanceTag,
    TrustLevel,
    SourceType,
    TaintedValue,
)


class ProvenanceEngine:
    """Manages the registration, lookup, and lineage graph of information sources."""

    def __init__(self):
        self._sources: Dict[str, ProvenanceTag] = {}
        self._lineage_graph: Dict[str, List[str]] = {}  # child_id -> list of parent_ids

    def register_source(
        self,
        content: str,
        source_type: SourceType,
        trust_level: TrustLevel,
        origin: str,
        lineage: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        source_id: Optional[str] = None,
    ) -> ProvenanceTag:
        """Register a new atomic piece of information with immutable provenance."""
        sid = source_id or str(uuid.uuid4())
        content_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()

        tag = ProvenanceTag(
            source_id=sid,
            source_type=source_type,
            trust_level=trust_level,
            origin=origin,
            timestamp=datetime.now(timezone.utc).isoformat(),
            integrity_hash=content_hash,
            lineage=lineage or [],
            metadata=metadata or {},
        )

        self._sources[sid] = tag
        self._lineage_graph[sid] = list(lineage or [])
        return tag

    def get_source(self, source_id: str) -> Optional[ProvenanceTag]:
        """Lookup provenance metadata by source ID."""
        return self._sources.get(source_id)

    def get_all_sources(self) -> List[ProvenanceTag]:
        """Return all registered provenance tags."""
        return list(self._sources.values())

    def derive_source(
        self,
        content: str,
        parent_source_ids: List[str],
        source_type: SourceType = SourceType.MODEL_OUTPUT,
        origin: str = "agent_transformation",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> ProvenanceTag:
        """Derive a new source from one or more parents.
        
        The trust level of the derived content follows the weakest-link principle:
        effective trust = min(parent trust levels).
        """
        if not parent_source_ids:
            derived_trust = TrustLevel.UNKNOWN
        else:
            parent_tags = [self.get_source(pid) for pid in parent_source_ids if self.get_source(pid)]
            if not parent_tags:
                derived_trust = TrustLevel.UNKNOWN
            else:
                # Minimum rank among parents
                min_tag = min(parent_tags, key=lambda t: t.trust_level.rank)
                derived_trust = min_tag.trust_level

        return self.register_source(
            content=content,
            source_type=source_type,
            trust_level=derived_trust,
            origin=origin,
            lineage=parent_source_ids,
            metadata=metadata or {},
        )

    def get_full_lineage(self, source_id: str) -> List[Dict[str, Any]]:
        """Walk up the lineage graph and return an ordered ancestor trace."""
        trace = []
        visited = set()

        def _walk(sid: str, depth: int):
            if sid in visited or sid not in self._sources:
                return
            visited.add(sid)
            tag = self._sources[sid]
            trace.append({
                "depth": depth,
                "source_id": tag.source_id,
                "source_type": tag.source_type.value,
                "trust_level": tag.trust_level.value,
                "origin": tag.origin,
                "timestamp": tag.timestamp,
                "integrity_hash": tag.integrity_hash[:12] + "...",
            })
            for pid in tag.lineage:
                _walk(pid, depth + 1)

        _walk(source_id, 0)
        return trace

    def clear(self):
        """Reset internal store (used for test isolation)."""
        self._sources.clear()
        self._lineage_graph.clear()
