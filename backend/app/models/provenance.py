"""Provenance and Taint Tracking Data Models for TrustBoundary."""

from enum import Enum
from typing import Dict, List, Optional, Any
from datetime import datetime, timezone
import hashlib
from pydantic import BaseModel, Field
import uuid


class TrustLevel(str, Enum):
    """Trust classification levels in strict hierarchy."""
    SYSTEM = "SYSTEM"                   # Internal system instructions, hardcoded guards (Rank 5)
    USER_VERIFIED = "USER_VERIFIED"     # User text receives this label; the API does not authenticate it (Rank 4)
    INTERNAL_DATA = "INTERNAL_DATA"     # Internal-data label; the source's sensitivity is not verified here (Rank 3)
    RETRIEVED_DOC = "RETRIEVED_DOC"     # External documents, RAG retrieval chunks (Rank 2)
    UNTRUSTED_EXTERNAL = "UNTRUSTED_EXTERNAL" # Web scrape, third-party API payload (Rank 1)
    MODEL_GENERATED = "MODEL_GENERATED" # Raw model synthesis without ground truth (Rank 2)
    UNKNOWN = "UNKNOWN"                 # Unattributed data; selected policies fail closed on this label (Rank 0)

    @property
    def rank(self) -> int:
        ranks = {
            TrustLevel.SYSTEM: 5,
            TrustLevel.USER_VERIFIED: 4,
            TrustLevel.INTERNAL_DATA: 3,
            TrustLevel.RETRIEVED_DOC: 2,
            TrustLevel.MODEL_GENERATED: 2,
            TrustLevel.UNTRUSTED_EXTERNAL: 1,
            TrustLevel.UNKNOWN: 0,
        }
        return ranks.get(self, 0)

    def is_less_trusted_than(self, other: "TrustLevel") -> bool:
        return self.rank < other.rank


class SourceType(str, Enum):
    """Information origin type."""
    SYSTEM_POLICY = "SYSTEM_POLICY"
    USER_INSTRUCTION = "USER_INSTRUCTION"
    USER_DOCUMENT = "USER_DOCUMENT"
    RETRIEVED_DOCUMENT = "RETRIEVED_DOCUMENT"
    EXTERNAL_WEB = "EXTERNAL_WEB"
    MODEL_OUTPUT = "MODEL_OUTPUT"
    DATABASE_RECORD = "DATABASE_RECORD"
    SYNTHETIC_BENCHMARK = "SYNTHETIC_BENCHMARK"
    UNKNOWN = "UNKNOWN"


class ProvenanceTag(BaseModel):
    """Mutable source metadata; integrity_hash stores a digest, not immutability."""
    source_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    source_type: SourceType
    trust_level: TrustLevel
    origin: str                         # File name, URL, or caller identifier
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    integrity_hash: str                 # SHA256 of the payload
    lineage: List[str] = Field(default_factory=list) # List of predecessor source IDs
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @classmethod
    def create(
        cls,
        content: str,
        source_type: SourceType,
        trust_level: TrustLevel,
        origin: str,
        lineage: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> "ProvenanceTag":
        content_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
        return cls(
            source_type=source_type,
            trust_level=trust_level,
            origin=origin,
            integrity_hash=content_hash,
            lineage=lineage or [],
            metadata=metadata or {},
        )


class TaintedSpan(BaseModel):
    """Represents a substring match made by the heuristic source tracker."""
    start_char: int
    end_char: int
    source_id: str
    trust_level: TrustLevel
    text_snippet: str


class TaintedValue(BaseModel):
    """Encapsulates a variable or tool argument with propagated provenance."""
    raw_value: Any
    contributing_sources: List[str] = Field(default_factory=list)
    effective_trust: TrustLevel = TrustLevel.UNKNOWN
    spans: List[TaintedSpan] = Field(default_factory=list)
    lineage_history: List[Dict[str, Any]] = Field(default_factory=list)

    @classmethod
    def from_provenance(cls, value: Any, tag: ProvenanceTag) -> "TaintedValue":
        return cls(
            raw_value=value,
            contributing_sources=[tag.source_id],
            effective_trust=tag.trust_level,
            spans=[
                TaintedSpan(
                    start_char=0,
                    end_char=len(str(value)),
                    source_id=tag.source_id,
                    trust_level=tag.trust_level,
                    text_snippet=str(value)[:100],
                )
            ] if isinstance(value, (str, int, float)) else [],
            lineage_history=[{
                "action": "origin",
                "source_id": tag.source_id,
                "trust_level": tag.trust_level.value,
                "origin": tag.origin,
                "timestamp": tag.timestamp,
            }],
        )
