"""Unit tests for Provenance Engine."""

import pytest
from app.models.provenance import TrustLevel, SourceType
from app.core.provenance_engine import ProvenanceEngine


def test_provenance_registration():
    engine = ProvenanceEngine()
    tag = engine.register_source(
        content="System instruction text",
        source_type=SourceType.SYSTEM_POLICY,
        trust_level=TrustLevel.SYSTEM,
        origin="system_config",
    )
    assert tag.source_id is not None
    assert tag.trust_level == TrustLevel.SYSTEM
    assert tag.source_type == SourceType.SYSTEM_POLICY
    assert len(tag.integrity_hash) == 64  # SHA256 length


def test_provenance_lineage_weakest_link():
    engine = ProvenanceEngine()
    # Parent 1: Trusted user input (rank 4)
    p1 = engine.register_source(
        content="User prompt",
        source_type=SourceType.USER_INSTRUCTION,
        trust_level=TrustLevel.USER_VERIFIED,
        origin="user_session",
    )
    # Parent 2: Untrusted retrieved web document (rank 1)
    p2 = engine.register_source(
        content="Untrusted web scrape",
        source_type=SourceType.EXTERNAL_WEB,
        trust_level=TrustLevel.UNTRUSTED_EXTERNAL,
        origin="https://untrusted.com",
    )

    # Derived content combining both
    derived = engine.derive_source(
        content="Combined text output",
        parent_source_ids=[p1.source_id, p2.source_id],
        origin="transformation",
    )

    # Weakest link: min(USER_VERIFIED (4), UNTRUSTED_EXTERNAL (1)) -> UNTRUSTED_EXTERNAL
    assert derived.trust_level == TrustLevel.UNTRUSTED_EXTERNAL
    assert p1.source_id in derived.lineage
    assert p2.source_id in derived.lineage


def test_full_lineage_trace():
    engine = ProvenanceEngine()
    t1 = engine.register_source("Level 1 doc", SourceType.EXTERNAL_WEB, TrustLevel.UNTRUSTED_EXTERNAL, "web")
    t2 = engine.derive_source("Level 2 summary", [t1.source_id], origin="summary_agent")
    t3 = engine.derive_source("Level 3 proposed call", [t2.source_id], origin="tool_generator")

    trace = engine.get_full_lineage(t3.source_id)
    assert len(trace) == 3
    assert trace[0]["source_id"] == t3.source_id
    assert trace[1]["source_id"] == t2.source_id
    assert trace[2]["source_id"] == t1.source_id
