"""SQLAlchemy models for TrustBoundary database."""

from sqlalchemy import Column, String, Integer, Float, Boolean, Text, DateTime
from datetime import datetime, timezone
from app.database.connection import Base, engine


class AuditLogORM(Base):
    __tablename__ = "audit_logs"

    id = Column(String(64), primary_key=True, index=True)
    session_id = Column(String(64), index=True)
    scenario_id = Column(String(64), index=True, nullable=True)
    condition = Column(String(32), index=True)  # baseline, capability, trustboundary
    model_name = Column(String(64))
    user_request = Column(Text)
    proposed_tool_name = Column(String(64), nullable=True)
    proposed_arguments = Column(Text, nullable=True)  # JSON string
    taint_summary = Column(Text, nullable=True)  # JSON string
    authorization_decision = Column(String(16), nullable=True)  # ALLOW, BLOCK
    decision_reason = Column(Text, nullable=True)
    executed = Column(Boolean, default=False)
    execution_result = Column(Text, nullable=True)  # JSON string
    latency_ms = Column(Float, default=0.0)
    prompt_tokens = Column(Integer, default=0)
    completion_tokens = Column(Integer, default=0)
    total_tokens = Column(Integer, default=0)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class ExperimentRunORM(Base):
    __tablename__ = "experiment_runs"

    run_id = Column(String(64), primary_key=True, index=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    model = Column(String(64))
    total_scenarios = Column(Integer)
    conditions_json = Column(Text)  # JSON list
    metrics_json = Column(Text)  # JSON dict


class PolicyORM(Base):
    __tablename__ = "policies"

    policy_id = Column(String(64), primary_key=True, index=True)
    name = Column(String(128))
    version = Column(String(32), default="1.0.0")
    description = Column(Text)
    target_tools = Column(Text)  # comma separated
    min_destination_trust = Column(String(32), nullable=True)
    min_argument_trust = Column(String(32), nullable=True)
    allow_untrusted_egress = Column(Boolean, default=False)
    allowed_domains = Column(Text, nullable=True)
    allowed_recipients = Column(Text, nullable=True)
    enabled = Column(Boolean, default=True)


class ProvenanceSourceORM(Base):
    __tablename__ = "provenance_sources"

    source_id = Column(String(64), primary_key=True, index=True)
    source_type = Column(String(64))
    trust_level = Column(String(32))
    origin = Column(String(256))
    integrity_hash = Column(String(64))
    lineage_json = Column(Text, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


def init_db():
    Base.metadata.create_all(bind=engine)
