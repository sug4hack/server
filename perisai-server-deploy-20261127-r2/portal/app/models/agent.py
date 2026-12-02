from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    UniqueConstraint,
)

from app.database import Base


def utc_now():
    return datetime.now(UTC)


class Agent(Base):
    __tablename__ = "agents"
    id = Column(Integer, primary_key=True)
    agent_identifier = Column(String(64), unique=True, nullable=False)
    gateway_identifier = Column(String(64), unique=True, nullable=False)
    display_name = Column(String(128), nullable=False)
    status = Column(String(16), nullable=False, default="pending", index=True)
    registration_metadata = Column(JSON, nullable=True)
    authentication_metadata = Column(JSON, nullable=True)
    last_heartbeat_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = Column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )


class AgentCredential(Base):
    __tablename__ = "agent_credentials"
    id = Column(Integer, primary_key=True)
    agent_id = Column(
        Integer, ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    credential_identifier = Column(String(128), unique=True, nullable=False)
    credential_hash = Column(String(64), unique=True, index=True)
    credential_type = Column(String(32), nullable=False)
    status = Column(String(16), nullable=False, default="active", index=True)
    issued_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = Column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )


class AgentCommand(Base):
    __tablename__ = "agent_commands"
    __table_args__ = (
        UniqueConstraint(
            "agent_id", "idempotency_key", name="uq_agent_command_idempotency"
        ),
    )
    id = Column(Integer, primary_key=True)
    agent_id = Column(
        Integer, ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    command_type = Column(String(32), nullable=False, index=True)
    payload = Column(JSON, nullable=False, default=dict)
    status = Column(String(16), nullable=False, default="queued", index=True)
    idempotency_key = Column(String(128), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)
    acknowledged_at = Column(DateTime(timezone=True), nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    error_code = Column(String(64), nullable=True)
    result_metadata = Column(JSON, nullable=True)
    updated_at = Column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )


class AgentSessionReport(Base):
    __tablename__ = "agent_session_reports"
    __table_args__ = (
        UniqueConstraint(
            "agent_id",
            "session_identifier",
            "report_timestamp",
            name="uq_agent_session_report",
        ),
    )
    id = Column(Integer, primary_key=True)
    agent_id = Column(
        Integer, ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    gateway_identifier = Column(String(64), nullable=False, index=True)
    session_identifier = Column(String(128), nullable=False)
    report_timestamp = Column(DateTime(timezone=True), nullable=False, index=True)
    status = Column(String(32), nullable=False)
    metadata_json = Column("metadata", JSON, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)


class RevocationOperation(Base):
    __tablename__ = "revocation_operations"
    id = Column(Integer, primary_key=True)
    target_identifier = Column(String(128), nullable=False, index=True)
    target_type = Column(String(32), nullable=False)
    initiating_user = Column(String(128), nullable=False)
    agent_id = Column(
        Integer, ForeignKey("agents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    command_id = Column(
        Integer, ForeignKey("agent_commands.id", ondelete="SET NULL"), nullable=True
    )
    original_command_id = Column(
        Integer, ForeignKey("agent_commands.id", ondelete="SET NULL"), unique=True
    )
    status = Column(String(16), nullable=False, default="queued", index=True)
    reason = Column(String(256), nullable=True)
    requested_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    acknowledged_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    retry_count = Column(Integer, nullable=False, default=0, server_default="0")
    max_attempts = Column(Integer, nullable=False, default=3, server_default="3")
    failure_metadata = Column(JSON, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = Column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )
