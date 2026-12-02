from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    Column,
    DateTime,
    Integer,
    String,
)

from app.database import Base


def utc_now():
    return datetime.now(UTC)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)

    event_type = Column(
        String(64),
        nullable=False,
        index=True,
    )

    actor_sub = Column(String(128), nullable=True)
    actor_username = Column(String(64), nullable=True)

    target_username = Column(String(64), nullable=True)

    device_id = Column(Integer, nullable=True)
    certificate_serial = Column(String(128), nullable=True)

    result = Column(String(32), nullable=False)

    details = Column(JSON, nullable=True)

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        index=True,
    )
