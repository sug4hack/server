from datetime import UTC, datetime

from sqlalchemy import (
    Column,
    DateTime,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from app.database import Base


def utc_now():
    return datetime.now(UTC)


class Device(Base):
    __tablename__ = "devices"

    id = Column(Integer, primary_key=True, index=True)

    user_sub = Column(String(128), nullable=False, index=True)
    username = Column(String(64), nullable=False, index=True)

    device_name = Column(String(128), nullable=False)

    public_key_fingerprint = Column(
        String(64),
        nullable=False,
        unique=True,
        index=True,
    )

    public_key_pem = Column(Text, nullable=False)

    status = Column(
        String(16),
        nullable=False,
        default="pending",
        index=True,
    )

    device_code = Column(
        String(9),
        nullable=False,
        unique=True,
        index=True,
    )

    approved_by = Column(String(64), nullable=True)

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )

    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        onupdate=utc_now,
    )

    approved_at = Column(DateTime(timezone=True), nullable=True)

    certificates = relationship(
        "Certificate",
        back_populates="device",
        cascade="all, delete-orphan",
    )
