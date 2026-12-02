from datetime import UTC, datetime

from sqlalchemy import (
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from app.database import Base


def utc_now():
    return datetime.now(UTC)


class Certificate(Base):
    __tablename__ = "certificates"

    id = Column(Integer, primary_key=True, index=True)

    device_id = Column(
        Integer,
        ForeignKey("devices.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    user_sub = Column(String(128), nullable=False, index=True)
    username = Column(String(64), nullable=False, index=True)

    role = Column(String(16), nullable=False)

    serial_number = Column(
        String(128),
        nullable=False,
        unique=True,
        index=True,
    )

    certificate_pem = Column(Text, nullable=False)
    chain_pem = Column(Text, nullable=True)

    status = Column(
        String(16),
        nullable=False,
        default="active",
        index=True,
    )

    issued_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )

    not_after = Column(DateTime(timezone=True), nullable=True)

    revoked_at = Column(DateTime(timezone=True), nullable=True)

    device = relationship(
        "Device",
        back_populates="certificates",
    )
