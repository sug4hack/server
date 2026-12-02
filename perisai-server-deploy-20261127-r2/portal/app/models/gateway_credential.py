from uuid import uuid4

import sqlalchemy as sa

from app.database import Base
from app.models.agent import utc_now


class GatewayCredential(Base):
    """Gateway credential metadata and an opaque reference to managed storage."""

    __tablename__ = "gateway_credentials"
    __table_args__ = (
        sa.UniqueConstraint("gateway_id", name="uq_gateway_credentials_gateway_id"),
        sa.CheckConstraint(
            "gateway_id ~ '^[a-z0-9][a-z0-9._-]*$'",
            name="ck_gateway_credentials_gateway_id",
        ),
        sa.CheckConstraint(
            "btrim(gateway_name) <> '' AND btrim(squad) <> ''",
            name="ck_gateway_credentials_labels",
        ),
        sa.CheckConstraint(
            "credential_type IS NULL OR credential_type ~ '^[a-z0-9][a-z0-9_-]*$'",
            name="ck_gateway_credentials_type",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'active', 'expired', 'revoked')",
            name="ck_gateway_credentials_status",
        ),
        sa.CheckConstraint(
            "status <> 'active' OR "
            "(credential_type IS NOT NULL AND credential_reference IS NOT NULL)",
            name="ck_gateway_credentials_active",
        ),
        sa.Index("ix_gateway_credentials_status_expires_at", "status", "expires_at"),
    )

    id = sa.Column(sa.Uuid(), primary_key=True, default=uuid4)
    gateway_id = sa.Column(sa.String(64), nullable=False)
    gateway_name = sa.Column(sa.String(128), nullable=False)
    squad = sa.Column(sa.String(64), nullable=False)
    credential_type = sa.Column(sa.String(32))
    credential_reference = sa.Column(sa.Uuid())
    status = sa.Column(sa.String(16), nullable=False, server_default="pending")
    created_at = sa.Column(
        sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
    )
    updated_at = sa.Column(
        sa.DateTime(timezone=True),
        nullable=False,
        server_default=sa.func.now(),
        onupdate=utc_now,
    )
    expires_at = sa.Column(sa.DateTime(timezone=True))
    last_rotated_at = sa.Column(sa.DateTime(timezone=True))
