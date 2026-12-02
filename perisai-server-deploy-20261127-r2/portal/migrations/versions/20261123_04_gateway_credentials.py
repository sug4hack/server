"""Add reference-only Gateway credential persistence."""

import sqlalchemy as sa
from alembic import op

revision = "20261123_04"
down_revision = "20261123_03"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "gateway_credentials",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("gateway_id", sa.String(64), nullable=False),
        sa.Column("gateway_name", sa.String(128), nullable=False),
        sa.Column("squad", sa.String(64), nullable=False),
        sa.Column("credential_type", sa.String(32)),
        sa.Column("credential_reference", sa.Uuid()),
        sa.Column("status", sa.String(16), nullable=False, server_default="pending"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True)),
        sa.Column("last_rotated_at", sa.DateTime(timezone=True)),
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
    )
    op.create_index(
        "ix_gateway_credentials_status_expires_at",
        "gateway_credentials",
        ["status", "expires_at"],
    )


def downgrade() -> None:
    op.drop_table("gateway_credentials")
