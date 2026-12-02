"""harden gateway agent credential and revocation persistence.

Revision ID: 20261123_02
Revises: 20261123_01
"""

import sqlalchemy as sa
from alembic import op

revision = "20261123_02"
down_revision = "20261123_01"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("agent_credentials", sa.Column("credential_hash", sa.String(64)))
    op.create_index(
        "ix_agent_credentials_credential_hash",
        "agent_credentials",
        ["credential_hash"],
        unique=True,
    )
    op.add_column(
        "revocation_operations",
        sa.Column("retry_count", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "revocation_operations",
        sa.Column("max_attempts", sa.Integer(), nullable=False, server_default="3"),
    )


def downgrade() -> None:
    op.drop_column("revocation_operations", "max_attempts")
    op.drop_column("revocation_operations", "retry_count")
    op.drop_index("ix_agent_credentials_credential_hash", "agent_credentials")
    op.drop_column("agent_credentials", "credential_hash")
