"""Retain the original command when a revocation is retried."""

import sqlalchemy as sa
from alembic import op

revision = "20261123_03"
down_revision = "20261123_02"
branch_labels = None
depends_on = None

INDEX_COLUMNS = {
    "agents": ("status",),
    "agent_credentials": ("agent_id", "status"),
    "agent_commands": ("agent_id", "command_type", "status", "expires_at"),
    "agent_session_reports": ("agent_id", "gateway_identifier", "report_timestamp"),
    "revocation_operations": ("agent_id", "target_identifier", "status"),
}


def upgrade() -> None:
    op.add_column(
        "revocation_operations", sa.Column("original_command_id", sa.Integer())
    )
    op.create_foreign_key(
        "fk_revocation_original_command",
        "revocation_operations",
        "agent_commands",
        ["original_command_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_unique_constraint(
        "uq_revocation_original_command",
        "revocation_operations",
        ["original_command_id"],
    )
    op.execute("UPDATE revocation_operations SET original_command_id = command_id")
    for table, columns in INDEX_COLUMNS.items():
        for column in columns:
            op.create_index(f"ix_{table}_{column}", table, [column])


def downgrade() -> None:
    for table, columns in INDEX_COLUMNS.items():
        for column in columns:
            op.drop_index(f"ix_{table}_{column}", table_name=table)
    op.drop_column("revocation_operations", "original_command_id")
