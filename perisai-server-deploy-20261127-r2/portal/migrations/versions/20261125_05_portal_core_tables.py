"""Bring the Portal core tables under Alembic (PD-13, PRV-08).

devices, certificates and audit_logs were created only by the unused
database.init_database(), so a fresh database migrated to head lacked them.
This revision creates each table and its indexes exactly as the models define
them. A table that already exists (a legacy database created before Alembic)
is left unchanged, with its data. Running the upgrade again changes nothing.

Downgrade keeps the tables: this revision cannot tell a table it created from
one that already held legacy data.

Revision ID: 20261125_05
Revises: 20261123_04
"""

import sqlalchemy as sa
from alembic import op

revision = "20261125_05"
down_revision = "20261123_04"
branch_labels = None
depends_on = None


def _create_devices() -> None:
    op.create_table(
        "devices",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("user_sub", sa.String(128), nullable=False),
        sa.Column("username", sa.String(64), nullable=False),
        sa.Column("device_name", sa.String(128), nullable=False),
        sa.Column("public_key_fingerprint", sa.String(64), nullable=False),
        sa.Column("public_key_pem", sa.Text(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("device_code", sa.String(9), nullable=False),
        sa.Column("approved_by", sa.String(64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
    )
    for column, unique in (
        ("id", False),
        ("user_sub", False),
        ("username", False),
        ("public_key_fingerprint", True),
        ("status", False),
        ("device_code", True),
    ):
        op.create_index(f"ix_devices_{column}", "devices", [column], unique=unique)


def _create_certificates() -> None:
    op.create_table(
        "certificates",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "device_id",
            sa.Integer(),
            sa.ForeignKey("devices.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("user_sub", sa.String(128), nullable=False),
        sa.Column("username", sa.String(64), nullable=False),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("serial_number", sa.String(128), nullable=False),
        sa.Column("certificate_pem", sa.Text(), nullable=False),
        sa.Column("chain_pem", sa.Text(), nullable=True),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("not_after", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
    )
    for column, unique in (
        ("id", False),
        ("device_id", False),
        ("user_sub", False),
        ("username", False),
        ("serial_number", True),
        ("status", False),
    ):
        op.create_index(
            f"ix_certificates_{column}", "certificates", [column], unique=unique
        )


def _create_audit_logs() -> None:
    op.create_table(
        "audit_logs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("event_type", sa.String(64), nullable=False),
        sa.Column("actor_sub", sa.String(128), nullable=True),
        sa.Column("actor_username", sa.String(64), nullable=True),
        sa.Column("target_username", sa.String(64), nullable=True),
        sa.Column("device_id", sa.Integer(), nullable=True),
        sa.Column("certificate_serial", sa.String(128), nullable=True),
        sa.Column("result", sa.String(32), nullable=False),
        sa.Column("details", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    for column in ("id", "event_type", "created_at"):
        op.create_index(f"ix_audit_logs_{column}", "audit_logs", [column])


# Order matters: certificates references devices.
CREATORS = (
    ("devices", _create_devices),
    ("certificates", _create_certificates),
    ("audit_logs", _create_audit_logs),
)


def upgrade() -> None:
    existing = set(sa.inspect(op.get_bind()).get_table_names())
    for table, create in CREATORS:
        if table not in existing:
            create()


def downgrade() -> None:
    # Keep the tables and any data in them (see module docstring).
    pass
