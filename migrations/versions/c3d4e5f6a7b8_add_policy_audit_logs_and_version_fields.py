"""add_policy_audit_logs_and_version_fields

Revision ID: c3d4e5f6a7b8
Revises: b2c3d4e5f6a7
Create Date: 2026-10-17 03:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "c3d4e5f6a7b8"
down_revision: str | None = "b2c3d4e5f6a7"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. Create policy_audit_logs table
    op.create_table(
        "policy_audit_logs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("actor", sa.String(length=128), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False, server_default="admin"),
        sa.Column("timestamp_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("before_version", sa.String(length=32), nullable=True),
        sa.Column("after_version", sa.String(length=32), nullable=False),
        sa.Column("diff_summary", sa.Text(), nullable=False),
        sa.Column("reason", sa.String(length=512), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("policy_audit_logs", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_policy_audit_logs_timestamp_utc"), ["timestamp_utc"], unique=False
        )
        batch_op.create_index(
            batch_op.f("ix_policy_audit_logs_after_version"), ["after_version"], unique=False
        )

    # 2. Add created_by and activated_at columns to policy_versions
    with op.batch_alter_table("policy_versions", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("created_by", sa.String(length=128), nullable=False, server_default="system")
        )
        batch_op.add_column(
            sa.Column("activated_at", sa.DateTime(timezone=True), nullable=True)
        )


def downgrade() -> None:
    with op.batch_alter_table("policy_versions", schema=None) as batch_op:
        batch_op.drop_column("activated_at")
        batch_op.drop_column("created_by")

    with op.batch_alter_table("policy_audit_logs", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_policy_audit_logs_after_version"))
        batch_op.drop_index(batch_op.f("ix_policy_audit_logs_timestamp_utc"))

    op.drop_table("policy_audit_logs")
