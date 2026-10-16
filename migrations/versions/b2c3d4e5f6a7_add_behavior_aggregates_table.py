"""add_behavior_aggregates_table

Revision ID: b2c3d4e5f6a7
Revises: 52070a1a02f3
Create Date: 2026-10-16 09:30:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "b2c3d4e5f6a7"
down_revision: str | None = "52070a1a02f3"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "behavior_aggregates",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("session_id", sa.String(length=64), nullable=False),
        sa.Column("window_start_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("total_events", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("sensitive_events_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("blocked_events_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("restricted_dest_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("aggregates_json", sa.JSON(), nullable=False),
        sa.Column("created_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("behavior_aggregates", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_behavior_aggregates_session_id"), ["session_id"], unique=False
        )
        batch_op.create_index(
            batch_op.f("ix_behavior_aggregates_window_end_utc"), ["window_end_utc"], unique=False
        )
        batch_op.create_index(
            "ix_behavior_aggregates_session_window", ["session_id", "window_end_utc"], unique=False
        )


def downgrade() -> None:
    with op.batch_alter_table("behavior_aggregates", schema=None) as batch_op:
        batch_op.drop_index("ix_behavior_aggregates_session_window")
        batch_op.drop_index(batch_op.f("ix_behavior_aggregates_window_end_utc"))
        batch_op.drop_index(batch_op.f("ix_behavior_aggregates_session_id"))

    op.drop_table("behavior_aggregates")
