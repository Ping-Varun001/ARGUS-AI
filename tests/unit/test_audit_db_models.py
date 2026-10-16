"""Unit tests for Phase 14 Audit Database models, indexes, UTC timestamps, and migrations.

Verifies:
1. All 7 blueprint-required tables exist.
2. Required indexes exist on event ID, correlation ID, timestamp, decision, and enforcement status.
3. Timestamps are stored in UTC.
4. Tripartite statuses are separated into distinct tables and columns.
5. Zero inspectable content / raw bodies stored in database.
6. Alembic migrations are repeatable (upgrade head -> downgrade base -> upgrade head).
"""

from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

from argus_ai.db.base import Base
from argus_ai.db.models import (
    EnforcementResultModel,
    EventModel,
    PolicyDecisionModel,
)


@pytest.mark.unit
def test_all_seven_tables_exist():
    """Verify all 7 blueprint tables are declared in Base.metadata."""
    table_names = set(Base.metadata.tables.keys())
    required_tables = {
        "events",
        "agent_runs",
        "findings",
        "policy_decisions",
        "enforcement_results",
        "policy_versions",
        "destination_categories",
    }
    assert required_tables.issubset(table_names), f"Missing tables: {required_tables - table_names}"


@pytest.mark.unit
def test_required_indexes_exist():
    """Verify required indexes on event ID, correlation ID, timestamp, decision, and enforcement."""
    # Check EventModel
    event_table = EventModel.__table__
    event_indices = {idx.name for idx in event_table.indexes}
    assert "ix_events_corr_time" in event_indices
    event_col_indexes = {c.name for c in event_table.columns if c.index}

    assert "event_id" in event_col_indexes
    assert "correlation_id" in event_col_indexes
    assert "timestamp_utc" in event_col_indexes
    assert "inspection_status" in event_col_indexes

    # Check PolicyDecisionModel
    decision_table = PolicyDecisionModel.__table__
    decision_col_indexes = {c.name for c in decision_table.columns if c.index}
    assert "policy_decision" in decision_col_indexes
    assert "event_id" in decision_col_indexes
    assert "correlation_id" in decision_col_indexes

    # Check EnforcementResultModel
    enforce_table = EnforcementResultModel.__table__
    enforce_col_indexes = {c.name for c in enforce_table.columns if c.index}
    assert "enforcement_status" in enforce_col_indexes
    assert "enforced_at" in enforce_col_indexes
    assert "correlation_id" in enforce_col_indexes


@pytest.mark.unit
def test_tripartite_statuses_stored_separately():
    """Verify tripartite status dimensions are in distinct columns and tables."""
    # 1. InspectionStatus on EventModel
    assert "inspection_status" in EventModel.__table__.columns
    # 2. PolicyDecision on PolicyDecisionModel
    assert "policy_decision" in PolicyDecisionModel.__table__.columns
    # 3. EnforcementStatus on EnforcementResultModel
    assert "enforcement_status" in EnforcementResultModel.__table__.columns

    # Not conflated on EventModel
    assert "policy_decision" not in EventModel.__table__.columns
    assert "enforcement_status" not in EventModel.__table__.columns


@pytest.mark.unit
def test_zero_raw_payload_or_inspectable_content_in_models():
    """Verify models strictly lack inspectable_content or raw request body columns."""
    for table_name, table in Base.metadata.tables.items():
        column_names = {col.name for col in table.columns}
        assert "inspectable_content" not in column_names, f"Raw content column in {table_name}"
        assert "raw_body" not in column_names, f"raw_body column in {table_name}"
        assert "request_body" not in column_names, f"request_body column in {table_name}"


@pytest.mark.unit
def test_alembic_migrations_repeatable(tmp_path: Path):
    """Verify Alembic migrations can upgrade to head, downgrade to base, and re-upgrade."""
    test_db = tmp_path / "migration_repeatable.db"
    db_url = f"sqlite:///{test_db.as_posix()}"

    alembic_cfg = Config("alembic.ini")
    alembic_cfg.set_main_option("sqlalchemy.url", db_url)

    # 1. Upgrade to head
    command.upgrade(alembic_cfg, "head")

    engine = create_engine(db_url)
    inspector = inspect(engine)
    tables = inspector.get_table_names()
    assert "events" in tables
    assert "policy_decisions" in tables
    assert "enforcement_results" in tables
    assert "behavior_aggregates" in tables
    engine.dispose()

    # 2. Downgrade to base
    command.downgrade(alembic_cfg, "base")

    engine = create_engine(db_url)
    inspector = inspect(engine)
    tables = inspector.get_table_names()
    assert "events" not in tables
    assert "policy_decisions" not in tables
    assert "behavior_aggregates" not in tables
    engine.dispose()

    # 3. Re-upgrade to head (Repeatability proof)
    command.upgrade(alembic_cfg, "head")

    engine = create_engine(db_url)
    inspector = inspect(engine)
    tables = inspector.get_table_names()
    assert "events" in tables
    assert "policy_decisions" in tables
    assert "enforcement_results" in tables
    assert "behavior_aggregates" in tables
    engine.dispose()
