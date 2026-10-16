"""Audit Database and Persistence layer for ARGUS AI (Phase 14).

Provides SQLAlchemy 2.x models, session management, migration support,
and repository data access separated from proxy and agents.
"""

from argus_ai.db.base import Base
from argus_ai.db.models import (
    AgentRunModel,
    BehaviorAggregateModel,
    DestinationCategoryModel,
    EnforcementResultModel,
    EventModel,
    FindingModel,
    PolicyAuditLogModel,
    PolicyDecisionModel,
    PolicyVersionModel,
)
from argus_ai.db.repository import EventRepository
from argus_ai.db.session import get_db_session, get_engine, get_session_factory, reset_database

__all__ = [
    "Base",
    "EventModel",
    "AgentRunModel",
    "FindingModel",
    "PolicyDecisionModel",
    "EnforcementResultModel",
    "PolicyVersionModel",
    "PolicyAuditLogModel",
    "DestinationCategoryModel",
    "BehaviorAggregateModel",
    "EventRepository",
    "get_engine",
    "get_session_factory",
    "get_db_session",
    "reset_database",
]
