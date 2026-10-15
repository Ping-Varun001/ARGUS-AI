"""Database engine, connection pooling, and session management for ARGUS AI.

Supports both PostgreSQL (production / local compose) and SQLite (fast unit testing / offline).
Guarantees timezone consistency and connection health via pool_pre_ping.
"""

from collections.abc import Generator
from functools import lru_cache
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from argus_ai.config import get_settings
from argus_ai.db.base import Base


def _enable_sqlite_foreign_keys(dbapi_connection: Any, connection_record: Any) -> None:
    """Ensure SQLite enforces foreign key constraints and cascades."""
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


@lru_cache
def get_engine(database_url: str | None = None) -> Engine:
    """Create or return a cached SQLAlchemy Engine based on config or explicit URL."""
    settings = get_settings()
    url = database_url or settings.database_url

    if url.startswith("sqlite"):
        engine = create_engine(
            url,
            connect_args={"check_same_thread": False},
            echo=False,
        )
        event.listen(engine, "connect", _enable_sqlite_foreign_keys)
        return engine

    return create_engine(
        url,
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
        pool_pre_ping=True,
        echo=False,
    )


@lru_cache
def get_session_factory(database_url: str | None = None) -> sessionmaker[Session]:
    """Create or return a cached sessionmaker bound to the configured engine."""
    engine = get_engine(database_url)
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db_session() -> Generator[Session, None, None]:
    """FastAPI dependency for obtaining a database session per request."""
    factory = get_session_factory()
    session: Session = factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def init_db(engine: Engine | None = None) -> None:
    """Create all tables in the database if they do not exist."""
    target_engine = engine or get_engine()
    Base.metadata.create_all(bind=target_engine)


def reset_database(engine: Engine | None = None) -> None:
    """Drop and recreate all tables in the database (used for testing and test-mode reset)."""
    target_engine = engine or get_engine()
    Base.metadata.drop_all(bind=target_engine)
    Base.metadata.create_all(bind=target_engine)
