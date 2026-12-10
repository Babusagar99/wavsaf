"""SQLAlchemy 2.x database models and engine setup.

Uses SQLite by default; the URL is read from DATABASE_URL env var.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime

from sqlalchemy import (
    DateTime,
    Engine,
    Float,
    Integer,
    String,
    Text,
    create_engine,
)
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    mapped_column,
    sessionmaker,
)


class Base(DeclarativeBase):
    """SQLAlchemy declarative base."""


class ScanRow(Base):
    """Persisted scan record."""

    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(24), primary_key=True)
    target: Mapped[str] = mapped_column(String(500))
    profile: Mapped[str] = mapped_column(String(50), default="full")
    started: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )
    finished: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    recon_json: Mapped[str] = mapped_column(Text, default="{}")


class EngineRunRow(Base):
    """Persisted engine run record."""

    __tablename__ = "engine_runs"

    id: Mapped[str] = mapped_column(String(24), primary_key=True)
    scan_id: Mapped[str] = mapped_column(String(24), index=True)
    engine: Mapped[str] = mapped_column(String(50))
    version: Mapped[str] = mapped_column(String(50), default="")
    started: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="pending")
    error_message: Mapped[str] = mapped_column(Text, default="")
    finding_count: Mapped[int] = mapped_column(Integer, default=0)


class FindingRow(Base):
    """Persisted finding record."""

    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(24), primary_key=True)
    scan_id: Mapped[str] = mapped_column(String(24), index=True)
    title: Mapped[str] = mapped_column(String(500))
    vuln_class: Mapped[str] = mapped_column(String(100), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    url: Mapped[str] = mapped_column(String(2000), default="")
    method: Mapped[str] = mapped_column(String(10), default="")
    parameter: Mapped[str] = mapped_column(String(200), default="")
    evidence: Mapped[str] = mapped_column(Text, default="")
    cwe_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    owasp_2025: Mapped[str] = mapped_column(String(20), default="Unmapped")
    engines_json: Mapped[str] = mapped_column(Text, default="[]")
    engine_refs_json: Mapped[str] = mapped_column(Text, default="[]")
    confidence: Mapped[str] = mapped_column(String(20), default="low")
    verification: Mapped[str] = mapped_column(String(20), default="not_applicable")
    cvss_vector: Mapped[str] = mapped_column(String(200), default="")
    cvss_score: Mapped[float] = mapped_column(Float, default=0.0)
    severity: Mapped[str] = mapped_column(String(20), default="info")
    remediation: Mapped[str] = mapped_column(Text, default="")
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


def get_engine(url: str | None = None) -> Engine:
    """Create a SQLAlchemy engine."""
    db_url = url or os.environ.get("DATABASE_URL", "sqlite:///wavsaf.db")
    return create_engine(db_url, echo=False)


def get_session_factory(url: str | None = None) -> sessionmaker[Session]:
    """Create a session factory."""
    engine = get_engine(url)
    return sessionmaker(bind=engine)


def init_db(url: str | None = None) -> None:
    """Create all tables."""
    engine = get_engine(url)
    Base.metadata.create_all(engine)

