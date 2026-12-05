"""v2 telemetry storage model (Phase 1).

The v2 ``EVENT`` is stored in its own table (``v2_events``), fully separate
from the v1 ``events`` table, so the new pipeline never shares state with
the frozen v1 detection engine.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from backend.database.models import Base, JSONColumnType


class TelemetryEvent(Base):
    """One normalized v2 EVENT row (idempotent per fingerprint)."""

    __tablename__ = "v2_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    #: SHA-256 dedup key; unique, so replay is a no-op.
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    host: Mapped[str] = mapped_column(String(128), index=True, default="-")
    user: Mapped[str] = mapped_column(String(128), index=True, default="-")
    source: Mapped[str] = mapped_column(String(64), index=True, default="unknown")
    action: Mapped[str] = mapped_column(String(128), index=True, default="-")
    facts: Mapped[dict | None] = mapped_column(JSONColumnType, nullable=True)
    org: Mapped[str] = mapped_column(String(64), default="", index=True)
    integrity: Mapped[str] = mapped_column(String(16), default="complete")
    #: Canonical structured fields (contract v1.1) - detection surface.
    event_id: Mapped[str] = mapped_column(String(64), default="", index=True)
    event_type: Mapped[str] = mapped_column(String(32), default="", index=True)
    destination: Mapped[str] = mapped_column(String(128), default="", index=True)
    process: Mapped[dict | None] = mapped_column(JSONColumnType, nullable=True)
    network: Mapped[dict | None] = mapped_column(JSONColumnType, nullable=True)
    outcome: Mapped[str] = mapped_column(String(16), default="", index=True)
    schema_version: Mapped[str] = mapped_column(String(8), default="1.1")
    #: Original raw record (audit / reprovenance); never queried, only kept.
    raw_json: Mapped[dict | None] = mapped_column(JSONColumnType, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )
