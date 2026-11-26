from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import JSON, CheckConstraint, DateTime, ForeignKey, Index, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

EXCLUSIVE_PAIR = text("status IN ('pending', 'running', 'completed')")


class SbomComparison(Base):
    __tablename__ = "sbom_comparisons"
    __table_args__ = (
        CheckConstraint("original_scan_id <> replacement_scan_id", name="ck_comparison_distinct_scans"),
        Index("ix_comparison_history", "application_id", "created_at", "id"),
        Index("ix_comparison_pair", "original_scan_id", "replacement_scan_id", "created_at"),
        Index("uq_comparison_exclusive_pair", "original_scan_id", "replacement_scan_id", unique=True,
              postgresql_where=EXCLUSIVE_PAIR, sqlite_where=EXCLUSIVE_PAIR),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    application_id: Mapped[UUID] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"))
    original_scan_id: Mapped[UUID] = mapped_column(ForeignKey("scans.id"))
    replacement_scan_id: Mapped[UUID] = mapped_column(ForeignKey("scans.id"))
    retry_of: Mapped[UUID | None] = mapped_column(ForeignKey("sbom_comparisons.id", ondelete="SET NULL"))
    status: Mapped[str] = mapped_column(String(12))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    policy_version: Mapped[str] = mapped_column(String(48))
    summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    error: Mapped[str | None] = mapped_column(Text)


class ComparisonItem(Base):
    __tablename__ = "sbom_comparison_items"
    __table_args__ = (Index("ix_comparison_items_filter", "comparison_id", "kind", "category", "position"),)

    comparison_id: Mapped[UUID] = mapped_column(ForeignKey("sbom_comparisons.id", ondelete="CASCADE"), primary_key=True)
    kind: Mapped[str] = mapped_column(String(12), primary_key=True)
    position: Mapped[int] = mapped_column(primary_key=True)
    category: Mapped[str] = mapped_column(String(24))
    payload: Mapped[dict[str, Any]] = mapped_column(JSON)
