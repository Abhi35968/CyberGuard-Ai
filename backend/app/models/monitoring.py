from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import JSON, CheckConstraint, DateTime, ForeignKey, Index, String, Text, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

ACTIVE_RUN = text("status IN ('pending', 'running')")


class MonitoringSettings(Base):
    __tablename__ = "monitoring_settings"
    __table_args__ = (
        CheckConstraint("interval_minutes BETWEEN 15 AND 10080", name="ck_monitoring_interval"),
        CheckConstraint("risk_threshold BETWEEN 1 AND 30", name="ck_monitoring_risk_threshold"),
        Index("ix_monitoring_due", "enabled", "next_at"),
    )

    application_id: Mapped[UUID] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), primary_key=True)
    enabled: Mapped[bool]
    interval_minutes: Mapped[int]
    risk_threshold: Mapped[int]
    last_successful_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    next_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class MonitoringRun(Base):
    __tablename__ = "monitoring_runs"
    __table_args__ = (
        Index("ix_monitoring_run_history", "application_id", "created_at", "id"),
        Index("ix_monitoring_run_claim", "status", "lease_until", "created_at"),
        Index("uq_monitoring_active_run", "application_id", unique=True,
              postgresql_where=ACTIVE_RUN, sqlite_where=ACTIVE_RUN),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    application_id: Mapped[UUID] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"))
    scan_id: Mapped[UUID | None] = mapped_column(ForeignKey("scans.id"))
    baseline_run_id: Mapped[UUID | None] = mapped_column(ForeignKey("monitoring_runs.id", ondelete="SET NULL"))
    status: Mapped[str] = mapped_column(String(12))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    risk_threshold: Mapped[int]
    components_checked: Mapped[int] = mapped_column(default=0)
    components_skipped: Mapped[int] = mapped_column(default=0)
    successful_lookups: Mapped[int] = mapped_column(default=0)
    failed_lookups: Mapped[int] = mapped_column(default=0)
    findings_observed: Mapped[int] = mapped_column(default=0)
    changes_detected: Mapped[int] = mapped_column(default=0)
    source_failures: Mapped[dict[str, list[str]]] = mapped_column(JSON, default=dict)
    warnings: Mapped[list[str]] = mapped_column(JSON, default=list)
    error: Mapped[str | None] = mapped_column(Text)
    package_checks: Mapped[dict[str, str]] = mapped_column(JSON, default=dict)


class MonitoringObservation(Base):
    __tablename__ = "monitoring_observations"

    run_id: Mapped[UUID] = mapped_column(ForeignKey("monitoring_runs.id", ondelete="CASCADE"), primary_key=True)
    component_id: Mapped[UUID] = mapped_column(ForeignKey("components.id"), primary_key=True)
    advisory_id: Mapped[str] = mapped_column(String(160), primary_key=True)
    observation: Mapped[dict[str, Any]] = mapped_column(JSON)


class MonitoringAlert(Base):
    __tablename__ = "monitoring_alerts"
    __table_args__ = (
        UniqueConstraint("application_id", "transition_key", name="uq_monitoring_transition"),
        Index("ix_monitoring_alert_history", "application_id", "created_at", "id"),
        Index("ix_monitoring_alert_run", "run_id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    application_id: Mapped[UUID] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"))
    run_id: Mapped[UUID] = mapped_column(ForeignKey("monitoring_runs.id", ondelete="CASCADE"))
    component_id: Mapped[UUID] = mapped_column(ForeignKey("components.id"))
    advisory_id: Mapped[str] = mapped_column(String(160))
    event_type: Mapped[str] = mapped_column(String(32))
    transition_key: Mapped[str] = mapped_column(String(64))
    previous_value: Mapped[Any] = mapped_column(JSON)
    current_value: Mapped[Any] = mapped_column(JSON)
    priority: Mapped[str] = mapped_column(String(12))
    explanation: Mapped[str] = mapped_column(Text)
    recommended_action: Mapped[str] = mapped_column(Text)
    evidence_ids: Mapped[list[str]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
