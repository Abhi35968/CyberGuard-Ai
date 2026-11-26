from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import (
    JSON, DateTime, ForeignKey, ForeignKeyConstraint, Index, String, Text, UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id: Mapped[str] = mapped_column(String(160), primary_key=True)
    summary: Mapped[str | None] = mapped_column(Text)
    details: Mapped[str | None] = mapped_column(Text)
    affected: Mapped[list[dict[str, Any]]] = mapped_column(JSON)
    severity: Mapped[list[dict[str, Any]]] = mapped_column(JSON)
    references: Mapped[list[dict[str, Any]]] = mapped_column(JSON)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    modified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    osv_evidence_id: Mapped[UUID] = mapped_column(ForeignKey("evidence.id"))


class VulnerabilityAlias(Base):
    __tablename__ = "vulnerability_aliases"

    vulnerability_id: Mapped[str] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"), primary_key=True
    )
    identifier: Mapped[str] = mapped_column(String(160), primary_key=True, index=True)
    kind: Mapped[str] = mapped_column(String(12))


class Evidence(Base):
    __tablename__ = "evidence"

    id: Mapped[UUID] = mapped_column(primary_key=True)
    source: Mapped[str] = mapped_column(String(12))
    external_id: Mapped[str] = mapped_column(String(160))
    url: Mapped[str] = mapped_column(Text)
    retrieved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    source_timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    payload: Mapped[dict[str, Any]] = mapped_column(JSON)


class VulnerabilityAnalysis(Base):
    __tablename__ = "vulnerability_analyses"

    scan_id: Mapped[UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True
    )
    run_id: Mapped[UUID]
    status: Mapped[str] = mapped_column(String(24))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    summary_json: Mapped[dict[str, Any]] = mapped_column(JSON)
    component_statuses: Mapped[dict[str, str]] = mapped_column(JSON)


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        ForeignKeyConstraint(
            ["scan_id", "component_id"], ["components.scan_id", "components.id"],
            name="fk_findings_component_in_scan", ondelete="CASCADE",
        ),
        UniqueConstraint("scan_id", "component_id", "vulnerability_id", name="uq_finding_match"),
        Index("ix_findings_scan_id_id", "scan_id", "id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    scan_id: Mapped[UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    component_id: Mapped[UUID]
    vulnerability_id: Mapped[str] = mapped_column(
        ForeignKey("vulnerabilities.id"), index=True
    )
    match_status: Mapped[str] = mapped_column(String(24))
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    severity: Mapped[str | None] = mapped_column(String(12))
    match_details: Mapped[dict[str, Any]] = mapped_column(JSON)


class FindingEvidence(Base):
    __tablename__ = "finding_evidence"

    finding_id: Mapped[UUID] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True
    )
    evidence_id: Mapped[UUID] = mapped_column(ForeignKey("evidence.id"), primary_key=True, index=True)
