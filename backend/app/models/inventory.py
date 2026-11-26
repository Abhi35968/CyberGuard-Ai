from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import (
    JSON, Boolean, DateTime, ForeignKey, ForeignKeyConstraint, Index, String, Text,
    UniqueConstraint, func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class Application(Base):
    __tablename__ = "applications"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str | None] = mapped_column(Text)
    criticality: Mapped[str] = mapped_column(String(16))
    environment: Mapped[str] = mapped_column(String(80))
    internet_exposed: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    application_id: Mapped[UUID] = mapped_column(
        ForeignKey("applications.id", ondelete="CASCADE"), index=True
    )
    status: Mapped[str] = mapped_column(String(16))
    original_filename: Mapped[str] = mapped_column(String(255))
    sbom_format: Mapped[str] = mapped_column(String(16))
    sbom_spec_version: Mapped[str] = mapped_column(String(8))
    upload_hash: Mapped[str] = mapped_column(String(64))
    total_components: Mapped[int]
    total_dependency_edges: Mapped[int]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error_message: Mapped[str | None] = mapped_column(Text)
    sbom_metadata: Mapped[dict[str, Any]] = mapped_column(JSON)
    summary_json: Mapped[dict[str, Any]] = mapped_column(JSON)


class Component(Base):
    __tablename__ = "components"
    __table_args__ = (
        UniqueConstraint("scan_id", "id", name="uq_components_scan_id_id"),
        UniqueConstraint("scan_id", "bom_ref", name="uq_components_scan_bom_ref"),
        Index("ix_components_scan_root_id", "scan_id", "is_root", "id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    scan_id: Mapped[UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    bom_ref: Mapped[str | None] = mapped_column(String(512))
    name: Mapped[str] = mapped_column(Text)
    original_name: Mapped[str | None] = mapped_column(Text)
    version: Mapped[str | None] = mapped_column(Text)
    ecosystem: Mapped[str | None] = mapped_column(String(80))
    purl: Mapped[str | None] = mapped_column(Text)
    component_type: Mapped[str] = mapped_column(String(32))
    scope: Mapped[str | None] = mapped_column(String(16))
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON)
    is_root: Mapped[bool] = mapped_column(Boolean, default=False)


class DependencyEdge(Base):
    __tablename__ = "dependency_edges"
    __table_args__ = (
        ForeignKeyConstraint(
            ["scan_id", "source_component_id"], ["components.scan_id", "components.id"],
            name="fk_edges_source_in_scan", ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["scan_id", "target_component_id"], ["components.scan_id", "components.id"],
            name="fk_edges_target_in_scan", ondelete="CASCADE",
        ),
        UniqueConstraint(
            "scan_id", "source_component_id", "target_component_id", name="uq_edges_scan_pair"
        ),
        Index("ix_edges_scan_id_id", "scan_id", "id"),
        Index("ix_edges_scan_target", "scan_id", "target_component_id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    scan_id: Mapped[UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    source_component_id: Mapped[UUID]
    target_component_id: Mapped[UUID]
