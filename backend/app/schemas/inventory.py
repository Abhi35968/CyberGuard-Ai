from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, StringConstraints

Criticality = Literal["low", "medium", "high", "critical"]
AppName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120, pattern=r"^[^\x00]+$")]
Environment = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80, pattern=r"^[^\x00]+$")]
Description = Annotated[str, StringConstraints(max_length=2000, pattern=r"^[^\x00]*$")]


class ApplicationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: AppName
    description: Description | None = None
    criticality: Criticality
    environment: Environment
    internet_exposed: bool


class ApplicationRead(ApplicationCreate):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    created_at: datetime


class ScanRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    application_id: UUID
    status: str
    original_filename: str
    sbom_format: str
    sbom_spec_version: str
    upload_hash: str
    total_components: int
    total_dependency_edges: int
    created_at: datetime
    completed_at: datetime | None
    error_message: str | None
    sbom_metadata: dict[str, Any]


class InventorySummary(BaseModel):
    total_components: int
    total_dependency_edges: int
    ecosystem_distribution: dict[str, int]
    direct_dependency_count: int | None
    transitive_dependency_count: int | None
    components_with_missing_versions: int
    root_bom_ref: str | None
    has_cycles: bool
    warnings: list[str]


class ScanUploadResponse(BaseModel):
    scan_id: UUID
    status: str
    summary: InventorySummary


class ComponentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    scan_id: UUID
    bom_ref: str | None
    name: str
    original_name: str | None = None
    identity_status: str = "missing_identity"
    version: str | None
    ecosystem: str | None
    purl: str | None
    component_type: str
    scope: str | None
    metadata_json: dict[str, Any]


class DependencyRead(BaseModel):
    id: UUID
    scan_id: UUID
    source_component_id: UUID
    target_component_id: UUID
    source_bom_ref: str
    target_bom_ref: str
    relationship: Literal["depends_on"] = "depends_on"


class InventoryPage[T](BaseModel):
    items: list[T]
    total: int
    offset: int
    limit: int
