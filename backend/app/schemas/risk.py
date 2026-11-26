from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.inventory import InventoryPage

Priority = Literal["critical", "high", "medium", "low"]


class ContextRead(BaseModel):
    application_id: UUID
    application_name: str
    criticality: str | None
    environment: str | None
    internet_exposed: bool | None


class PathNodeRead(BaseModel):
    component_id: UUID
    bom_ref: str | None
    name: str
    version: str | None


class TraceRead(BaseModel):
    relationship: Literal["direct", "transitive", "unknown"]
    depth: int | None
    observed_depth: int | None
    shortest_path: list[PathNodeRead]
    path_count: int | None
    graph_complete: bool
    cyclic_path_region: bool
    path_count_overflow: bool


class AffectedApplication(BaseModel):
    application_id: UUID
    application_name: str
    scan_id: UUID
    occurrences: int
    path: TraceRead


class ImpactRead(BaseModel):
    local: TraceRead
    affected_application_count: int
    shared: bool
    applications: list[AffectedApplication]


class CvssRead(BaseModel):
    score: float
    version: str
    vector: str
    severity: str | None
    cve: str
    evidence_id: UUID


class AssessmentRead(BaseModel):
    id: UUID
    finding_id: UUID
    vulnerability_id: str
    identifiers: dict[str, list[str]]
    package_name: str
    package_version: str
    advisory_severity: str | None
    cvss: CvssRead | None
    epss: float | None
    kev: bool | None
    source_listed_fix: bool
    context: ContextRead
    score: float
    priority: Priority
    policy_version: str
    explanation: str
    missing: list[str]
    scored_at: datetime
    previously_confirmed: bool
    stale_evidence_sources: list[str]
    impact: ImpactRead


class FactorRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    key: str
    value: Any
    normalized: float
    weight: int
    points: float
    missing: bool
    reason: str
    evidence_ids: list[UUID]


class AssessmentDetail(AssessmentRead):
    policy: dict[str, Any]
    factors: list[FactorRead]


class AssessmentHistory(InventoryPage[AssessmentDetail]):
    current_assessment_id: UUID | None


class RiskSummary(BaseModel):
    total_findings: int
    assessed_findings: int
    priority_counts: dict[Priority, int]
    kev_findings: int
    affected_application_count: int | None
    policy_version: str
    highest_priority_findings: list[AssessmentRead] = Field(default_factory=list)
