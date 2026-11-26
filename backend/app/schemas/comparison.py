from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.monitoring import AlertEvidence, UTCDateTime
from app.schemas.risk import TraceRead

Change = Literal["added", "removed", "upgraded", "downgraded", "unchanged", "metadata_changed", "uncertain"]
Classification = Literal["cleared", "remaining", "introduced", "uncertain"]
Outcome = Literal[
    "VERIFIED_CLEARED", "REMAINS_VULNERABLE", "FIX_VERSION_SATISFIED",
    "FIX_AVAILABLE_NOT_APPLIED", "UNCERTAIN", "NOT_APPLICABLE",
]


class CompareRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    original_scan_id: UUID
    replacement_scan_id: UUID


class RiskTotals(BaseModel):
    findings: int
    assessed: int
    priorities: dict[str, int]
    highest_score: float | None
    mean_score: float | None


class ComparisonSummary(BaseModel):
    components: dict[str, int]
    dependencies: dict[str, int]
    findings: dict[str, int]
    graph_complete: bool
    original_analysis_status: str
    original_analysis_at: datetime | None
    replacement_components_checked: int
    unverified_packages: int
    lookup_outcomes: dict[str, int]
    source_failures: dict[str, list[str]]
    warnings: list[str]
    original_risk: RiskTotals
    replacement_risk: RiskTotals
    risk_comparable: bool
    original_upload_hash: str
    replacement_upload_hash: str


class ComparisonRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    application_id: UUID
    original_scan_id: UUID
    replacement_scan_id: UUID
    retry_of: UUID | None
    status: Literal["pending", "running", "completed", "partial", "failed"]
    created_at: UTCDateTime
    started_at: UTCDateTime | None
    completed_at: UTCDateTime | None
    policy_version: str
    summary: ComparisonSummary | None
    error: str | None


class PackageState(BaseModel):
    component_id: UUID
    name: str
    ecosystem: str | None
    version: str | None
    purl: str | None
    bom_ref: str | None


class Compatibility(BaseModel):
    status: Literal["NO_METADATA", "UNRESOLVED", "DECLARED_CONSTRAINTS_SATISFIED", "INCOMPATIBLE", "NOT_APPLICABLE"]
    constraints: list[str] = Field(default_factory=list)
    detail: str
    build_test_status: Literal["NOT_RUN"] = "NOT_RUN"


class ComponentChange(BaseModel):
    change: Change
    original: PackageState | None
    replacement: PackageState | None
    metadata_changed: bool
    explanation: str
    compatibility: Compatibility
    original_lookup: str | None = None
    replacement_lookup: str | None = None


class DependencyChange(BaseModel):
    change: Literal["added", "removed", "relationship_changed"]
    component: str
    dependency: str
    previous_relationship: str | None = None
    current_relationship: str | None = None


class FindingState(BaseModel):
    advisory_id: str
    finding_id: UUID | None = None
    identifiers: dict[str, list[str]]
    affected_status: Literal["affected", "previously_confirmed", "not_affected", "not_present", "not_verified"]
    fixed_versions: list[str] = Field(default_factory=list)
    affected_ranges: list[dict[str, Any]] = Field(default_factory=list)
    cvss: float | None = None
    severity: str | None = None
    kev: bool | None = None
    epss: float | None = None
    risk_score: float | None = None
    risk_priority: str | None = None
    path: TraceRead | None = None
    evidence_ids: list[UUID] = Field(default_factory=list)


class FindingComparison(BaseModel):
    classification: Classification
    outcome: Outcome
    advisory_id: str
    original_component: PackageState | None
    replacement_component: PackageState | None
    original: FindingState | None
    replacement: FindingState | None
    reason_code: str
    explanation: str
    fixed_boundary: str | None = None
    compatibility: Compatibility
    evidence: list[AlertEvidence] = Field(default_factory=list)
