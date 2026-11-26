from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from app.schemas.risk import ContextRead, CvssRead, FactorRead, ImpactRead

Status = Literal["pending", "running", "completed", "failed", "awaiting_review", "approved", "rejected", "revision_requested"]
Decision = Literal["approve", "reject", "request_revision"]
LlmStatus = Literal["used", "unavailable", "invalid_output", "timeout", "provider_error", "skipped"]
Note = Annotated[str, StringConstraints(strip_whitespace=True, max_length=2000, pattern=r"^[^\x00]*$")]
Ref = Annotated[str, StringConstraints(min_length=1, max_length=100)]


class InvestigationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    notes: Note | None = None
    retry_of: UUID | None = None


class ReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Decision
    reviewer: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120, pattern=r"^[^\x00]+$")]
    notes: Note | None = None

    @model_validator(mode="after")
    def revision_reason(self):
        if self.decision == "request_revision" and not self.notes:
            raise ValueError("Describe the requested revision.")
        return self


class ReviewRead(ReviewRequest):
    reviewed_at: datetime


class EvidenceReference(BaseModel):
    id: Ref
    source: str
    source_url: str
    record_id: str
    retrieved_at: datetime
    source_timestamp: datetime | None = None
    stale: bool | None = None
    data: dict[str, Any]
    supports: list[str] = Field(default_factory=list)


class Claim(BaseModel):
    id: str
    text: str
    evidence_ids: list[Ref] = Field(min_length=1)


class AssetRead(BaseModel):
    context: ContextRead
    scan_id: UUID
    component_id: UUID
    package_name: str
    package_version: str
    package_ecosystem: str
    purl: str | None
    impact: ImpactRead
    reference_ids: list[Ref]


class IntelligenceRead(BaseModel):
    vulnerability_id: str
    advisory_summary: str | None = None
    identifiers: dict[str, list[str]]
    match_status: str
    advisory_severity: str | None
    cvss: CvssRead | None
    epss: float | None
    kev: bool | None
    affected_ranges: list[dict[str, Any]]
    source_fixed_versions: list[str]
    verified_fixed_versions: list[str]
    verified_advisory: bool
    advisory_reference_id: Ref | None
    epss_reference_ids: list[Ref]
    reference_ids: list[Ref]
    warnings: list[str]


class RiskRead(BaseModel):
    assessment_id: UUID
    score: float
    priority: str
    policy_version: str
    explanation: str
    scored_at: datetime
    factors: list[FactorRead]
    missing: list[str]
    stale_evidence_sources: list[str]
    reference_id: Ref


class ModelRead(BaseModel):
    available: bool
    version: str | None
    status: str


class Option(BaseModel):
    id: str
    action: Literal["upgrade", "remove_if_unused", "evaluate_replacement"]
    title: str
    package_ecosystem: str | None = None
    installed_version: str | None = None
    advisory_id: str | None = None
    target_version: str | None = None
    verification: Literal["advisory_fixed", "requires_engineering_validation"]
    compatibility: Literal["unverified"] = "unverified"
    validation_steps: list[str]
    evidence_ids: list[Ref] = Field(min_length=1)
    related_advisories: list[str] = Field(default_factory=list)


class LlmRead(BaseModel):
    status: LlmStatus
    provider: str | None = None
    model: str | None = None
    detail: str


class InvestigationReport(BaseModel):
    asset: AssetRead
    intelligence: IntelligenceRead
    risk: RiskRead | None
    ml: ModelRead
    confirmed_facts: list[Claim]
    interpretations: list[Claim]
    recommendations: list[Option]
    next_steps: list[str]
    evidence: list[EvidenceReference]
    warnings: list[str]
    llm: LlmRead
    generated_at: datetime


class InvestigationSummary(BaseModel):
    id: UUID
    finding_id: UUID
    retry_of: UUID | None
    status: Status
    created_at: datetime
    updated_at: datetime
    finished_at: datetime | None
    error: str | None


class StepRead(BaseModel):
    node: str
    position: int
    status: Literal["completed", "skipped", "failed"]
    result: dict[str, Any]
    recorded_at: datetime


class InvestigationRead(InvestigationSummary):
    request: InvestigationRequest
    report: InvestigationReport | None
    steps: list[StepRead]
    review: ReviewRead | None
