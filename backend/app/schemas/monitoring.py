from datetime import UTC, datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

UTCDateTime = Annotated[
    datetime, AfterValidator(lambda value: value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)),
]


RunStatus = Literal["pending", "running", "completed", "partial", "failed"]
EventType = Literal[
    "NEW_VULNERABILITY", "KEV_ADDED", "FIX_AVAILABLE", "SEVERITY_CHANGED",
    "RISK_CHANGED", "ADVISORY_NO_LONGER_MATCHED",
]


class SettingsUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = Field(strict=True)
    interval_minutes: int = Field(default=1440, strict=True, ge=15, le=10080)
    risk_threshold: int = Field(default=5, strict=True, ge=1, le=30)


class RunRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    application_id: UUID
    scan_id: UUID | None
    baseline_run_id: UUID | None
    status: RunStatus
    created_at: UTCDateTime
    started_at: UTCDateTime | None
    completed_at: UTCDateTime | None
    components_checked: int
    components_skipped: int
    successful_lookups: int
    failed_lookups: int
    findings_observed: int
    changes_detected: int
    source_failures: dict[str, list[str]]
    warnings: list[str]
    error: str | None
    assessment_complete: bool = False
    risk_threshold: int


class SettingsRead(SettingsUpdate):
    application_id: UUID
    eligible: bool
    last_successful_at: UTCDateTime | None
    next_at: UTCDateTime | None
    latest_status: RunStatus | None
    latest_run: RunRead | None


class Observation(BaseModel):
    name: str
    ecosystem: str
    installed_version: str
    affected: Literal[True] = True
    cves: list[str]
    fixed_versions: list[str] | None
    severity: str | None
    cvss: float | None
    cvss_version: str | None
    cvss_severity: str | None
    kev: bool | None
    kev_cves: dict[str, dict[str, Any]]
    epss: float | None
    epss_date: str | None
    risk_score: float
    risk_priority: str
    risk_policy: str
    risk_missing: list[str]
    risk_inputs: dict[str, Any]
    evidence_ids: list[str]


class AlertEvidence(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    source: str
    external_id: str
    url: str
    retrieved_at: UTCDateTime
    source_timestamp: UTCDateTime | None


class AlertRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    application_id: UUID
    run_id: UUID
    component_id: UUID
    advisory_id: str
    event_type: EventType
    previous_value: Any
    current_value: Any
    priority: str
    explanation: str
    recommended_action: str
    evidence_ids: list[UUID]
    created_at: UTCDateTime
    acknowledged_at: UTCDateTime | None
    package_name: str
    ecosystem: str | None
    installed_version: str | None
    evidence: list[AlertEvidence]


class ObservationRead(BaseModel):
    component_id: UUID
    advisory_id: str
    observation: Observation
