from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

AnalysisStatus = Literal["not_started", "running", "completed", "partial", "unavailable", "failed"]


class Coverage(BaseModel):
    cve_count: int = 0
    available: dict[str, int] = Field(default_factory=dict)
    vulnerabilities_without_cve: int = 0
    incomplete: bool = False


class VulnerabilitySummary(BaseModel):
    scan_id: UUID
    status: AnalysisStatus
    analysis_timestamp: datetime | None = None
    started_at: datetime | None = None
    components_analyzed: int = 0
    components_skipped: int = 0
    component_outcomes: dict[str, int] = Field(default_factory=dict)
    vulnerabilities_detected: int | None = None
    findings_detected: int | None = None
    severity_counts: dict[str, int] | None = None
    kev_count: int | None = None
    enrichment_coverage: Coverage = Field(default_factory=Coverage)
    source_failures: dict[str, list[str]] = Field(default_factory=dict)


class EvidenceRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    source: str
    external_id: str
    url: str
    retrieved_at: datetime
    source_timestamp: datetime | None
    expires_at: datetime
    freshness: Literal["fresh", "stale"]
    payload: dict[str, Any]


class VulnerabilityRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    summary: str | None
    details: str | None
    affected: list[dict[str, Any]]
    severity: list[dict[str, Any]]
    references: list[dict[str, Any]]
    published_at: datetime | None
    modified_at: datetime
    aliases: dict[str, list[str]]
    source: EvidenceRead


class FindingRead(BaseModel):
    id: UUID
    scan_id: UUID
    component_id: UUID
    vulnerability_id: str
    identifiers: dict[str, list[str]]
    package_name: str
    package_version: str
    package_ecosystem: str
    match_status: str
    detected_at: datetime
    severity: str | None
    kev: bool | None
    epss: float | None


class FindingDetail(FindingRead):
    purl: str | None = None
    summary: str | None
    details: str | None
    affected_ranges: list[dict[str, Any]]
    fixed_versions: list[str]
    severity_information: list[dict[str, Any]]
    evidence: list[EvidenceRead]
