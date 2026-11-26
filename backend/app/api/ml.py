from typing import Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from sqlalchemy import func, select

from app.api.inventory import DbSession, Limit, Offset, scan_or_404
from app.api.risk import latest_for_scan
from app.ml.report import ModelInfo, get_model_info
from app.models.risk import RiskAssessment
from app.models.vulnerabilities import Finding
from app.schemas.inventory import InventoryPage

router = APIRouter(prefix="/api/v1", tags=["ml"])


class PredictionAvailability(BaseModel):
    finding_id: UUID
    vulnerability_id: str
    package_name: str
    package_version: str
    status: Literal["unavailable"] = "unavailable"
    ranking_score: None = None
    model_version: str | None
    deterministic_risk_score: float | None
    deterministic_policy_version: str | None
    reasons: list[str]


class ScanMLSummary(InventoryPage[PredictionAvailability]):
    model_available: Literal[False] = False
    model_version: str | None
    reasons: list[str]


def query_for_scan(scan_id: UUID):
    latest = latest_for_scan(scan_id)
    return (
        select(Finding, RiskAssessment.score, RiskAssessment.policy_version)
        .outerjoin(latest, (latest.c.finding_id == Finding.id) & (latest.c.position == 1))
        .outerjoin(RiskAssessment, RiskAssessment.id == latest.c.assessment_id)
        .where(Finding.scan_id == scan_id)
    )


def availability(finding: Finding, score: float | None, policy: str | None, info: ModelInfo) -> PredictionAvailability:
    return PredictionAvailability(
        finding_id=finding.id, vulnerability_id=finding.vulnerability_id,
        package_name=finding.match_details["package_name"], package_version=finding.match_details["package_version"],
        model_version=info.version, deterministic_risk_score=score, deterministic_policy_version=policy,
        reasons=info.deployment_notes,
    )


@router.get("/ml/model-info", response_model=ModelInfo)
def model_info() -> ModelInfo:
    return get_model_info()


@router.post("/findings/{finding_id}/ml-prediction", response_model=PredictionAvailability)
def prediction(finding_id: UUID, db: DbSession) -> PredictionAvailability:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(404, "Finding not found.")
    row = db.execute(query_for_scan(finding.scan_id).where(Finding.id == finding_id)).one()
    item, score, policy = row
    return availability(item, float(score) if score is not None else None, policy, get_model_info())


@router.get("/scans/{scan_id}/ml-summary", response_model=ScanMLSummary)
def scan_ml_summary(scan_id: UUID, db: DbSession, offset: Offset = 0, limit: Limit = 20) -> ScanMLSummary:
    scan_or_404(db, scan_id)
    info = get_model_info()
    total = db.scalar(select(func.count()).select_from(Finding).where(Finding.scan_id == scan_id)) or 0
    query = query_for_scan(scan_id).order_by(Finding.id).offset(offset).limit(limit)
    return ScanMLSummary(
        items=[availability(finding, float(score) if score is not None else None, policy, info)
               for finding, score, policy in db.execute(query)],
        total=total, offset=offset, limit=limit, model_version=info.version, reasons=info.deployment_notes,
    )
