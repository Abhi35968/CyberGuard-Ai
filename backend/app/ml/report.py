"""Serve validated experiment metadata without loading executable model files."""

from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, Field, ValidationError

REPORT_PATH = Path(__file__).with_name("experiment-report.json")
MAX_METADATA_BYTES = 128 * 1024
Rate = Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]


class Partition(BaseModel):
    rows: int = Field(ge=0)
    positive: int = Field(ge=0)
    negative: int = Field(ge=0)
    start: str | None = None
    end: str | None = None


class MetricSummary(BaseModel):
    average_precision: Rate
    pr_auc: Rate
    roc_auc: Rate
    precision_at_k: Rate
    recall_at_k: Rate
    f1: Rate
    ndcg_at_k: Rate | None = None
    brier: Rate | None = None


class FeatureInfluence(BaseModel):
    feature: str
    value: float = Field(allow_inf_nan=False)


class ModelInfo(BaseModel):
    version: str | None = None
    trained_at: AwareDatetime | None = None
    status: Literal["offline_evaluation", "unavailable"] = "unavailable"
    available: Literal[False] = False
    target: str | None = None
    validated_epss_version: str | None = None
    horizon_days: int | None = None
    features: dict[str, str] = Field(default_factory=dict)
    partitions: dict[str, Partition] = Field(default_factory=dict)
    review_budget_per_month: int | None = None
    evaluation: dict[str, MetricSummary | float] = Field(default_factory=dict)
    feature_importance: dict[str, list[FeatureInfluence]] = Field(default_factory=dict)
    deployment_notes: list[str] = Field(min_length=1)


class ExperimentReport(ModelInfo):
    version: str
    trained_at: AwareDatetime
    status: Literal["offline_evaluation"]
    target: str
    validated_epss_version: str
    horizon_days: int = Field(gt=0)
    review_budget_per_month: int = Field(gt=0)


def load_model_info(path: Path) -> ModelInfo:
    try:
        if path.stat().st_size > MAX_METADATA_BYTES:
            raise ValueError("Oversized model metadata.")
        return ExperimentReport.model_validate_json(path.read_bytes())
    except (OSError, ValidationError, ValueError):
        return ModelInfo(deployment_notes=["Validated ML experiment metadata is unavailable. Deterministic prioritization remains available."])


@lru_cache(maxsize=1)
def get_model_info() -> ModelInfo:
    return load_model_info(REPORT_PATH)
