"""Load the portable logistic replay artifact without pickle or scikit-learn."""

from datetime import date
from math import exp
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, FiniteFloat, model_validator

from app.ml.dataset import FEATURES

Unit = Annotated[float, Field(ge=0, le=1, strict=True)]
Age = Annotated[int, Field(ge=0, strict=True)]


class ReplayFeatures(BaseModel):
    model_config = ConfigDict(extra="forbid")

    score_date: date
    epss_version: str
    epss: Unit
    epss_percentile: Unit | None = None
    epss_previous: Unit | None = None
    epss_delta: Annotated[float, Field(ge=-1, le=1, strict=True)] | None = None
    cvss: Annotated[float, Field(ge=0, le=10, strict=True)] | None = None
    nvd_age_days: Age | None = None

    @model_validator(mode="after")
    def coherent_delta(self):
        if self.epss_previous is None and self.epss_delta is not None:
            raise ValueError("An EPSS change requires a previous score.")
        if self.epss_previous is not None and (
            self.epss_delta is None or abs(self.epss - self.epss_previous - self.epss_delta) > 1e-10
        ):
            raise ValueError("EPSS change does not match the dated scores.")
        return self


class LinearReplayArtifact(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: str
    purpose: Literal["offline_rank_replay"]
    epss_version: str
    first_validated_date: date
    last_validated_date: date
    features: list[str]
    medians: list[FiniteFloat]
    missing_indices: list[int]
    mean: list[FiniteFloat]
    scale: list[FiniteFloat]
    coefficients: list[FiniteFloat]
    intercept: FiniteFloat
    max_training_age_days: int | None

    @model_validator(mode="after")
    def compatible(self):
        width = len(FEATURES)
        transformed = width + len(self.missing_indices)
        if (
            self.features != list(FEATURES) or len(self.medians) != width
            or len(set(self.missing_indices)) != len(self.missing_indices)
            or any(not 0 <= index < width for index in self.missing_indices)
            or any(len(values) != transformed for values in (self.mean, self.scale, self.coefficients))
            or min(self.scale) <= 0
            or self.first_validated_date > self.last_validated_date
            or (self.max_training_age_days is not None and self.max_training_age_days < 0)
        ):
            raise ValueError("Inconsistent model schema or preprocessing dimensions.")
        return self

    def ranking_score(self, features: ReplayFeatures) -> float:
        if features.epss_version != self.epss_version or not (
            self.first_validated_date <= features.score_date <= self.last_validated_date
        ):
            raise ValueError("Observation outside this artifact's EPSS version or held-out date range.")
        if (
            features.nvd_age_days is not None
            and (self.max_training_age_days is None or features.nvd_age_days > self.max_training_age_days)
        ):
            raise ValueError("NVD receipt age outside the training range.")
        raw = [getattr(features, name) for name in self.features]
        values = [median if value is None else value for value, median in zip(raw, self.medians, strict=True)]
        values.extend(float(raw[index] is None) for index in self.missing_indices)
        logit = self.intercept + sum(
            coefficient * (value - mean) / scale
            for coefficient, value, mean, scale in zip(self.coefficients, values, self.mean, self.scale, strict=True)
        )
        return 1 / (1 + exp(-logit)) if logit >= 0 else exp(logit) / (1 + exp(logit))


def load_linear_artifact(path: Path) -> LinearReplayArtifact:
    if path.stat().st_size > 128 * 1024:
        raise ValueError("Unexpected model artifact size.")
    return LinearReplayArtifact.model_validate_json(path.read_bytes())
