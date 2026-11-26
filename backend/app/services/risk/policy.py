from dataclasses import asdict, dataclass
from decimal import Decimal, ROUND_HALF_UP
from math import isfinite
from typing import Any

CRITICALITY = {"low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0}
ENVIRONMENT = {"development": 0.15, "staging": 0.5, "production": 1.0}


@dataclass(frozen=True)
class ApplicationContext:
    criticality: str | None
    environment: str | None
    internet_exposed: bool | None


def normalize_context(
    criticality: str | None, environment: str | None, internet_exposed: bool | None
) -> ApplicationContext:
    criticality = criticality.strip().lower() if isinstance(criticality, str) else None
    environment = environment.strip().lower() if isinstance(environment, str) else None
    environment = {"prod": "production", "stage": "staging", "dev": "development"}.get(environment, environment)
    return ApplicationContext(
        criticality if criticality in CRITICALITY else None,
        environment if environment in ENVIRONMENT else None,
        internet_exposed if isinstance(internet_exposed, bool) else None,
    )


@dataclass(frozen=True)
class RiskPolicy:
    version: str = "cg-risk-1.0"
    weights: tuple[tuple[str, int], ...] = (
        ("cvss", 25), ("epss", 15), ("kev", 20), ("criticality", 14),
        ("environment", 8), ("internet_exposure", 10), ("dependency", 4), ("shared_impact", 4),
    )
    thresholds: tuple[tuple[str, int], ...] = (
        ("critical", 80), ("high", 65), ("medium", 40), ("low", 0),
    )
    unknown: float = 0.5
    kev_floor: int = 65
    exposed_production_kev_floor: int = 80
    extra_apps_for_full_weight: int = 3

    def __post_init__(self) -> None:
        names = {"cvss", "epss", "kev", "criticality", "environment", "internet_exposure", "dependency", "shared_impact"}
        values = dict(self.weights)
        if len(self.weights) != len(names) or values.keys() != names or sum(values.values()) != 100 or min(values.values()) < 0:
            raise ValueError("Policy weights must cover every factor and total 100.")
        levels = dict(self.thresholds)
        if (
            tuple(levels) != ("critical", "high", "medium", "low")
            or not 100 >= levels["critical"] > levels["high"] > levels["medium"] > levels["low"] == 0
            or not 0 <= self.unknown <= 1
            or not 0 <= self.kev_floor <= self.exposed_production_kev_floor <= 100
            or self.extra_apps_for_full_weight < 1
        ):
            raise ValueError("Invalid scoring policy.")

    def snapshot(self) -> dict[str, Any]:
        return {
            **asdict(self), "criticality_scale": CRITICALITY.copy(), "environment_scale": ENVIRONMENT.copy(),
            "dependency_scale": "1 divided by confirmed shortest depth",
            "shared_impact_scale": "additional observed applications divided by configured saturation",
            "critical_kev_context": ["production", True, ["high", "critical"]],
            "rounding": "decimal half-up to two places",
        }


POLICY = RiskPolicy()


@dataclass(frozen=True)
class RiskInputs:
    cvss: float | None
    epss: float | None
    kev: bool | None
    context: ApplicationContext
    dependency_depth: int | None
    affected_applications: int | None


@dataclass(frozen=True)
class Contribution:
    key: str
    value: Any
    normalized: float
    weight: int
    points: Decimal
    missing: bool
    reason: str


@dataclass(frozen=True)
class Score:
    value: Decimal
    priority: str
    factors: tuple[Contribution, ...]
    missing: tuple[str, ...]
    explanation: str


def number(value: Any, maximum: float) -> float | None:
    if isinstance(value, (float, int)) and not isinstance(value, bool):
        value = float(value)
        if isfinite(value) and 0 <= value <= maximum:
            return value
    return None


def score_risk(inputs: RiskInputs, policy: RiskPolicy = POLICY) -> Score:
    cvss, epss, kev, context = inputs.cvss, inputs.epss, inputs.kev, inputs.context
    cvss, epss = number(cvss, 10), number(epss, 1)
    kev = kev if isinstance(kev, bool) else None
    depth, count = inputs.dependency_depth, inputs.affected_applications
    exposed = context.internet_exposed
    values: dict[str, tuple[Any, float | None, str]] = {
        "cvss": (cvss, cvss / 10 if cvss is not None else None, f"CVSS base score {cvss:g}" if cvss is not None else ""),
        "epss": (epss, epss, f"EPSS probability {epss:.4%}" if epss is not None else ""),
        "kev": (kev, float(kev) if kev is not None else None, "Listed in CISA KEV" if kev else "Absent from the retrieved KEV catalog"),
        "criticality": (context.criticality, CRITICALITY.get(context.criticality), f"{context.criticality} application criticality"),
        "environment": (context.environment, ENVIRONMENT.get(context.environment), f"{context.environment} environment"),
        "internet_exposure": (exposed, float(exposed) if exposed is not None else None, "Internet exposure recorded" if exposed else "No internet exposure recorded"),
        "dependency": (depth, 1 / depth if depth and depth > 0 else None, "Direct dependency" if depth == 1 else f"Transitive dependency at depth {depth}"),
        "shared_impact": (count, min(1, (count - 1) / policy.extra_apps_for_full_weight) if count and count > 0 else None, f"Exact package version observed in {count} application inventories"),
    }
    factors: list[Contribution] = []
    for key, weight in policy.weights:
        value, normalized, reason = values[key]
        missing = normalized is None
        effective = policy.unknown if missing else normalized
        factors.append(Contribution(
            key, value, effective, weight, Decimal(str(effective)) * weight, missing,
            f"Input unavailable. Policy default {policy.unknown:g} applied." if missing else reason,
        ))
    total = sum((factor.points for factor in factors), Decimal(0))
    if kev:
        exposed_production = (
            context.environment == "production" and exposed is True and context.criticality in {"high", "critical"}
        )
        floor = policy.exposed_production_kev_floor if exposed_production else policy.kev_floor
        if floor > total:
            reason = (
                "KEV-listed vulnerability on an exposed, high or critical production application"
                if exposed_production else "CISA KEV listing"
            )
            factors.append(Contribution("kev_floor", floor, floor / 100, 0, floor - total, False, f"{reason} sets a minimum score of {floor}"))
            total = Decimal(floor)
    score = total.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    priority = next(level for level, cutoff in policy.thresholds if score >= cutoff)
    missing = tuple(factor.key for factor in factors if factor.missing)
    known = [factor.reason for factor in factors if not factor.missing and factor.points > 0]
    explanation = ". ".join(known) + "." if known else "No measured factor contributes positive points."
    if missing:
        explanation += " Policy defaults apply to " + ", ".join(missing) + "."
    return Score(score, priority, tuple(factors), missing, explanation)
