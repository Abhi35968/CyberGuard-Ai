import argparse
from collections import defaultdict
import csv
from datetime import UTC, date, datetime, timedelta
from hashlib import sha256
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    auc, average_precision_score, brier_score_loss, confusion_matrix, f1_score, precision_recall_curve,
    precision_score, recall_score, roc_auc_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from threadpoolctl import threadpool_limits

from app.ml.artifact import LinearReplayArtifact, ReplayFeatures
from app.ml.dataset import FEATURES, HORIZON, cve_id, timestamp
from app.ml.sources import EPSS_VERSION, OUTPUT_DIR, write_json
from app.services.risk.policy import ApplicationContext, RiskInputs, score_risk

MODEL_VERSION = "cg-kev90-epss4-1.0"
SEED = 612
REVIEW_BUDGET = 100
UNKNOWN_CONTEXT = ApplicationContext(None, None, None)


def load_data(path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    metadata = json.loads((path / "dataset-metadata.json").read_text(encoding="utf-8"))
    dataset = path / "dataset.csv"
    if sha256(dataset.read_bytes()).hexdigest() != metadata["dataset_sha256"]:
        raise ValueError("Dataset checksum differs from its metadata.")
    if metadata["epss_version"] != EPSS_VERSION or metadata["horizon_days"] != HORIZON:
        raise ValueError("Dataset EPSS version or label horizon is incompatible.")
    cutoff = date.fromisoformat(metadata["label_cutoff"])
    test_start = date.fromisoformat(metadata["test_start"])
    rows = []
    seen = set()
    with dataset.open(encoding="utf-8", newline="") as handle:
        for raw in csv.DictReader(handle):
            identifier = cve_id(raw["cve"])
            day = date.fromisoformat(raw["prediction_date"])
            label_end = day + timedelta(days=HORIZON)
            label = int(raw["label"])
            added = date.fromisoformat(raw["kev_date_added"]) if raw["kev_date_added"] else None
            receipt = timestamp(raw["nvd_received_at"]) if raw["nvd_received_at"] else None
            split = "test" if day >= test_start else "train" if label_end < test_start else "embargo"
            if (
                identifier in seen or timestamp(raw["epss_observed_at"]).date() != day
                or timestamp(raw["prior_epss_observed_at"]).date() >= day
                or label_end > cutoff or date.fromisoformat(raw["label_end"]) != label_end
                or (added is not None and added <= day) or raw["kev_as_of_prediction"] != "0"
                or int(added is not None and day < added <= label_end) != label
                or raw["split"] != split or (receipt and receipt.date() > day)
            ):
                raise ValueError(f"Temporal, label, or uniqueness audit failed for {identifier}.")
            features = ReplayFeatures(
                score_date=day, epss_version=metadata["epss_version"],
                **{
                    feature: (
                        int(raw[feature]) if feature == "nvd_age_days" else float(raw[feature])
                    ) if raw[feature] else None
                    for feature in FEATURES
                },
            )
            if (features.cvss is not None and receipt is None) or features.nvd_age_days != (
                (day - receipt.date()).days if receipt else None
            ):
                raise ValueError(f"Historical receipt and features disagree for {identifier}.")
            seen.add(identifier)
            rows.append({
                "cve": identifier, "day": day, "label": label, "split": split,
                **features.model_dump(include=set(FEATURES)),
            })
    return metadata, rows


def matrix(rows: list[dict[str, Any]]) -> np.ndarray:
    return np.array([[row[name] if row[name] is not None else np.nan for name in FEATURES] for row in rows], dtype=float)


def models() -> dict[str, Pipeline]:
    return {
        "logistic_regression": Pipeline([
            ("impute", SimpleImputer(strategy="median", add_indicator=True, keep_empty_features=True)),
            ("scale", StandardScaler()),
            ("classifier", LogisticRegression(C=1, max_iter=800, random_state=SEED)),
        ]),
        "random_forest": Pipeline([
            ("impute", SimpleImputer(strategy="median", add_indicator=True, keep_empty_features=True)),
            ("classifier", RandomForestClassifier(
                n_estimators=120, max_depth=7, min_samples_leaf=60, n_jobs=1, random_state=SEED,
            )),
        ]),
    }


def baseline_scores(rows: list[dict[str, Any]]) -> dict[str, np.ndarray]:
    return {
        "cvss_only": np.array([row["cvss"] * 10 if row["cvss"] is not None else -1 for row in rows]),
        "cvss_epss_kev": np.array([
            100 * (0.55 * (row["cvss"] / 10 if row["cvss"] is not None else 0.5) + 0.25 * row["epss"])
            for row in rows
        ]),
        "cg_risk_neutral_context": np.array([
            float(score_risk(RiskInputs(row["cvss"], row["epss"], False, UNKNOWN_CONTEXT, None, None)).value)
            for row in rows
        ]),
        "epss_only": np.array([row["epss"] for row in rows]),
    }


def evaluate(
    scores: np.ndarray, rows: list[dict[str, Any]], *, probability_model: bool, budget: int = REVIEW_BUDGET,
) -> dict[str, Any]:
    labels = np.array([row["label"] for row in rows])
    prediction = np.zeros(len(rows), dtype=int)
    cohorts: dict[date, list[int]] = defaultdict(list)
    for index, row in enumerate(rows):
        cohorts[row["day"]].append(index)
    per_month = []
    for day, indices in sorted(cohorts.items()):
        # Unscored CVSS observations are unranked. Other methods score the entire cohort.
        ranked = sorted((index for index in indices if scores[index] >= 0), key=lambda i: (-scores[i], rows[i]["cve"]))
        selected = ranked[:budget]
        prediction[selected] = 1
        relevance = labels[selected]
        positives = int(labels[indices].sum())
        dcg = sum(int(value) / np.log2(position + 2) for position, value in enumerate(relevance))
        idcg = sum(1 / np.log2(position + 2) for position in range(min(positives, budget)))
        first_rank = next((rank for rank, index in enumerate(ranked, start=1) if labels[index]), None)
        per_month.append({
            "date": str(day), "observations": len(indices), "positives": positives, "reviewed": len(selected),
            "true_positives": int(relevance.sum()),
            "ndcg_at_k": float(dcg / idcg) if idcg else None,
            "reciprocal_rank": 1 / first_rank if first_rank else 0,
        })
    ndcg = [month["ndcg_at_k"] for month in per_month if month["ndcg_at_k"] is not None]
    precision_curve, recall_curve, _ = precision_recall_curve(labels, scores)
    output = {
        "roc_auc": float(roc_auc_score(labels, scores)),
        "average_precision": float(average_precision_score(labels, scores)),
        "pr_auc": float(auc(recall_curve, precision_curve)),
        "precision": float(precision_score(labels, prediction, zero_division=0)),
        "recall": float(recall_score(labels, prediction, zero_division=0)),
        "f1": float(f1_score(labels, prediction, zero_division=0)),
        "confusion_matrix": confusion_matrix(labels, prediction, labels=[0, 1]).tolist(),
        "precision_at_k": float(precision_score(labels, prediction, zero_division=0)),
        "recall_at_k": float(recall_score(labels, prediction, zero_division=0)),
        "ndcg_at_k": float(np.mean(ndcg)) if ndcg else None,
        "mrr": float(np.mean([month["reciprocal_rank"] for month in per_month])),
        "monthly": per_month,
    }
    if probability_model:
        output["brier"] = float(brier_score_loss(labels, scores))
        output["calibration"] = [
            {"count": len(group), "mean_score": float(scores[group].mean()), "observed_rate": float(labels[group].mean())}
            for group in np.array_split(np.argsort(scores, kind="stable"), 5) if len(group)
        ]
    return output


def export_linear(model: Pipeline, training: list[dict[str, Any]], metadata: dict) -> LinearReplayArtifact:
    imputer, scaler, classifier = (model[name] for name in ("impute", "scale", "classifier"))
    ages = [row["nvd_age_days"] for row in training if row["nvd_age_days"] is not None]
    return LinearReplayArtifact(
        version=MODEL_VERSION, purpose="offline_rank_replay", epss_version=EPSS_VERSION,
        first_validated_date=metadata["partitions"]["test"]["start"],
        last_validated_date=metadata["partitions"]["test"]["end"],
        features=list(FEATURES), medians=imputer.statistics_.tolist(),
        missing_indices=imputer.indicator_.features_.tolist(),
        mean=scaler.mean_.tolist(), scale=scaler.scale_.tolist(), coefficients=classifier.coef_[0].tolist(),
        intercept=float(classifier.intercept_[0]), max_training_age_days=max(ages, default=None),
    )


def train(output: Path = OUTPUT_DIR) -> dict[str, Any]:
    metadata, rows = load_data(output)
    training, holdout = ([row for row in rows if row["split"] == part] for part in ("train", "test"))
    if any(len({row["label"] for row in part}) != 2 or sum(row["label"] for row in part) < 10 for part in (training, holdout)):
        raise ValueError("This protocol needs at least ten observed positives and both classes in each partition.")
    train_x, test_x = matrix(training), matrix(holdout)
    train_y = np.array([row["label"] for row in training])
    scores = baseline_scores(holdout)
    fitted = models()
    importance: dict[str, list[dict[str, Any]]] = {}
    preprocessing: dict[str, Any] = {}
    with threadpool_limits(limits=2):
        for name, model in fitted.items():
            model.fit(train_x, train_y)
            scores[name] = model.predict_proba(test_x)[:, 1]
            joblib.dump(model, output / f"{name}.joblib", compress=3)
            imputer, classifier = model["impute"], model["classifier"]
            columns = imputer.get_feature_names_out(list(FEATURES)).tolist()
            influence = classifier.coef_[0] if name == "logistic_regression" else classifier.feature_importances_
            importance[name] = sorted(
                [{"feature": column, "value": float(weight)} for column, weight in zip(columns, influence, strict=True)],
                key=lambda item: (-abs(item["value"]), item["feature"]),
            )
            preprocessing[name] = {
                "training_imputation": "median", "medians": imputer.statistics_.tolist(),
                "transformed_columns": columns, "standardized": name == "logistic_regression",
                "classifier_parameters": classifier.get_params(),
            }

    artifact = export_linear(fitted["logistic_regression"], training, metadata)
    write_json(output / "logistic-replay.json", artifact.model_dump(mode="json"))
    metrics = {name: evaluate(value, holdout, probability_model=name in fitted) for name, value in scores.items()}
    metrics["training_prevalence_brier"] = float(brier_score_loss(
        [row["label"] for row in holdout], np.full(len(holdout), train_y.mean())
    ))
    with (output / "heldout-rankings.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["cve", "prediction_date", "label", *scores.keys()])
        for position, row in enumerate(holdout):
            writer.writerow([row["cve"], row["day"], row["label"], *(
                score[position] if score[position] >= 0 else "" for score in scores.values()
            )])

    holdout_positives = sum(row["label"] for row in holdout)
    report = {
        "version": MODEL_VERSION,
        "trained_at": datetime.now(UTC).isoformat(),
        "status": "offline_evaluation",
        "available": False,
        "target": "Addition to the pinned CISA KEV catalog within the next 90 days",
        "validated_epss_version": EPSS_VERSION,
        "horizon_days": HORIZON,
        "features": FEATURES,
        "partitions": metadata["partitions"],
        "exclusions": metadata["exclusions"],
        "label_cutoff": metadata["label_cutoff"],
        "kev_commit": metadata["kev_commit"],
        "dataset_sha256": metadata["dataset_sha256"],
        "review_budget_per_month": REVIEW_BUDGET,
        "evaluation": metrics,
        "feature_importance": importance,
        "preprocessing": preprocessing,
        "software": {"sklearn": sklearn.__version__, "numpy": np.__version__, "seed": SEED},
        "deployment_notes": [
            "Evaluation used EPSS v4. The current FIRST feed uses v5.",
            "Live findings lack the validated historical cohort and matched point-in-time feature inputs.",
            f"The temporal holdout contains {holdout_positives} observed KEV additions. "
            "This limits confidence in model comparisons and calibration.",
            "The outcome is KEV catalog addition. Organizational impact and incident outcomes require separate labels.",
        ],
    }
    write_json(output / "experiment-report.json", report)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train and evaluate the offline 90-day KEV experiment.")
    parser.add_argument("--output", type=Path, default=OUTPUT_DIR)
    report = train(parser.parse_args().output)
    for name, metrics in report["evaluation"].items():
        if isinstance(metrics, dict):
            print(
                f"{name}: AP={metrics['average_precision']:.4f} "
                f"ROC-AUC={metrics['roc_auc']:.4f} P@100={metrics['precision_at_k']:.4f}",
                flush=True,
            )
