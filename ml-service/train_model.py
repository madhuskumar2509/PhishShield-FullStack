import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from feature_extractor import FEATURE_DESCRIPTIONS, FEATURE_NAMES, extract_feature_vector, get_root_domain

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DATASET_PATH = Path(
    os.environ.get("DATASET_PATH") or (BASE_DIR.parent / "datasets" / "phishing_urls.csv")
)
ARTIFACTS_DIR = BASE_DIR / "artifacts"
MODEL_VERSION = "phishshield-ml-2.0.0"


def clean_dataset(df: pd.DataFrame) -> tuple[pd.DataFrame, int]:
    initial_count = len(df)
    df = df.copy()
    if "url" not in df.columns or "label" not in df.columns:
        raise ValueError("Dataset CSV must contain 'url' and 'label' columns.")

    df = df.dropna(subset=["url", "label"])
    df["url"] = df["url"].astype(str).str.strip()
    df = df[df["url"].str.len() >= 4]
    df["label"] = pd.to_numeric(df["label"], errors="coerce")
    df = df[df["label"].isin([0, 1])]
    df["label"] = df["label"].astype(int)

    # Deduplicate identical URLs before splitting
    df = df.drop_duplicates(subset=["url"], keep="first").reset_index(drop=True)

    if "root_domain" not in df.columns:
        df["root_domain"] = ""
    else:
        df["root_domain"] = df["root_domain"].fillna("").astype(str).str.strip().str.lower()

    def resolve_group(row: pd.Series) -> str:
        if row["root_domain"]:
            return row["root_domain"]
        raw = row["url"] if "://" in row["url"] else f"http://{row['url']}"
        host = (urlparse(raw).hostname or "").lower()
        return get_root_domain(host) or host or row["url"]

    df["root_domain"] = df.apply(resolve_group, axis=1)
    removed_count = initial_count - len(df)
    return df, removed_count


def evaluate_model(y_true: np.ndarray, y_pred: np.ndarray, y_prob: np.ndarray) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0
    try:
        auc = float(roc_auc_score(y_true, y_prob)) if len(set(y_true.tolist())) > 1 else 0.5
    except Exception:
        auc = 0.5

    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1Score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "rocAuc": round(auc, 4),
        "falsePositiveRate": round(fpr, 4),
        "falseNegativeRate": round(fnr, 4),
        "confusionMatrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        },
    }


def select_best_model(model_metrics: dict[str, dict]) -> str:
    # Rank by F1-score, then ROC-AUC, then lowest False-Negative Rate
    ranked = sorted(
        model_metrics.items(),
        key=lambda item: (
            item[1]["f1Score"],
            item[1]["rocAuc"],
            -item[1]["falseNegativeRate"],
        ),
        reverse=True,
    )
    return ranked[0][0]


def train_and_evaluate(dataset_path: Path | None = None) -> dict:
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    target_path = Path(dataset_path) if dataset_path else DEFAULT_DATASET_PATH
    raw_df = pd.read_csv(target_path)
    df, duplicates_removed = clean_dataset(raw_df)

    X = np.array([extract_feature_vector(u) for u in df["url"]], dtype=float)
    y = df["label"].to_numpy(dtype=int)
    groups = df["root_domain"].astype(str).to_numpy()

    splitter = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=42)
    train_idx, test_idx = next(splitter.split(X, y, groups))

    train_domains = set(groups[train_idx])
    test_domains = set(groups[test_idx])
    overlap = train_domains.intersection(test_domains)
    assert len(overlap) == 0, f"Domain leakage detected: {overlap}"

    X_train, X_test = X[train_idx], X[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]

    # 1. Baseline: Random Forest
    rf_model = RandomForestClassifier(
        n_estimators=200,
        max_depth=12,
        min_samples_leaf=2,
        random_state=42,
    )
    rf_model.fit(X_train, y_train)
    rf_prob = rf_model.predict_proba(X_test)[:, 1]
    rf_preds = (rf_prob >= 0.5).astype(int)
    rf_metrics = evaluate_model(y_test, rf_preds, rf_prob)

    # 2. Logistic Regression
    lr_pipeline = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(max_iter=1000, C=1.0, random_state=42)),
    ])
    lr_pipeline.fit(X_train, y_train)
    lr_prob = lr_pipeline.predict_proba(X_test)[:, 1]
    lr_preds = (lr_prob >= 0.5).astype(int)
    lr_metrics = evaluate_model(y_test, lr_preds, lr_prob)

    # 3. Gradient Boosting
    gb_model = GradientBoostingClassifier(
        n_estimators=150,
        learning_rate=0.08,
        max_depth=3,
        random_state=42,
    )
    gb_model.fit(X_train, y_train)
    gb_prob = gb_model.predict_proba(X_test)[:, 1]
    gb_preds = (gb_prob >= 0.5).astype(int)
    gb_metrics = evaluate_model(y_test, gb_preds, gb_prob)

    models_map = {
        "randomForest": rf_metrics,
        "logisticRegression": lr_metrics,
        "gradientBoosting": gb_metrics,
    }
    selected_model_key = select_best_model(models_map)

    selected_estimator = {
        "randomForest": rf_model,
        "logisticRegression": lr_pipeline,
        "gradientBoosting": gb_model,
    }[selected_model_key]

    if hasattr(selected_estimator, "feature_importances_"):
        raw_importances = selected_estimator.feature_importances_
    else:
        raw_importances = rf_model.feature_importances_

    importances = [
        {
            "feature": name,
            "importance": round(float(imp), 4),
            "description": FEATURE_DESCRIPTIONS.get(name, name),
        }
        for name, imp in zip(FEATURE_NAMES, raw_importances)
    ]
    importances.sort(key=lambda item: item["importance"], reverse=True)

    # Save individual & combined artifacts with Joblib
    joblib.dump(rf_model, ARTIFACTS_DIR / "random_forest.joblib")
    joblib.dump(lr_pipeline, ARTIFACTS_DIR / "logistic_regression.joblib")
    joblib.dump(gb_model, ARTIFACTS_DIR / "gradient_boosting.joblib")
    joblib.dump(selected_estimator, ARTIFACTS_DIR / "best_model.joblib")

    bg_count = min(60, len(X_train))
    np.save(ARTIFACTS_DIR / "background_sample.npy", X_train[:bg_count])

    try:
        dataset_display = str(target_path.relative_to(BASE_DIR.parent))
    except ValueError:
        dataset_display = target_path.name

    report = {
        "modelVersion": MODEL_VERSION,
        "trainedAt": datetime.now(timezone.utc).isoformat(),
        "selectedModel": selected_model_key,
        "featureCount": len(FEATURE_NAMES),
        "featureNames": FEATURE_NAMES,
        "dataset": {
            "name": dataset_display,
            "totalSamples": int(len(df)),
            "duplicatesRemoved": int(duplicates_removed),
            "trainSamples": int(len(train_idx)),
            "testSamples": int(len(test_idx)),
            "uniqueDomains": int(len(set(groups))),
            "domainOverlapCount": len(overlap),
            "splitMethod": "GroupShuffleSplit(root_domain, test_size=0.25, random_state=42)",
        },
        "models": models_map,
        "featureImportance": importances,
        "limitations": [
            "Evaluates lexical and structural URL signals without fetching or executing untrusted webpage DOM.",
            "HTTPS presence is treated as an encrypted-transport signal only and never as proof of legitimacy.",
            "Shortened URLs and compromised trusted domains require external reputation lookups (e.g. VirusTotal).",
            "Evaluated with strict zero-domain-overlap splits; periodic retraining is required against novel phishing kits.",
        ],
    }

    with open(ARTIFACTS_DIR / "metrics.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train and evaluate PhishShield ML phishing classifiers")
    parser.add_argument("--dataset", type=Path, default=None, help="Optional path to labeled CSV dataset")
    args = parser.parse_args()
    summary = train_and_evaluate(args.dataset)
    print(json.dumps(summary, indent=2))
