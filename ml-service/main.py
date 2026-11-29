import hmac
import json
import os
import time
from pathlib import Path
from typing import Optional

import joblib
import numpy as np
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from feature_extractor import (
    FEATURE_DESCRIPTIONS,
    FEATURE_NAMES,
    extract_suspicious_components,
    extract_url_features,
    validate_external_url_syntax,
)
from train_model import MODEL_VERSION, train_and_evaluate

try:
    import shap  # type: ignore
    SHAP_INSTALLED = True
except Exception:
    shap = None
    SHAP_INSTALLED = False

BASE_DIR = Path(__file__).resolve().parent
ARTIFACTS_DIR = BASE_DIR / "artifacts"
ML_SERVICE_API_KEY = os.environ.get("ML_SERVICE_API_KEY", "").strip()

app = FastAPI(title="PhishShield ML Service", version="2.0.0")

rf_model = None
lr_model = None
gb_model = None
metrics_cache: Optional[dict] = None
background_sample: Optional[np.ndarray] = None
shap_explainers: dict = {}


def verify_api_key(x_ml_api_key: Optional[str] = Header(default=None)) -> None:
    if not ML_SERVICE_API_KEY:
        return
    if not x_ml_api_key or not hmac.compare_digest(x_ml_api_key, ML_SERVICE_API_KEY):
        raise HTTPException(status_code=401, detail="Invalid or missing ML service API key.")


def _init_shap_explainers() -> None:
    global shap_explainers
    shap_explainers = {}
    if not SHAP_INSTALLED or shap is None:
        return
    try:
        if rf_model is not None:
            shap_explainers["randomForest"] = shap.TreeExplainer(rf_model)
        if gb_model is not None:
            shap_explainers["gradientBoosting"] = shap.TreeExplainer(gb_model)
        if lr_model is not None and background_sample is not None:
            scaler = lr_model.named_steps["scaler"]
            clf = lr_model.named_steps["clf"]
            bg_scaled = scaler.transform(background_sample)
            shap_explainers["logisticRegression"] = shap.LinearExplainer(clf, bg_scaled)
    except Exception:
        shap_explainers = {}


def ensure_models_loaded() -> None:
    global rf_model, lr_model, gb_model, metrics_cache, background_sample
    rf_path = ARTIFACTS_DIR / "random_forest.joblib"
    lr_path = ARTIFACTS_DIR / "logistic_regression.joblib"
    gb_path = ARTIFACTS_DIR / "gradient_boosting.joblib"
    metrics_path = ARTIFACTS_DIR / "metrics.json"
    bg_path = ARTIFACTS_DIR / "background_sample.npy"

    if not (
        rf_path.exists()
        and lr_path.exists()
        and gb_path.exists()
        and metrics_path.exists()
    ):
        metrics_cache = train_and_evaluate()
    else:
        with open(metrics_path, "r", encoding="utf-8") as f:
            metrics_cache = json.load(f)

    rf_model = joblib.load(rf_path)
    lr_model = joblib.load(lr_path)
    gb_model = joblib.load(gb_path)
    if bg_path.exists():
        background_sample = np.load(bg_path)
    _init_shap_explainers()


def _compute_shap_contributions(selected_key: str, vector: np.ndarray, features: dict[str, float]) -> list[dict]:
    """Compute per-feature SHAP values (or deterministic baseline-perturbation Shapley fallback)."""
    values: Optional[np.ndarray] = None

    explainer = shap_explainers.get(selected_key)
    if explainer is not None:
        try:
            if selected_key == "logisticRegression" and lr_model is not None:
                scaled_vec = lr_model.named_steps["scaler"].transform(vector)
                raw_sv = explainer.shap_values(scaled_vec)
            else:
                raw_sv = explainer.shap_values(vector)

            arr = np.asarray(raw_sv)
            if isinstance(raw_sv, list) and len(raw_sv) >= 2:
                values = np.asarray(raw_sv[1])[0]
            elif arr.ndim == 3 and arr.shape[-1] == 2:
                values = arr[0, :, 1]
            elif arr.ndim == 2:
                values = arr[0]
            elif arr.ndim == 1:
                values = arr
        except Exception:
            values = None

    if values is None:
        # Baseline marginal-perturbation approximation using held training background mean
        model_map = {
            "randomForest": rf_model,
            "gradientBoosting": gb_model,
            "logisticRegression": lr_model,
        }
        estimator = model_map.get(selected_key) or gb_model or rf_model
        baseline = (
            np.median(background_sample, axis=0)
            if background_sample is not None and len(background_sample) > 0
            else np.zeros(len(FEATURE_NAMES), dtype=float)
        )
        base_prob = float(estimator.predict_proba(vector)[0][1])
        approx = []
        for idx in range(len(FEATURE_NAMES)):
            masked = vector.copy()
            masked[0, idx] = baseline[idx]
            masked_prob = float(estimator.predict_proba(masked)[0][1])
            approx.append(base_prob - masked_prob)
        values = np.array(approx, dtype=float)

    importances = (
        rf_model.feature_importances_
        if rf_model is not None and hasattr(rf_model, "feature_importances_")
        else np.abs(values)
    )

    items = []
    for idx, name in enumerate(FEATURE_NAMES):
        sv = float(values[idx])
        imp = float(importances[idx]) if idx < len(importances) else abs(sv)
        items.append({
            "feature": name,
            "value": round(float(features[name]), 4),
            "shapValue": round(sv, 4),
            "importance": round(imp, 4),
            "direction": "risk" if sv >= 0 else "safe",
            "description": FEATURE_DESCRIPTIONS.get(name, name),
        })

    items.sort(key=lambda item: abs(item["shapValue"]) + item["importance"] * 0.1, reverse=True)
    return items


class PredictRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048)


@app.on_event("startup")
def startup_event() -> None:
    ensure_models_loaded()


@app.get("/health")
def health() -> dict:
    return {
        "status": "ok",
        "service": "phishshield-ml-service",
        "modelLoaded": all(m is not None for m in (rf_model, lr_model, gb_model)),
        "modelVersion": metrics_cache.get("modelVersion", MODEL_VERSION) if metrics_cache else MODEL_VERSION,
        "selectedModel": metrics_cache.get("selectedModel") if metrics_cache else None,
        "featureCount": len(FEATURE_NAMES),
        "shapAvailable": bool(shap_explainers),
    }


@app.get("/model-info")
def get_model_info() -> dict:
    if metrics_cache is None:
        ensure_models_loaded()
    return {
        "service": "phishshield-ml-service",
        "modelVersion": metrics_cache.get("modelVersion", MODEL_VERSION),
        "selectedModel": metrics_cache.get("selectedModel", "gradientBoosting"),
        "trainedAt": metrics_cache.get("trainedAt"),
        "algorithmsCompared": ["RandomForestClassifier", "LogisticRegression", "GradientBoostingClassifier"],
        "shapExplainerActive": bool(shap_explainers),
        "featureCount": len(FEATURE_NAMES),
        "features": [
            {"name": name, "description": FEATURE_DESCRIPTIONS.get(name, name)}
            for name in FEATURE_NAMES
        ],
        "dataset": metrics_cache.get("dataset"),
        "limitations": metrics_cache.get("limitations", []),
    }


@app.get("/metrics")
def get_metrics() -> dict:
    if metrics_cache is None:
        ensure_models_loaded()
    return metrics_cache


@app.post("/predict", dependencies=[Depends(verify_api_key)])
def predict(payload: PredictRequest) -> dict:
    started = time.perf_counter()
    if rf_model is None or lr_model is None or gb_model is None:
        ensure_models_loaded()

    valid, normalized_url, err_reason = validate_external_url_syntax(payload.url)
    if not valid:
        raise HTTPException(status_code=400, detail=err_reason or "Invalid URL.")

    try:
        features = extract_url_features(normalized_url)
        vector = np.array([[features[name] for name in FEATURE_NAMES]], dtype=float)
        rf_prob = float(rf_model.predict_proba(vector)[0][1])
        lr_prob = float(lr_model.predict_proba(vector)[0][1])
        gb_prob = float(gb_model.predict_proba(vector)[0][1])

        selected_key = (metrics_cache or {}).get("selectedModel", "gradientBoosting")
        prob_lookup = {
            "randomForest": rf_prob,
            "logisticRegression": lr_prob,
            "gradientBoosting": gb_prob,
        }
        primary_prob = prob_lookup.get(selected_key, gb_prob)
        prediction = "phishing" if primary_prob >= 0.5 else "legitimate"
        # Confidence reflects distance from the 0.50 decision boundary (0.0 -> 1.0)
        confidence = round(float(max(primary_prob, 1.0 - primary_prob)), 4)

        shap_items = _compute_shap_contributions(selected_key, vector, features)
        top_risk_factors = [c for c in shap_items if c["shapValue"] > 0.005][:5]
        suspicious_components = extract_suspicious_components(normalized_url)

        risk_summary_bits = [f"{item['feature']} ({item['value']})" for item in top_risk_factors[:3]]
        if prediction == "phishing":
            explanation = (
                f"{selected_key} predicts PHISHING ({round(primary_prob * 100, 1)}% probability, "
                f"{round(confidence * 100, 1)}% confidence). Key risk signals: "
                f"{', '.join(risk_summary_bits) if risk_summary_bits else 'combined lexical anomalies'}."
            )
            recommendations = [
                "Do not open this link or submit credentials, OTP codes, or card details.",
                "Cross-check the root domain against the official organization website.",
            ]
        else:
            explanation = (
                f"{selected_key} predicts LEGITIMATE ({round((1 - primary_prob) * 100, 1)}% benign confidence). "
                "Always combine URL ML classification with external threat reputation and domain verification."
            )
            recommendations = [
                "Confirm the exact registrable domain before authenticating.",
                "Do not rely on HTTPS alone as proof of site legitimacy.",
            ]

        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)

        return {
            "url": normalized_url,
            "modelVersion": (metrics_cache or {}).get("modelVersion", MODEL_VERSION),
            "selectedModel": selected_key,
            "randomForestProbability": round(rf_prob, 4),
            "logisticRegressionProbability": round(lr_prob, 4),
            "gradientBoostingProbability": round(gb_prob, 4),
            "phishingProbability": round(primary_prob, 4),
            "confidence": confidence,
            "prediction": prediction,
            "features": features,
            "topFeatureContributions": shap_items[:6],
            "shapContributions": shap_items[:10],
            "topRiskFactors": top_risk_factors,
            "suspiciousComponents": suspicious_components,
            "explanation": explanation,
            "recommendedActions": recommendations,
            "executionTimeMs": elapsed_ms,
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Prediction error: {exc}") from exc
