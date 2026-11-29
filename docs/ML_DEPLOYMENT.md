# PhishShield Python ML Service & Deployment Guide

## 1. Architecture Overview
PhishShield uses a dual-layer machine learning design:
1. **Standalone Python FastAPI + Scikit-learn + SHAP Microservice (`/ml-service`)** designed for containerized deployment (e.g., Google Cloud Run) and connected via the server-side `ML_SERVICE_URL` (and optional `ML_SERVICE_API_KEY`) environment variable.
2. **Local TypeScript ML Ensemble Fallback (`/server/ml/engine.ts`)** trained live from `/datasets/phishing_urls.csv` using the identical 20 lexical/structural features (`Random Forest`, `Logistic Regression`, `Gradient Boosting`, zero domain overlap). When `ML_SERVICE_URL` is unset or unreachable, PhishShield transparently reports `unconfigured` or `unavailable` status instead of fabricating FastAPI responses.

## 2. Public Dataset Ingestion & Retraining (Python)
```bash
cd ml-service
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Optional: fetch & deduplicate live OpenPhish / PhishTank / Tranco feeds
python fetch_public_dataset.py --output ../datasets/public_phishing_dataset.csv --max-per-class 2500

# Train Random Forest, Logistic Regression & Gradient Boosting and save Joblib artifacts
python train_model.py
# Or train on the downloaded public dataset:
# python train_model.py --dataset ../datasets/public_phishing_dataset.csv

# Print evaluation metrics (Accuracy, Precision, Recall, F1, ROC-AUC, FPR, FNR, Confusion Matrix)
python evaluate_model.py

# Run Python unit & FastAPI integration tests
pytest -v
```

## 3. Run FastAPI Locally
```bash
cd ml-service
uvicorn main:app --host 0.0.0.0 --port 8000
```
Endpoints:
- `GET /health`
- `GET /model-info`
- `GET /metrics`
- `POST /predict` (enforces `x-ml-api-key` header if `ML_SERVICE_API_KEY` is configured)

## 4. Deploy to Google Cloud Run
Build from the **repository root** so `datasets/` and `ml-service/` are both included in the container image:
```bash
# Build & push container image
gcloud builds submit \
  --tag gcr.io/<YOUR_GCP_PROJECT_ID>/phishshield-ml-service \
  --file ml-service/Dockerfile .

# Deploy to Cloud Run
gcloud run deploy phishshield-ml-service \
  --image gcr.io/<YOUR_GCP_PROJECT_ID>/phishshield-ml-service \
  --platform managed \
  --region us-central1 \
  --allow-unauthenticated \
  --set-env-vars ML_SERVICE_API_KEY=<STRONG_RANDOM_SECRET>
```
Then configure your Node.js backend environment secrets (never use `VITE_` prefixes):
- `ML_SERVICE_URL=https://<your-cloud-run-service-url>`
- `ML_SERVICE_API_KEY=<STRONG_RANDOM_SECRET>`
