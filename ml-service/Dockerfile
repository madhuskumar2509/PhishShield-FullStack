# Build from repository root:
#   docker build -f ml-service/Dockerfile -t phishshield-ml-service .
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080

WORKDIR /app

COPY ml-service/requirements.txt /app/ml-service/requirements.txt
RUN pip install --no-cache-dir -r /app/ml-service/requirements.txt

COPY datasets /app/datasets
COPY ml-service /app/ml-service

WORKDIR /app/ml-service

# Pre-train and serialize Scikit-learn models at image build time (zero-leakage split)
RUN python train_model.py && useradd --create-home appuser && chown -R appuser:appuser /app

USER appuser
EXPOSE 8080

CMD ["sh", "-c", "uvicorn main:app --host 0.0.0.0 --port ${PORT:-8080}"]
