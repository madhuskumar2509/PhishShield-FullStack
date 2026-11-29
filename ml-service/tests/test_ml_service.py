from fastapi.testclient import TestClient

from main import app


def test_health_model_info_and_metrics_endpoints():
    with TestClient(app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        h_data = health.json()
        assert h_data["status"] == "ok"
        assert h_data["modelLoaded"] is True
        assert h_data["featureCount"] == 20

        info = client.get("/model-info")
        assert info.status_code == 200
        i_data = info.json()
        assert "GradientBoostingClassifier" in i_data["algorithmsCompared"]
        assert i_data["selectedModel"] in ("randomForest", "logisticRegression", "gradientBoosting")

        metrics = client.get("/metrics")
        assert metrics.status_code == 200
        m_data = metrics.json()
        assert "gradientBoosting" in m_data["models"]
        assert "rocAuc" in m_data["models"]["gradientBoosting"]
        assert "falseNegativeRate" in m_data["models"]["gradientBoosting"]


def test_predict_phishing_and_legitimate_urls():
    with TestClient(app) as client:
        phish = client.post(
            "/predict",
            json={"url": "http://amaz0n-security-verify-billing.xyz/account/login?redirect=https://evil.top"},
        )
        assert phish.status_code == 200
        p_data = phish.json()
        assert p_data["prediction"] == "phishing"
        assert p_data["confidence"] >= 0.5
        assert p_data["executionTimeMs"] >= 0
        assert len(p_data["shapContributions"]) > 0
        assert len(p_data["suspiciousComponents"]) > 0

        benign = client.post("/predict", json={"url": "https://www.shopify.com/pricing"})
        assert benign.status_code == 200
        b_data = benign.json()
        assert b_data["prediction"] == "legitimate"

        blocked = client.post("/predict", json={"url": "http://localhost:3000/secret"})
        assert blocked.status_code == 400
