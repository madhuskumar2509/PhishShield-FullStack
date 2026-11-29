from feature_extractor import (
    FEATURE_NAMES,
    extract_feature_vector,
    extract_suspicious_components,
    extract_url_features,
    validate_external_url_syntax,
)
from train_model import train_and_evaluate


def test_feature_vector_dimensions_and_signals():
    url = "https://paypal.com.verify-account.xyz/login?redirect=https://evil.top/steal"
    vec = extract_feature_vector(url)
    assert len(vec) == len(FEATURE_NAMES)
    assert len(vec) == 20

    feats = extract_url_features(url)
    assert feats["suspicious_tld"] == 1.0
    assert feats["brand_token_in_subdomain"] == 1.0
    assert feats["redirect_param_count"] >= 1.0

    shortener_feats = extract_url_features("https://bit.ly/3xVerifyAccountNow")
    assert shortener_feats["is_url_shortener"] == 1.0

    components = extract_suspicious_components(url)
    assert any(c["component"] == "tld" for c in components)
    assert any(c["component"] == "query" for c in components)


def test_ssrf_and_scheme_validation():
    ok_bad, _, _ = validate_external_url_syntax("http://127.0.0.1:8080/admin")
    assert ok_bad is False

    ok_js, _, _ = validate_external_url_syntax("javascript:alert(1)")
    assert ok_js is False

    ok_good, normalized, _ = validate_external_url_syntax("https://www.amazon.com/dp/B09G9FPHY6")
    assert ok_good is True
    assert normalized.startswith("https://")


def test_zero_domain_leakage_and_three_models():
    report = train_and_evaluate()
    assert report["dataset"]["domainOverlapCount"] == 0
    assert report["selectedModel"] in ("randomForest", "logisticRegression", "gradientBoosting")

    for model_key in ("randomForest", "logisticRegression", "gradientBoosting"):
        m = report["models"][model_key]
        assert 0.0 <= m["accuracy"] <= 1.0
        assert 0.0 <= m["rocAuc"] <= 1.0
        assert 0.0 <= m["falsePositiveRate"] <= 1.0
        assert 0.0 <= m["falseNegativeRate"] <= 1.0
        assert m["f1Score"] >= 0.7
