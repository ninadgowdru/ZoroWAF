"""
Unit Tests for ZoroWAF Machine Learning Engine & Classifiers
"""
import pytest
from zorowaf.ml.classifier import ZoroClassifier, SecurityVerdict

@pytest.fixture(scope="module")
def classifier():
    return ZoroClassifier()

def test_sqli_detection(classifier):
    sqli_payloads = [
        "' OR '1'='1",
        "admin' --",
        "1' UNION SELECT 1, version(), user() --",
        "1; DROP TABLE users; --"
    ]
    for p in sqli_payloads:
        res = classifier.analyze_payload(p)
        assert res["is_threat"] is True, f"Failed to detect SQLi: {p}"
        assert res["predicted_class"] == "SQLI", f"Expected SQLI, got {res['predicted_class']}"
        assert res["threat_score"] >= 0.70

def test_xss_detection(classifier):
    xss_payloads = [
        "<script>alert(1)</script>",
        "<img src=x onerror=alert('XSS')>",
        "<svg onload=alert(document.cookie)>",
        "<a href='javascript:alert(1)'>Click</a>"
    ]
    for p in xss_payloads:
        res = classifier.analyze_payload(p)
        assert res["is_threat"] is True, f"Failed to detect XSS: {p}"
        assert res["predicted_class"] == "XSS", f"Expected XSS, got {res['predicted_class']}"
        assert res["threat_score"] >= 0.70

def test_ssrf_detection(classifier):
    ssrf_payloads = [
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/admin",
        "http://localhost:6379/",
        "file:///etc/passwd"
    ]
    for p in ssrf_payloads:
        res = classifier.analyze_payload(p)
        assert res["is_threat"] is True, f"Failed to detect SSRF: {p}"
        assert res["predicted_class"] == "SSRF", f"Expected SSRF, got {res['predicted_class']}"
        assert res["threat_score"] >= 0.70

def test_benign_traffic(classifier):
    benign_payloads = [
        "best wireless headphones for programming",
        "john.doe@example.com",
        "Suite 400, 742 Evergreen Terrace",
        "https://example.com/products/view/100"
    ]
    for p in benign_payloads:
        res = classifier.analyze_payload(p)
        assert res["is_threat"] is False, f"False positive on benign: {p}"
        assert res["predicted_class"] == "BENIGN"
        assert res["verdict"] == SecurityVerdict.ALLOW

def test_inference_latency(classifier):
    res = classifier.analyze_payload("' OR '1'='1")
    assert res["latency_ms"] < 5.0, f"Latency too high: {res['latency_ms']} ms"

