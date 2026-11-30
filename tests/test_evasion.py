"""
Unit Tests for Anti-Evasion Normalization & Obfuscation Handling
"""
import pytest
from zorowaf.core.normalizer import RequestNormalizer
from zorowaf.ml.classifier import ZoroClassifier

@pytest.fixture(scope="module")
def normalizer():
    return RequestNormalizer()

@pytest.fixture(scope="module")
def classifier():
    return ZoroClassifier()

def test_url_double_encoding(normalizer, classifier):
    # %2527 decodes to %27, which decodes to '
    double_encoded = "%2527%20OR%20%25271%2527=%25271"
    normalized = normalizer.normalize(double_encoded)
    assert "'" in normalized
    res = classifier.analyze_payload(double_encoded)
    assert res["is_threat"] is True
    assert res["predicted_class"] == "SQLI"

def test_html_entity_evasion(normalizer, classifier):
    # &lt;script&gt;
    entity_payload = "&lt;script&gt;alert(1)&lt;/script&gt;"
    normalized = normalizer.normalize(entity_payload)
    assert "<script>" in normalized
    res = classifier.analyze_payload(entity_payload)
    assert res["is_threat"] is True
    assert res["predicted_class"] == "XSS"

def test_sql_comment_evasion(normalizer, classifier):
    # UN/**/ION SE/**/LECT
    comment_payload = "1' UN/**/ION SE/**/LECT 1,2,3--"
    res = classifier.analyze_payload(comment_payload)
    assert res["is_threat"] is True
    assert res["predicted_class"] == "SQLI"

def test_unicode_evasion(normalizer):
    unicode_payload = "\\u003cscript\\u003e"
    normalized = normalizer.normalize(unicode_payload)
    assert "<script>" in normalized

