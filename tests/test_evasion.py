"""
Adversarial Anti-Evasion & Obfuscation Tests for ZoroWAF
Verifies that obfuscated attacks fail to bypass the ML + normalizer pipeline.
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


@pytest.mark.parametrize(
    "obfuscated_payload, expected_class",
    [
        ("%2527%20OR%20%25271%2527=%25271", "SQLI"),
        ("1' UN/**/ION SE/**/LECT 1,2,3--", "SQLI"),
        ("1' /*!50000UNION*/ /*!50000SELECT*/ 1,version(),3--", "SQLI"),
        ("aDmIn'%09oR%09'1'='1", "SQLI"),
        ("&lt;script&gt;alert(1)&lt;/script&gt;", "XSS"),
        ("\\u003cscript\\u003ealert(document.cookie)\\u003c/script\\u003e", "XSS"),
        ("\\x3cimg src=x onerror=alert(1)\\x3e", "XSS"),
        ("data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==", "XSS"),
        ("http://2130706433:8080/admin", "SSRF"),
        ("http://0x7f000001/latest/meta-data/", "SSRF"),
        ("http://0x7f.0.0.1:8000/internal", "SSRF"),
        ("%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd", "PATH_TRAVERSAL"),
        ("127.0.0.1%3B%20cat%20%2Fetc%2Fpasswd", "CMDI"),
    ],
)
def test_adversarial_evasion_blocked(classifier, obfuscated_payload, expected_class):
    res = classifier.analyze_payload(obfuscated_payload)
    assert res["is_threat"] is True, f"Evasion bypassed WAF: {obfuscated_payload}"
    assert res["predicted_class"] == expected_class, (
        f"Expected {expected_class}, got {res['predicted_class']} for {obfuscated_payload}"
    )


def test_unicode_evasion_normalization(normalizer):
    assert "<script>" in normalizer.normalize("\\u003cscript\\u003e")
