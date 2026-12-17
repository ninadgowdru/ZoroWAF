"""
Comprehensive Unit Tests for ZoroWAF Anti-Evasion RequestNormalizer
"""
import pytest
from zorowaf.core.normalizer import RequestNormalizer


@pytest.fixture(scope="module")
def normalizer():
    return RequestNormalizer()


@pytest.mark.parametrize(
    "raw, expected_substr",
    [
        ("%27%20OR%201%3D1--", "' OR 1=1--"),
        ("%2527%2520OR%2520%25271%2527%253D%25271", "' OR '1'='1"),
        ("%25253Cscript%25253Ealert(1)%25253C%25252Fscript%25253E", "<script>alert(1)</script>"),
        ("%u003cscript%u003e", "<script>"),
        ("&lt;script&gt;alert(1)&lt;/script&gt;", "<script>alert(1)</script>"),
        ("&#x3C;img src=x onerror=alert(1)&#x3E;", "<img src=x onerror=alert(1)>"),
        ("&#60svg onload=alert(1)&#62", "<svg onload=alert(1)>"),
        ("\\x3cscript\\x3ealert(1)\\x3c/script\\x3e", "<script>alert(1)</script>"),
        ("\\u003csvg onload=alert(1)\\u003e", "<svg onload=alert(1)>"),
        ("\\u{3c}script\\u{3e}", "<script>"),
        ("admin'\x00 --", "admin' --"),
        ("1' /*!50000UNION*/ /*!50000SELECT*/ 1,2,3--", "UNION"),
        ("1' UN/**/ION SE/**/LECT 1,2--", "UNION"),
        ("data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==", "<script>alert(1)</script>"),
        ("http://2130706433:8080/admin", "127.0.0.1"),
        ("http://0x7f000001/latest/meta-data/", "127.0.0.1"),
        ("http://0x7f.0.0.1:8000/internal", "127.0.0.1"),
    ],
)
def test_anti_evasion_decodings(normalizer, raw, expected_substr):
    out = normalizer.normalize(raw)
    assert expected_substr in out, f"Expected '{expected_substr}' in normalized '{out}'"


def test_normalizer_handles_empty_and_non_string(normalizer):
    assert normalizer.normalize("") == ""
    assert normalizer.normalize("   ") == ""
    assert normalizer.normalize(None) == ""  # type: ignore[arg-type]


def test_normalizer_preserves_benign_text(normalizer):
    text = "Apple MacBook Pro 16-inch M3 Max"
    assert normalizer.normalize(text) == text


def test_canonicalize_url(normalizer):
    canonical = normalizer.canonicalize_url("http://127.0.0.1:8080/%2e%2e/admin")
    assert canonical == "http://127.0.0.1:8080/../admin"
