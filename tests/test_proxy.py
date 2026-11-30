"""
Unit Tests for Request Inspector & Threat Evaluation
"""
import pytest
from zorowaf.core.inspector import RequestInspector

@pytest.fixture
def inspector():
    return RequestInspector()

def test_inspect_clean_request(inspector):
    is_blocked, incident, summary = inspector.inspect_request(
        method="GET",
        path="/search",
        query_params={"q": "laptops"},
        headers={"User-Agent": "Mozilla/5.0"},
        body_bytes=b""
    )
    assert is_blocked is False
    assert incident is None
    assert summary["verdict"] == "ALLOW"

def test_inspect_sqli_in_query(inspector):
    is_blocked, incident, summary = inspector.inspect_request(
        method="GET",
        path="/search",
        query_params={"q": "' OR '1'='1"},
        headers={"User-Agent": "Mozilla/5.0"},
        body_bytes=b""
    )
    assert is_blocked is True
    assert incident is not None
    assert incident.attack_type == "SQLI"
    assert incident.location == "query:q"

def test_inspect_xss_in_json_body(inspector):
    is_blocked, incident, summary = inspector.inspect_request(
        method="POST",
        path="/comments",
        query_params={},
        headers={"Content-Type": "application/json"},
        body_bytes=b'{"author": "bob", "comment": "<script>alert(1)</script>"}'
    )
    assert is_blocked is True
    assert incident is not None
    assert incident.attack_type == "XSS"
    assert "body_json" in incident.location

def test_inspect_ssrf_in_header(inspector):
    is_blocked, incident, summary = inspector.inspect_request(
        method="GET",
        path="/profile",
        query_params={},
        headers={"Referer": "http://169.254.169.254/latest/meta-data/"},
        body_bytes=b""
    )
    assert is_blocked is True
    assert incident is not None
    assert incident.attack_type == "SSRF"
    assert incident.location == "header:referer"

