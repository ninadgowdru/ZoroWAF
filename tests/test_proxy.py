"""
Unit Tests for Request Inspector & End-to-End FastAPI Gateway Integration
"""
import pytest
from fastapi.testclient import TestClient

from zorowaf.core.config import config
from zorowaf.core.inspector import RequestInspector
from zorowaf.dashboard.app import waf_app, inspector as app_inspector
from zorowaf.proxy.block_page import generate_block_html


@pytest.fixture
def inspector():
    return RequestInspector(enable_storage=False)


def test_inspect_clean_request(inspector):
    is_blocked, incident, summary = inspector.inspect_request(
        method="GET",
        path="/search",
        query_params={"q": "laptops"},
        headers={"User-Agent": "Mozilla/5.0"},
        body_bytes=b"",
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
        body_bytes=b"",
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
        body_bytes=b'{"author": "bob", "comment": "<script>alert(1)</script>"}',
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
        body_bytes=b"",
    )
    assert is_blocked is True
    assert incident is not None
    assert incident.attack_type == "SSRF"
    assert incident.location == "header:referer"


def test_inspect_cmdi_and_traversal(inspector):
    blocked_cmd, inc_cmd, _ = inspector.inspect_request(
        method="POST",
        path="/ping",
        query_params={},
        headers={},
        body_bytes=b'{"host": "127.0.0.1; cat /etc/passwd"}',
    )
    assert blocked_cmd is True
    assert inc_cmd is not None and inc_cmd.attack_type == "CMDI"

    blocked_lfi, inc_lfi, _ = inspector.inspect_request(
        method="GET",
        path="/download",
        query_params={"file": "../../../../etc/passwd"},
        headers={},
        body_bytes=b"",
    )
    assert blocked_lfi is True
    assert inc_lfi is not None and inc_lfi.attack_type == "PATH_TRAVERSAL"


def test_block_page_escapes_html_xss():
    html_out = generate_block_html({
        "incident_id": "ZWAF-1",
        "attack_type": "<script>alert(1)</script>",
        "location": "<img src=x onerror=alert(1)>",
        "client_ip": "127.0.0.1",
        "confidence": 0.99,
        "timestamp": "now",
    })
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out


def test_gateway_http_api_and_blocking():
    app_inspector.rate_limiter.reset()
    client = TestClient(waf_app)

    # 1. Dashboard UI
    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert "Zoro" in dash.text

    # 2. Metrics & Model Info APIs
    assert client.get("/api/waf/metrics").status_code == 200
    model_info = client.get("/api/waf/model_info")
    assert model_info.status_code == 200
    assert "metrics" in model_info.json()

    # 3. Sandbox Analyzer API
    analyze = client.post("/api/waf/analyze", json={"payload": "<script>alert(1)</script>"})
    assert analyze.status_code == 200
    body = analyze.json()
    assert body["analysis"]["predicted_class"] == "XSS"
    assert body["predicted_class"] == "XSS"

    # 4. Blocking HTML vs JSON Accept headers
    block_html = client.get("/search?q=' OR 1=1--")
    assert block_html.status_code == 403
    assert "X-ZoroWAF-Incident-ID" in block_html.headers
    assert "403 Forbidden" in block_html.text

    block_json = client.get("/search?q=../../../../etc/passwd", headers={"Accept": "application/json"})
    assert block_json.status_code == 403
    assert block_json.json()["incident"]["attack_type"] == "PATH_TRAVERSAL"

    # 5. Threshold update & validation
    assert client.post("/api/waf/set_threshold", json={"threshold": 0.70}).status_code == 200
    assert client.post("/api/waf/set_threshold", json={"threshold": 0.65}).status_code == 200
    assert client.post("/api/waf/set_threshold", json={"threshold": 0.10}).status_code == 400

    # 6. CSV Export
    csv_resp = client.get("/api/waf/export?format=csv")
    assert csv_resp.status_code == 200
    assert "incident_id" in csv_resp.text


def test_monitor_mode_allows_attack_without_blocking():
    app_inspector.rate_limiter.reset()
    orig_mode = config.MODE
    try:
        config.MODE = "monitor"
        is_blocked, incident, summary = app_inspector.inspect_request(
            method="GET",
            path="/search",
            query_params={"q": "' OR '1'='1"},
            headers={},
            body_bytes=b"",
            client_ip="10.20.30.40",
        )
        assert is_blocked is False
        assert incident is not None
        assert incident.verdict == "SUSPICIOUS"
    finally:
        config.MODE = orig_mode
