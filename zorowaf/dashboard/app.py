"""
ZoroWAF - Management Dashboard & Control Plane API
Hosts REST endpoints for:
- Live metrics & threat analytics
- Interactive attack sandbox / payload analyzer
- Dynamic mode switching (BLOCK vs MONITOR)
- Attack traffic simulation trigger
- Serves the Single-Page Application (SPA) dashboard UI
"""
import asyncio
import json
from pathlib import Path
from typing import Dict, Any, Optional

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from zorowaf.core.config import config, METADATA_FILE
from zorowaf.core.inspector import RequestInspector
from zorowaf.proxy.reverse_proxy import ZoroProxyService

# Unified WAF application that mounts both the reverse proxy and dashboard
waf_app = FastAPI(
    title="ZoroWAF - AI Web Application Firewall",
    description="Intelligent Layer 7 WAF protecting against SQLi, XSS, and SSRF",
    version="1.0.0"
)

# Global instances
inspector = RequestInspector()
proxy_service = ZoroProxyService(inspector=inspector)

STATIC_DIR = Path(__file__).parent / "static"
STATIC_DIR.mkdir(parents=True, exist_ok=True)

# Mount static directories
waf_app.mount("/waf/static", StaticFiles(directory=str(STATIC_DIR)), name="waf_static")
waf_app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

class AnalyzePayloadRequest(BaseModel):
    payload: str
    location: Optional[str] = "test_sandbox"

class ModeChangeRequest(BaseModel):
    mode: str

@waf_app.get("/waf/dashboard", response_class=HTMLResponse)
@waf_app.get("/dashboard", response_class=HTMLResponse)
async def serve_dashboard():
    html_file = STATIC_DIR / "index.html"
    if html_file.exists():
        with open(html_file, "r", encoding="utf-8") as f:
            return f.read()
    return "<h1>Dashboard UI initializing... Please refresh in a moment.</h1>"

@waf_app.get("/api/waf/metrics")
@waf_app.get("/waf/api/metrics")
async def get_metrics():
    """Returns real-time inspection metrics, attack breakdown, and recent log"""
    data = inspector.get_dashboard_metrics()
    data["waf_mode"] = config.MODE
    data["mode"] = config.MODE
    data["block_threshold"] = config.BLOCK_THRESHOLD
    data["upstream_url"] = config.UPSTREAM_URL
    return data

@waf_app.get("/api/waf/model_info")
@waf_app.get("/waf/api/model_info")
async def get_model_info():
    """Returns trained ML model architecture and performance metrics"""
    if METADATA_FILE.exists():
        try:
            with open(METADATA_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            return {"error": str(e)}
    return {"status": "Model metadata not yet generated"}

@waf_app.post("/api/waf/analyze")
@waf_app.post("/waf/api/test_payload")
async def analyze_payload(req: AnalyzePayloadRequest):
    """
    Interactive endpoint for the Testing Sandbox.
    Evaluates any arbitrary payload string and returns explainable ML breakdown.
    """
    result = inspector.classifier.analyze_payload(req.payload)
    return result

@waf_app.post("/api/waf/set_mode")
@waf_app.post("/waf/api/toggle_mode")
async def set_mode(req: ModeChangeRequest):
    """Switches WAF operation mode: 'block' or 'monitor'"""
    if req.mode in ["block", "monitor"]:
        config.MODE = req.mode
        return {"status": "success", "mode": config.MODE}
    return JSONResponse(status_code=400, content={"error": "Invalid mode. Choose 'block' or 'monitor'."})

@waf_app.post("/api/waf/simulate")
@waf_app.post("/waf/api/simulate_burst")
async def trigger_simulation():
    """Triggers a quick burst of sample benign and attack vectors for live demo"""
    from zorowaf.ml.dataset import BENIGN_SAMPLES, SQLI_SAMPLES, XSS_SAMPLES, SSRF_SAMPLES
    import random

    sample_tests = [
        ("GET", "/search", {"q": "ultra lightweight mechanical keyboard"}, {}, b""),
        ("POST", "/login", {}, {}, b'{"username": "admin\' OR \'1\'=\'1", "password": "x"}'),
        ("GET", "/search", {"q": "<script>alert(document.cookie)</script>"}, {}, b""),
        ("POST", "/fetch_preview", {}, {}, b'{"url": "http://169.254.169.254/latest/meta-data/"}'),
        ("GET", "/profile", {"id": "104"}, {}, b""),
        ("POST", "/comments", {}, {}, b'{"content": "<img src=x onerror=alert(1)>"}'),
        ("GET", "/search", {"q": "laptops\' UNION SELECT 1,table_name,3 FROM information_schema.tables--"}, {}, b""),
        ("POST", "/fetch_preview", {}, {}, b'{"url": "http://127.0.0.1:8080/admin"}'),
        ("GET", "/search", {"q": "best privacy focused browsers 2024"}, {}, b""),
        ("POST", "/fetch_preview", {}, {}, b'{"url": "file:///etc/passwd"}')
    ]

    for method, path, qp, hdrs, body in sample_tests:
        inspector.inspect_request(
            method=method,
            path=path,
            query_params=qp,
            headers=hdrs,
            body_bytes=body,
            client_ip=f"192.168.1.{random.randint(10, 250)}"
        )

    return {"status": "success", "simulated_events": len(sample_tests), "metrics": inspector.get_dashboard_metrics()}

# Catch-all Reverse Proxy Route
@waf_app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"])
async def proxy_catchall(request: Request, path: str):
    # Pass through dashboard and static routes directly
    if path.startswith("waf/") or path.startswith("static/") or path.startswith("api/waf/"):
        return JSONResponse(status_code=404, content={"error": "Not Found"})
    return await proxy_service.handle_request(request)
