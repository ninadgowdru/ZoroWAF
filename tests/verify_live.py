"""
Verification Script for Live ZoroWAF System
"""
import sys
import httpx

def run_checks():
    client = httpx.Client(base_url="http://127.0.0.1:8000", timeout=5.0)

    # 1. Test Dashboard UI
    r1 = client.get("/dashboard")
    assert r1.status_code == 200, f"Dashboard failed: {r1.status_code}"
    assert "ZoroWAF" in r1.text, "Dashboard HTML missing"
    print("[PASS] 1. Dashboard UI Route: HTTP 200 OK")

    # 2. Test Metrics API
    r2 = client.get("/api/waf/metrics")
    assert r2.status_code == 200, f"Metrics API failed: {r2.status_code}"
    metrics = r2.json()
    assert "total_requests" in metrics, "Missing total_requests in metrics"
    print(f"[PASS] 2. Metrics API: HTTP 200 OK (Total Requests: {metrics['total_requests']})")

    # 3. Test Sandbox Analyzer API
    r3 = client.post("/api/waf/analyze", json={"payload": "' OR 1=1 --"})
    analysis = r3.json().get("analysis", r3.json())
    assert analysis.get("predicted_class") == "SQLI", f"Expected SQLI, got {analysis.get('predicted_class')}"
    score_pct = analysis.get("threat_score", 0) * 100
    print(f"[PASS] 3. Sandbox Analyzer API: HTTP 200 OK (SQLI Confidence: {score_pct:.1f}%)")

    # 4. Test Clean Traffic Proxy Forwarding
    r4 = client.get("/search?q=mechanical+keyboards")
    assert r4.status_code == 200, f"Clean forward failed: {r4.status_code}"
    assert "x-zorowaf-status" in r4.headers or "x-protected-by" in r4.headers
    print(f"[PASS] 4. Clean Traffic Proxy Forwarding: HTTP 200 OK (Status={r4.headers.get('x-zorowaf-status')})")

    # 5. Test Threat Mitigation (SQLi)
    r5 = client.get("/search?q=' UNION SELECT 1,2,3--")
    assert r5.status_code == 403, f"Threat block failed: {r5.status_code}"
    inc_id = r5.headers.get("X-ZoroWAF-Incident-ID") or r5.headers.get("X-WAF-Incident-ID", "N/A")
    threat = r5.headers.get("X-ZoroWAF-Threat-Type") or r5.headers.get("X-WAF-Threat", "N/A")
    print(f"[PASS] 5. Threat Mitigation: HTTP 403 Forbidden (Threat={threat}, Incident={inc_id})")

    print("\n[SUCCESS] All 5 live integration verification checks passed!")

if __name__ == "__main__":
    run_checks()
