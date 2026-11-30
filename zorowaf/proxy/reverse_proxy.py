"""
ZoroWAF - High-Performance Async Reverse Proxy & Gateway
Intercepts HTTP requests, performs real-time ML threat inspection,
blocks attacks with custom 403 security pages, and proxies legitimate traffic to upstream.
"""
from typing import Optional
from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
import httpx

from zorowaf.core.config import config
from zorowaf.core.inspector import RequestInspector
from zorowaf.proxy.block_page import generate_block_html

class ZoroProxyService:
    def __init__(self, inspector: Optional[RequestInspector] = None, upstream_url: Optional[str] = None):
        self.inspector = inspector or RequestInspector()
        self.upstream_url = upstream_url or config.UPSTREAM_URL
        self.http_client = httpx.AsyncClient(timeout=10.0, follow_redirects=False)

    async def handle_request(self, request: Request) -> Response:
        """
        Intercepts incoming client request, runs inspection, and proxies or blocks.
        """
        # 1. Extract request details
        method = request.method
        path = request.url.path
        query_params = dict(request.query_params)
        headers = dict(request.headers)
        client_ip = request.client.host if request.client else "127.0.0.1"

        # Read body
        body_bytes = await request.body()

        # 2. ZoroWAF Real-Time Threat Inspection
        is_blocked, incident, summary = self.inspector.inspect_request(
            method=method,
            path=path,
            query_params=query_params,
            headers=headers,
            body_bytes=body_bytes,
            client_ip=client_ip
        )

        # 3. Mitigation Decision
        if is_blocked and incident:
            # Check client requested format
            accept_header = headers.get("accept", "").lower()
            resp_headers = {
                "X-ZoroWAF-Status": "Blocked",
                "X-ZoroWAF-Incident-ID": incident.incident_id,
                "X-ZoroWAF-Threat-Type": incident.attack_type,
                "X-ZoroWAF-Confidence": f"{incident.confidence:.4f}",
                "X-ZoroWAF-Latency-MS": f"{incident.latency_ms:.3f}",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff"
            }

            if "application/json" in accept_header and "text/html" not in accept_header:
                return JSONResponse(
                    status_code=403,
                    content={
                        "error": "Forbidden",
                        "message": "Request blocked by ZoroWAF AI Protection",
                        "incident": incident.to_dict()
                    },
                    headers=resp_headers
                )
            else:
                html_content = generate_block_html(incident.to_dict())
                return HTMLResponse(
                    status_code=403,
                    content=html_content,
                    headers=resp_headers
                )

        # 4. Legitimate Traffic - Proxy to Upstream
        target_url = f"{self.upstream_url.rstrip('/')}{path}"
        if request.url.query:
            target_url = f"{target_url}?{request.url.query}"

        # Clean host headers for proxying
        proxy_headers = {k: v for k, v in headers.items() if k.lower() not in ["host", "content-length"]}
        proxy_headers["X-Forwarded-For"] = client_ip
        proxy_headers["X-Protected-By"] = "ZoroWAF-AI"

        try:
            upstream_resp = await self.http_client.request(
                method=method,
                url=target_url,
                headers=proxy_headers,
                content=body_bytes
            )

            # Build outgoing response
            out_headers = dict(upstream_resp.headers)
            out_headers["X-ZoroWAF-Status"] = "Protected-Allowed"
            out_headers["X-ZoroWAF-Inspection-Latency-MS"] = f"{summary['latency_ms']:.3f}"

            # Strip hop-by-hop headers
            for hop in ["transfer-encoding", "content-encoding", "content-length"]:
                out_headers.pop(hop, None)

            return Response(
                content=upstream_resp.content,
                status_code=upstream_resp.status_code,
                headers=out_headers,
                media_type=upstream_resp.headers.get("content-type")
            )
        except httpx.ConnectError:
            return JSONResponse(
                status_code=502,
                content={
                    "error": "Bad Gateway",
                    "message": f"ZoroWAF verified request as clean, but upstream backend at {self.upstream_url} is unreachable.",
                    "hint": "Start the mock backend service: python -m zorowaf.mock_backend.server"
                },
                headers={
                    "X-ZoroWAF-Status": "Upstream-Unavailable",
                    "X-ZoroWAF-Latency-MS": f"{summary['latency_ms']:.3f}"
                }
            )
        except Exception as e:
            return JSONResponse(
                status_code=500,
                content={"error": "Proxy Error", "detail": str(e)}
            )

    async def close(self):
        await self.http_client.aclose()
