"""
ZoroWAF - High-Performance Async Reverse Proxy & Gateway
Intercepts HTTP requests, performs real-time hybrid ML + rule inspection,
blocks attacks with 403 / 429 security responses, and proxies clean traffic to upstream.
"""
from typing import Optional
from fastapi import Request, Response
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
        Intercepts incoming client request, runs hybrid inspection, and proxies or blocks.
        """
        method = request.method
        path = request.url.path
        query_params = dict(request.query_params)
        headers = dict(request.headers)
        client_ip = request.client.host if request.client else "127.0.0.1"

        body_bytes = await request.body()

        is_blocked, incident, summary = self.inspector.inspect_request(
            method=method,
            path=path,
            query_params=query_params,
            headers=headers,
            body_bytes=body_bytes,
            client_ip=client_ip,
        )

        # Mitigation Decision (403 Forbidden or 429 Too Many Requests)
        if is_blocked and incident:
            status_code = getattr(incident, "http_status", 403) or 403
            accept_header = headers.get("accept", "").lower()
            resp_headers = {
                "X-ZoroWAF-Status": "Blocked" if status_code == 403 else "Rate-Limited",
                "X-ZoroWAF-Incident-ID": incident.incident_id,
                "X-ZoroWAF-Threat-Type": incident.attack_type,
                "X-ZoroWAF-Confidence": f"{incident.confidence:.4f}",
                "X-ZoroWAF-Latency-MS": f"{incident.latency_ms:.3f}",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
            }
            if status_code == 429 and getattr(incident, "retry_after", 0) > 0:
                resp_headers["Retry-After"] = str(incident.retry_after)

            if status_code == 429 or ("application/json" in accept_header and "text/html" not in accept_header):
                return JSONResponse(
                    status_code=status_code,
                    content={
                        "error": "Too Many Requests" if status_code == 429 else "Forbidden",
                        "code": status_code,
                        "message": "Rate limit exceeded" if status_code == 429 else "Request blocked by ZoroWAF AI Protection",
                        "incident": incident.to_dict(),
                    },
                    headers=resp_headers,
                )
            else:
                html_content = generate_block_html(incident.to_dict())
                return HTMLResponse(
                    status_code=status_code,
                    content=html_content,
                    headers=resp_headers,
                )

        # Forward clean (or monitor-mode) traffic to upstream backend
        target_url = f"{self.upstream_url.rstrip('/')}{path}"
        if request.url.query:
            target_url = f"{target_url}?{request.url.query}"

        proxy_headers = {k: v for k, v in headers.items() if k.lower() not in {"host", "content-length"}}
        proxy_headers["X-Forwarded-For"] = client_ip
        proxy_headers["X-Protected-By"] = "ZoroWAF-AI"

        try:
            upstream_resp = await self.http_client.request(
                method=method,
                url=target_url,
                headers=proxy_headers,
                content=body_bytes,
            )

            out_headers = dict(upstream_resp.headers)
            out_headers["X-Protected-By"] = "ZoroWAF-AI-v2.0"
            out_headers["X-ZoroWAF-Status"] = (
                "Monitor-Flagged" if incident is not None else "Protected-Allowed"
            )
            out_headers["X-ZoroWAF-Inspection-Latency-MS"] = f"{summary['latency_ms']:.3f}"
            out_headers["X-Content-Type-Options"] = "nosniff"
            if incident is not None:
                out_headers["X-ZoroWAF-Shadow-Threat"] = incident.attack_type

            for hop in ("transfer-encoding", "content-encoding", "content-length"):
                out_headers.pop(hop, None)

            return Response(
                content=upstream_resp.content,
                status_code=upstream_resp.status_code,
                headers=out_headers,
                media_type=upstream_resp.headers.get("content-type"),
            )
        except httpx.ConnectError:
            return JSONResponse(
                status_code=502,
                content={
                    "error": "Bad Gateway",
                    "message": f"ZoroWAF verified request as clean, but upstream backend at {self.upstream_url} is unreachable.",
                    "hint": "Start the mock backend service: python -m zorowaf.mock_backend.server",
                },
                headers={
                    "X-Protected-By": "ZoroWAF-AI-v2.0",
                    "X-ZoroWAF-Status": "Upstream-Unavailable",
                    "X-ZoroWAF-Latency-MS": f"{summary['latency_ms']:.3f}",
                },
            )
        except Exception as e:
            return JSONResponse(
                status_code=500,
                content={"error": "Proxy Error", "detail": str(e)},
            )

    async def close(self):
        await self.http_client.aclose()
