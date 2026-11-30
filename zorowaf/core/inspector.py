"""
ZoroWAF - Request Inspector & Threat Evaluator
Deconstructs HTTP requests (URI, query params, headers, and body),
scans each component with the ML inference engine, and outputs unified mitigation decisions.
"""
import uuid
import time
import json
import urllib.parse
from typing import Dict, Any, List, Optional, Tuple
from collections import deque

from zorowaf.core.config import config
from zorowaf.ml.classifier import ZoroClassifier, SecurityVerdict

class SecurityIncident:
    def __init__(
        self,
        incident_id: str,
        timestamp: float,
        client_ip: str,
        method: str,
        path: str,
        verdict: str,
        attack_type: str,
        confidence: float,
        location: str,
        payload: str,
        normalized_payload: str,
        latency_ms: float,
        explanation: str,
        features: Dict[str, Any]
    ):
        self.incident_id = incident_id
        self.timestamp = timestamp
        self.client_ip = client_ip
        self.method = method
        self.path = path
        self.verdict = verdict
        self.attack_type = attack_type
        self.confidence = confidence
        self.location = location
        self.payload = payload
        self.normalized_payload = normalized_payload
        self.latency_ms = latency_ms
        self.explanation = explanation
        self.features = features

    def to_dict(self) -> Dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.timestamp)),
            "client_ip": self.client_ip,
            "method": self.method,
            "path": self.path,
            "verdict": self.verdict,
            "attack_type": self.attack_type,
            "confidence": round(self.confidence, 4),
            "location": self.location,
            "payload": self.payload[:200] + ("..." if len(self.payload) > 200 else ""),
            "normalized_payload": self.normalized_payload[:200] + ("..." if len(self.normalized_payload) > 200 else ""),
            "latency_ms": round(self.latency_ms, 3),
            "explanation": self.explanation,
            "features": self.features
        }

class RequestInspector:
    def __init__(self, classifier: Optional[ZoroClassifier] = None):
        self.classifier = classifier or ZoroClassifier()
        # Ring buffer for recent activity
        self.event_log: deque = deque(maxlen=500)
        self.metrics = {
            "total_requests": 0,
            "blocked_requests": 0,
            "allowed_requests": 0,
            "suspicious_requests": 0,
            "attack_counts": {
                "SQLI": 0,
                "XSS": 0,
                "SSRF": 0
            },
            "total_latency_ms": 0.0
        }

    def inspect_request(
        self,
        method: str,
        path: str,
        query_params: Dict[str, Any],
        headers: Dict[str, str],
        body_bytes: bytes,
        client_ip: str = "127.0.0.1"
    ) -> Tuple[bool, Optional[SecurityIncident], Dict[str, Any]]:
        """
        Interprets and inspects all sections of an HTTP request.
        Returns:
            (is_blocked, incident_obj_if_any, summary_dict)
        """
        start_time = time.perf_counter()
        incident_id = f"ZWAF-{time.strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"

        candidates: List[Tuple[str, str]] = []  # List of (location_name, payload_text)

        # 1. Inspect URI path
        if path:
            candidates.append(("path", path))

        # 2. Inspect Query Parameters
        for key, val in query_params.items():
            if isinstance(val, list):
                for subval in val:
                    candidates.append((f"query:{key}", str(subval)))
            else:
                candidates.append((f"query:{key}", str(val)))

        # 3. Inspect High-Risk Headers (Referer, User-Agent, Cookie, Custom)
        inspect_headers = ["user-agent", "referer", "cookie", "x-forwarded-for", "origin"]
        for h_key, h_val in headers.items():
            if h_key.lower() in inspect_headers and h_val:
                candidates.append((f"header:{h_key.lower()}", str(h_val)))

        # 4. Inspect Request Body
        if body_bytes and len(body_bytes) <= config.MAX_BODY_SIZE_BYTES:
            try:
                # Try parsing JSON
                body_json = json.loads(body_bytes.decode('utf-8', errors='ignore'))
                self._extract_json_strings(body_json, candidates, prefix="body_json")
            except Exception:
                # Try parsing urlencoded form
                try:
                    form_data = urllib.parse.parse_qs(body_bytes.decode('utf-8', errors='ignore'))
                    for f_key, f_vals in form_data.items():
                        for fv in f_vals:
                            candidates.append((f"body_form:{f_key}", fv))
                except Exception:
                    # Fallback raw body
                    raw_str = body_bytes.decode('utf-8', errors='ignore')
                    if raw_str.strip():
                        candidates.append(("body_raw", raw_str[:config.MAX_SCAN_PAYLOAD_LEN]))

        worst_result: Optional[Dict[str, Any]] = None
        worst_loc: str = ""
        worst_payload: str = ""

        # Run ML engine on each candidate
        for loc, payload in candidates:
            if not payload or len(payload.strip()) == 0:
                continue

            result = self.classifier.analyze_payload(payload[:config.MAX_SCAN_PAYLOAD_LEN])
            if result["is_threat"]:
                if worst_result is None or result["threat_score"] > worst_result.get("threat_score", 0.0):
                    worst_result = result
                    worst_loc = loc
                    worst_payload = payload
                # Short circuit if high confidence block
                if result["threat_score"] >= 0.90:
                    break

        total_latency = (time.perf_counter() - start_time) * 1000.0

        # Update global stats
        self.metrics["total_requests"] += 1
        self.metrics["total_latency_ms"] += total_latency

        # Decision
        if worst_result and worst_result["is_threat"]:
            threat_type = worst_result["predicted_class"]
            threat_score = worst_result["threat_score"]
            verdict = SecurityVerdict.BLOCK if config.MODE == "block" and threat_score >= config.BLOCK_THRESHOLD else SecurityVerdict.SUSPICIOUS

            incident = SecurityIncident(
                incident_id=incident_id,
                timestamp=time.time(),
                client_ip=client_ip,
                method=method,
                path=path,
                verdict=verdict,
                attack_type=threat_type,
                confidence=threat_score,
                location=worst_loc,
                payload=worst_payload,
                normalized_payload=worst_result["normalized_text"],
                latency_ms=total_latency,
                explanation=worst_result["explanation"],
                features=worst_result["features"]
            )

            if verdict == SecurityVerdict.BLOCK:
                self.metrics["blocked_requests"] += 1
            else:
                self.metrics["suspicious_requests"] += 1

            if threat_type in self.metrics["attack_counts"]:
                self.metrics["attack_counts"][threat_type] += 1

            self.event_log.appendleft(incident.to_dict())
            is_blocked = (verdict == SecurityVerdict.BLOCK)
            return is_blocked, incident, incident.to_dict()
        else:
            self.metrics["allowed_requests"] += 1
            summary = {
                "incident_id": incident_id,
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "client_ip": client_ip,
                "method": method,
                "path": path,
                "verdict": SecurityVerdict.ALLOW,
                "attack_type": "BENIGN",
                "confidence": 0.99,
                "location": "none",
                "payload": "",
                "normalized_payload": "",
                "latency_ms": round(total_latency, 3),
                "explanation": "Traffic verified as benign by ZoroWAF ML engine.",
                "features": {}
            }
            self.event_log.appendleft(summary)
            return False, None, summary

    def _extract_json_strings(self, obj: Any, candidates: List[Tuple[str, str]], prefix: str = ""):
        if isinstance(obj, dict):
            for k, v in obj.items():
                self._extract_json_strings(v, candidates, prefix=f"{prefix}.{k}" if prefix else str(k))
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                self._extract_json_strings(v, candidates, prefix=f"{prefix}[{i}]")
        elif isinstance(obj, str):
            candidates.append((prefix or "body", obj))

    def get_dashboard_metrics(self) -> Dict[str, Any]:
        total = self.metrics["total_requests"]
        avg_latency = (self.metrics["total_latency_ms"] / total) if total > 0 else 0.0
        block_rate = (self.metrics["blocked_requests"] / total * 100) if total > 0 else 0.0

        return {
            "total_requests": total,
            "blocked_requests": self.metrics["blocked_requests"],
            "allowed_requests": self.metrics["allowed_requests"],
            "suspicious_requests": self.metrics["suspicious_requests"],
            "block_rate_percent": round(block_rate, 2),
            "avg_latency_ms": round(avg_latency, 3),
            "attack_breakdown": self.metrics["attack_counts"],
            "recent_events": list(self.event_log)[:30]
        }
