"""
ZoroWAF - Request Inspector & Hybrid Threat Evaluator
Orchestrates defense-in-depth HTTP inspection:
1. IP Allowlist / Blocklist & Auto-Ban Check
2. Sliding-Window Rate Limiter
3. Request Decomposition (URI, Query Params, Headers, JSON/Form Body)
4. Hybrid Deterministic Virtual Patch Rules
5. Dual-Layer ML Inference Engine (SQLi, XSS, SSRF, CMDI, Path Traversal)
6. Persistent SQLite Forensic Audit Logging
"""
import json
import time
import uuid
import urllib.parse
from collections import deque
from typing import Dict, Any, List, Optional, Tuple

from zorowaf.core.config import config
from zorowaf.core.rate_limiter import RateLimiter
from zorowaf.core.rules import HybridRuleEngine
from zorowaf.core.storage import AuditStorage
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
        features: Dict[str, Any],
        http_status: int = 403,
        retry_after: int = 0,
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
        self.http_status = http_status
        self.retry_after = retry_after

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
            "features": self.features,
            "http_status": self.http_status,
            "retry_after": self.retry_after,
        }


class RequestInspector:
    def __init__(
        self,
        classifier: Optional[ZoroClassifier] = None,
        rate_limiter: Optional[RateLimiter] = None,
        rule_engine: Optional[HybridRuleEngine] = None,
        storage: Optional[AuditStorage] = None,
        enable_storage: Optional[bool] = None,
    ):
        self.classifier = classifier or ZoroClassifier()
        self.rate_limiter = rate_limiter or RateLimiter(
            max_requests=config.RATE_LIMIT_REQUESTS,
            window_seconds=config.RATE_LIMIT_WINDOW_SECONDS,
            auto_ban_strikes=config.AUTO_BAN_STRIKES,
            auto_ban_duration=config.AUTO_BAN_DURATION_SECONDS,
        )
        self.rule_engine = rule_engine or HybridRuleEngine()
        use_storage = config.ENABLE_AUDIT_DB if enable_storage is None else enable_storage
        self.storage = storage if storage is not None else (AuditStorage() if use_storage else None)

        self.event_log: deque = deque(maxlen=500)
        self.metrics: Dict[str, Any] = {
            "total_requests": 0,
            "blocked_requests": 0,
            "allowed_requests": 0,
            "suspicious_requests": 0,
            "rate_limited_requests": 0,
            "attack_counts": {
                "SQLI": 0,
                "XSS": 0,
                "SSRF": 0,
                "CMDI": 0,
                "PATH_TRAVERSAL": 0,
                "RCE_JNDI": 0,
                "RATE_LIMIT": 0,
                "IP_BLOCKLIST": 0,
            },
            "total_latency_ms": 0.0,
        }

    def _record_event(self, event_dict: Dict[str, Any]):
        self.event_log.appendleft(event_dict)
        if self.storage is not None:
            try:
                self.storage.log_event(event_dict)
            except Exception:
                pass

    def _make_block_response(
        self,
        incident_id: str,
        start_time: float,
        client_ip: str,
        method: str,
        path: str,
        attack_type: str,
        confidence: float,
        location: str,
        payload: str,
        normalized_payload: str,
        explanation: str,
        features: Dict[str, Any],
        http_status: int = 403,
        retry_after: int = 0,
        force_block: bool = False,
    ) -> Tuple[bool, Optional[SecurityIncident], Dict[str, Any]]:
        total_latency = (time.perf_counter() - start_time) * 1000.0
        self.metrics["total_requests"] += 1
        self.metrics["total_latency_ms"] += total_latency

        should_block = force_block or (config.MODE == "block" and confidence >= config.BLOCK_THRESHOLD)
        verdict = SecurityVerdict.BLOCK if should_block else SecurityVerdict.SUSPICIOUS

        incident = SecurityIncident(
            incident_id=incident_id,
            timestamp=time.time(),
            client_ip=client_ip,
            method=method,
            path=path,
            verdict=verdict,
            attack_type=attack_type,
            confidence=confidence,
            location=location,
            payload=payload,
            normalized_payload=normalized_payload,
            latency_ms=total_latency,
            explanation=explanation,
            features=features,
            http_status=http_status if should_block else 200,
            retry_after=retry_after,
        )

        if should_block:
            self.metrics["blocked_requests"] += 1
            if http_status == 429:
                self.metrics["rate_limited_requests"] += 1
        else:
            self.metrics["suspicious_requests"] += 1

        if attack_type in self.metrics["attack_counts"]:
            self.metrics["attack_counts"][attack_type] += 1
        else:
            self.metrics["attack_counts"][attack_type] = 1

        ev_dict = incident.to_dict()
        self._record_event(ev_dict)
        return should_block, incident, ev_dict

    def inspect_request(
        self,
        method: str,
        path: str,
        query_params: Dict[str, Any],
        headers: Dict[str, str],
        body_bytes: bytes,
        client_ip: str = "127.0.0.1",
    ) -> Tuple[bool, Optional[SecurityIncident], Dict[str, Any]]:
        """
        Inspects an inbound HTTP request through the full hybrid security pipeline.
        Returns: (is_blocked, incident_or_None, summary_dict)
        """
        start_time = time.perf_counter()
        incident_id = f"ZWAF-{time.strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"

        # 1. IP Blocklist / Allowlist Policy
        if config.ENABLE_CUSTOM_RULES:
            ip_policy = self.rule_engine.check_ip_policy(client_ip)
            if ip_policy == "BLOCK":
                return self._make_block_response(
                    incident_id=incident_id,
                    start_time=start_time,
                    client_ip=client_ip,
                    method=method,
                    path=path,
                    attack_type="IP_BLOCKLIST",
                    confidence=1.0,
                    location="client_ip",
                    payload=client_ip,
                    normalized_payload=client_ip,
                    explanation=f"Client IP {client_ip} is explicitly denied by IP blocklist policy.",
                    features={},
                    http_status=403,
                    force_block=True,
                )
            if ip_policy == "ALLOW":
                total_latency = (time.perf_counter() - start_time) * 1000.0
                self.metrics["total_requests"] += 1
                self.metrics["total_latency_ms"] += total_latency
                self.metrics["allowed_requests"] += 1
                summary = {
                    "incident_id": incident_id,
                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "client_ip": client_ip,
                    "method": method,
                    "path": path,
                    "verdict": SecurityVerdict.ALLOW,
                    "attack_type": "BENIGN",
                    "confidence": 1.0,
                    "location": "ip_allowlist",
                    "payload": "",
                    "normalized_payload": "",
                    "latency_ms": round(total_latency, 3),
                    "explanation": f"Trusted IP {client_ip} allowed via allowlist policy.",
                    "features": {},
                    "http_status": 200,
                }
                self._record_event(summary)
                return False, None, summary

        # 2. Auto-Ban & Sliding-Window Rate Limiter
        if config.ENABLE_RATE_LIMITER:
            is_banned, ban_info = self.rate_limiter.is_banned(client_ip)
            if is_banned and ban_info:
                return self._make_block_response(
                    incident_id=incident_id,
                    start_time=start_time,
                    client_ip=client_ip,
                    method=method,
                    path=path,
                    attack_type="RATE_LIMIT",
                    confidence=1.0,
                    location="rate_limiter",
                    payload=client_ip,
                    normalized_payload=client_ip,
                    explanation=ban_info["reason"],
                    features={},
                    http_status=429,
                    retry_after=ban_info["retry_after"],
                    force_block=(config.MODE == "block"),
                )

            allowed, _, retry_after = self.rate_limiter.check_rate_limit(client_ip)
            if not allowed:
                return self._make_block_response(
                    incident_id=incident_id,
                    start_time=start_time,
                    client_ip=client_ip,
                    method=method,
                    path=path,
                    attack_type="RATE_LIMIT",
                    confidence=1.0,
                    location="rate_limiter",
                    payload=f"{client_ip} exceeded {self.rate_limiter.max_requests} req/{self.rate_limiter.window_seconds}s",
                    normalized_payload="",
                    explanation=f"Sliding-window rate limit exceeded ({self.rate_limiter.max_requests} requests / {self.rate_limiter.window_seconds}s).",
                    features={},
                    http_status=429,
                    retry_after=retry_after,
                    force_block=(config.MODE == "block"),
                )

        # 3. Exempt health-check routes from heavy payload inspection
        if path in config.EXEMPT_PATHS and not query_params and not body_bytes:
            total_latency = (time.perf_counter() - start_time) * 1000.0
            self.metrics["total_requests"] += 1
            self.metrics["total_latency_ms"] += total_latency
            self.metrics["allowed_requests"] += 1
            summary = {
                "incident_id": incident_id,
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "client_ip": client_ip,
                "method": method,
                "path": path,
                "verdict": SecurityVerdict.ALLOW,
                "attack_type": "BENIGN",
                "confidence": 1.0,
                "location": "exempt_path",
                "payload": "",
                "normalized_payload": "",
                "latency_ms": round(total_latency, 3),
                "explanation": "Health-check route allowed.",
                "features": {},
                "http_status": 200,
            }
            self._record_event(summary)
            return False, None, summary

        # 4. Decompose Request Components
        candidates: List[Tuple[str, str]] = []
        if path:
            candidates.append(("path", path))

        for key, val in query_params.items():
            if isinstance(val, list):
                for subval in val:
                    candidates.append((f"query:{key}", str(subval)))
            else:
                candidates.append((f"query:{key}", str(val)))

        inspect_headers = {
            "user-agent", "referer", "cookie",
            "x-forwarded-for", "x-original-url", "x-rewrite-url", "origin",
        }
        for h_key, h_val in headers.items():
            if h_key.lower() in inspect_headers and h_val:
                candidates.append((f"header:{h_key.lower()}", str(h_val)))

        if body_bytes and len(body_bytes) <= config.MAX_BODY_SIZE_BYTES:
            body_text = body_bytes.decode("utf-8", errors="ignore")
            try:
                body_json = json.loads(body_text)
                self._extract_json_strings(body_json, candidates, prefix="body_json")
            except Exception:
                try:
                    form_data = urllib.parse.parse_qs(body_text)
                    if form_data:
                        for f_key, f_vals in form_data.items():
                            for fv in f_vals:
                                candidates.append((f"body_form:{f_key}", fv))
                    elif body_text.strip():
                        candidates.append(("body_raw", body_text[:config.MAX_SCAN_PAYLOAD_LEN]))
                except Exception:
                    if body_text.strip():
                        candidates.append(("body_raw", body_text[:config.MAX_SCAN_PAYLOAD_LEN]))

        # 5. Hybrid Deterministic Virtual Patch Rules
        if config.ENABLE_CUSTOM_RULES:
            norm_candidates = [
                (loc, self.classifier.normalizer.normalize(val[:config.MAX_SCAN_PAYLOAD_LEN]))
                for loc, val in candidates if val
            ]
            rule_match = self.rule_engine.match_virtual_patches(candidates + norm_candidates)
            if rule_match:
                if config.ENABLE_RATE_LIMITER and config.MODE == "block":
                    self.rate_limiter.record_attack_strike(client_ip)
                return self._make_block_response(
                    incident_id=incident_id,
                    start_time=start_time,
                    client_ip=client_ip,
                    method=method,
                    path=path,
                    attack_type=rule_match["attack_type"],
                    confidence=1.0,
                    location=rule_match["location"],
                    payload=rule_match["payload"],
                    normalized_payload=self.classifier.normalizer.normalize(rule_match["payload"]),
                    explanation=f"Virtual patch rule {rule_match['rule_id']} triggered: {rule_match['rule_name']}.",
                    features=self.classifier.feature_extractor.extract_features(rule_match["payload"]),
                    http_status=403,
                )

        # 6. Dual-Layer ML Inference
        worst_result: Optional[Dict[str, Any]] = None
        worst_loc = ""
        worst_payload = ""

        for loc, payload in candidates:
            if not payload or not payload.strip():
                continue

            result = self.classifier.analyze_payload(payload[:config.MAX_SCAN_PAYLOAD_LEN])
            if result["is_threat"]:
                if worst_result is None or result["threat_score"] > worst_result.get("threat_score", 0.0):
                    worst_result = result
                    worst_loc = loc
                    worst_payload = payload
                if result["threat_score"] >= 0.92:
                    break

        if worst_result and worst_result["is_threat"]:
            threat_score = worst_result["threat_score"]
            if config.ENABLE_RATE_LIMITER and config.MODE == "block" and threat_score >= config.BLOCK_THRESHOLD:
                self.rate_limiter.record_attack_strike(client_ip)

            return self._make_block_response(
                incident_id=incident_id,
                start_time=start_time,
                client_ip=client_ip,
                method=method,
                path=path,
                attack_type=worst_result["predicted_class"],
                confidence=threat_score,
                location=worst_loc,
                payload=worst_payload,
                normalized_payload=worst_result["normalized_text"],
                explanation=worst_result["explanation"],
                features=worst_result["features"],
                http_status=403,
            )

        # 7. Clean Traffic Allowed
        total_latency = (time.perf_counter() - start_time) * 1000.0
        self.metrics["total_requests"] += 1
        self.metrics["total_latency_ms"] += total_latency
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
            "explanation": "Traffic verified as benign by ZoroWAF hybrid ML engine.",
            "features": {},
            "http_status": 200,
        }
        self._record_event(summary)
        return False, None, summary

    def _extract_json_strings(self, obj: Any, candidates: List[Tuple[str, str]], prefix: str = ""):
        if isinstance(obj, dict):
            for k, v in obj.items():
                candidates.append((f"{prefix}.key({k})" if prefix else f"key({k})", str(k)))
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
            "rate_limited_requests": self.metrics["rate_limited_requests"],
            "block_rate_percent": round(block_rate, 2),
            "avg_latency_ms": round(avg_latency, 3),
            "attack_breakdown": self.metrics["attack_counts"],
            "banned_ips": self.rate_limiter.get_banned_ips(),
            "ip_blocklist": list(self.rule_engine.ip_blocklist),
            "active_rules_count": sum(1 for r in self.rule_engine.rules if r.get("enabled", True)),
            "recent_events": list(self.event_log)[:50],
        }
