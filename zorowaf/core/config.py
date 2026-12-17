"""
ZoroWAF - Configuration Settings
Centralized configuration for reverse proxy, ML engine, rate limiter,
hybrid rules, and persistent security audit storage.
"""
from pathlib import Path
from typing import Set
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent.parent.parent
MODEL_DIR = BASE_DIR / "models"
DATA_DIR = BASE_DIR / "data"

MODEL_FILE = MODEL_DIR / "zorowaf_model.joblib"
METADATA_FILE = MODEL_DIR / "model_metadata.json"
AUDIT_DB_FILE = DATA_DIR / "zorowaf_audit.db"
RULES_FILE = DATA_DIR / "custom_rules.json"


class WAFConfig(BaseModel):
    # Proxy network settings
    PROXY_HOST: str = "127.0.0.1"
    PROXY_PORT: int = 8000

    # Upstream backend settings
    UPSTREAM_URL: str = "http://127.0.0.1:8080"

    # Dashboard settings
    DASHBOARD_PORT: int = 8000

    # Security Engine Settings
    # Mode: 'block' (active mitigation) or 'monitor' (shadow/audit log only)
    MODE: str = "block"

    # ML Confidence thresholds
    BLOCK_THRESHOLD: float = 0.65       # Threat probability >= 65% triggers immediate block
    SUSPICIOUS_THRESHOLD: float = 0.45  # 45% - 65% logged as suspicious

    # Inspection limits (ReDoS & DoS protection)
    MAX_BODY_SIZE_BYTES: int = 2 * 1024 * 1024  # 2MB
    MAX_SCAN_PAYLOAD_LEN: int = 4096            # Scan first 4KB per parameter

    # Rate Limiter & Brute-Force / Auto-Ban settings
    ENABLE_RATE_LIMITER: bool = True
    RATE_LIMIT_REQUESTS: int = 120
    RATE_LIMIT_WINDOW_SECONDS: int = 60
    AUTO_BAN_STRIKES: int = 25          # Auto-ban IP after N malicious blocks in window
    AUTO_BAN_DURATION_SECONDS: int = 300

    # Hybrid Defense Modules
    ENABLE_NORMALIZER: bool = True
    ENABLE_CUSTOM_RULES: bool = True
    ENABLE_AUDIT_DB: bool = True
    ENABLE_SQLI_DETECTION: bool = True
    ENABLE_XSS_DETECTION: bool = True
    ENABLE_SSRF_DETECTION: bool = True
    ENABLE_CMDI_DETECTION: bool = True
    ENABLE_TRAVERSAL_DETECTION: bool = True

    # Exempt health check paths from heavy ML scoring (still rate-limited)
    EXEMPT_PATHS: Set[str] = {"/health", "/api/health"}


config = WAFConfig()
