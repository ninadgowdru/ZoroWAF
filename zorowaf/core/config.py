"""
ZoroWAF - Configuration Settings
"""
import os
from pathlib import Path
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent.parent.parent
MODEL_DIR = BASE_DIR / "models"
DATA_DIR = BASE_DIR / "data"

MODEL_FILE = MODEL_DIR / "zorowaf_model.joblib"
METADATA_FILE = MODEL_DIR / "model_metadata.json"

class WAFConfig(BaseModel):
    # Proxy network settings
    PROXY_HOST: str = "127.0.0.1"
    PROXY_PORT: int = 8000
    
    # Upstream backend settings
    UPSTREAM_URL: str = "http://127.0.0.1:8080"
    
    # Dashboard settings
    DASHBOARD_PORT: int = 8000  # Served alongside or on same host
    
    # Security Engine Settings
    # Mode: 'block' (active mitigation) or 'monitor' (log only)
    MODE: str = "block"
    
    # ML Confidence thresholds
    BLOCK_THRESHOLD: float = 0.65  # Threat probability >= 65% triggers immediate block
    SUSPICIOUS_THRESHOLD: float = 0.45  # 45% - 65% logged as suspicious
    
    # Inspection limits
    MAX_BODY_SIZE_BYTES: int = 2 * 1024 * 1024  # 2MB
    MAX_SCAN_PAYLOAD_LEN: int = 4096  # Scan first 4KB per parameter
    
    # Enabled modules
    ENABLE_SQLI_DETECTION: bool = True
    ENABLE_XSS_DETECTION: bool = True
    ENABLE_SSRF_DETECTION: bool = True
    ENABLE_NORMALIZER: bool = True

config = WAFConfig()

