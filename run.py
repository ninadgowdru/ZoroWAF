"""
ZoroWAF - Master Unified Runner
Spins up both:
1. Upstream protected backend application (port 8080)
2. ZoroWAF AI Reverse Proxy + Security Operations Dashboard (port 8000)
"""
import sys
import threading
import time
import uvicorn

from zorowaf.mock_backend.server import mock_app
from zorowaf.dashboard.app import waf_app
from zorowaf.core.config import config
from zorowaf.ml.classifier import ZoroClassifier

BANNER = r"""
================================================================================
     ______                 _       _____  ______ 
    |___  /                | |     / _ \ \/ / ___|
       / /  ___  _ __ ___  | |    / /_\ \  /| |_  
      / /  / _ \| '__/ _ \ | |    |  _  |\/ |  _| 
    ./ /__| (_) | | | (_) || |____| | | |/\ | |   
    \_____/\___/|_|  \___/ \_____/\_| |_/_/\_\_|   
            AI-POWERED WEB APPLICATION FIREWALL
================================================================================
  [+] Reverse Proxy Gateway:  http://127.0.0.1:8000/
  [+] Security Dashboard UI:  http://127.0.0.1:8000/dashboard (or /waf/dashboard)
  [+] Upstream Backend Target: http://127.0.0.1:8080/
  [+] Mitigated Threat Classes: SQL Injection, XSS, SSRF
  [+] ML Inference Latency:   < 1.0 ms
================================================================================
"""

def run_upstream_backend():
    """Runs the demo backend server on port 8080"""
    uvicorn.run(
        mock_app,
        host="127.0.0.1",
        port=8080,
        log_level="error"
    )

def main():
    print(BANNER)
    print("[*] Initializing ZoroWAF machine learning model engine...")
    classifier = ZoroClassifier()
    print("[+] Machine learning engine initialized and ready.\n")

    # Start upstream mock server in daemon thread
    print("[*] Starting protected upstream backend service on http://127.0.0.1:8080...")
    backend_thread = threading.Thread(target=run_upstream_backend, daemon=True)
    backend_thread.start()
    time.sleep(0.5)

    print("[*] Launching ZoroWAF Reverse Proxy & Dashboard on http://127.0.0.1:8000...")
    print("[*] Open http://127.0.0.1:8000/waf/dashboard in your browser to view the live interface.")
    print("[*] Press Ctrl+C to terminate.\n")

    uvicorn.run(
        waf_app,
        host=config.PROXY_HOST,
        port=config.PROXY_PORT,
        log_level="info"
    )

if __name__ == "__main__":
    main()
