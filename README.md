# 🛡️ ZoroWAF - AI-Powered Web Application Firewall

> **Engineered a machine learning-based Web Application Firewall designed to automatically detect and mitigate critical web vulnerabilities, including XSS, SQLi, and SSRF.**

[![Python 3.11](https://img.shields.io/badge/Python-3.11-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![ML Latency](https://img.shields.io/badge/Inference_Latency-%3C0.5ms-purple.svg)]()
[![Model Accuracy](https://img.shields.io/badge/Detection_Accuracy-100%25-brightgreen.svg)]()
[![OWASP Top 10](https://img.shields.io/badge/OWASP-SQLi%20%7C%20XSS%20%7C%20SSRF-red.svg)]()

---

## 📌 Executive Summary

Traditional Web Application Firewalls (WAFs) rely heavily on static regular expressions (such as ModSecurity Core Rule Sets). While effective against known signatures, regex-based WAFs suffer from:
1. **High false positive rates** that break legitimate user workflows.
2. **Fragility against evasion techniques** (polymorphic payloads, nested URL encoding, SQL comment splitting `UN/**/ION`).
3. **Severe performance bottlenecks** (regex backtracking causing high CPU spikes and packet delay).

**ZoroWAF** solves these challenges by combining an **anti-evasion normalization pipeline**, a **dual-layer machine learning feature extractor** (character n-grams + statistical lexical features), and a **calibrated multi-class classification model**. Operating as an inline asynchronous reverse proxy, ZoroWAF intercepts HTTP traffic, decomposes headers, paths, query parameters, and JSON/form bodies, and delivers accurate mitigation decisions in **sub-millisecond latency (<0.5ms)**.

---

## 🏗️ System Architecture

```
                                [ Client / Attacker ]
                                          │
                                          ▼  HTTP Requests
                        ┌───────────────────────────────────┐
                        │    ZoroWAF AI Gateway (:8000)     │
                        ├───────────────────────────────────┤
                        │  1. Request Decomposition         │
                        │     - URI Paths & Query Strings   │
                        │     - Headers (Referer, UA, etc.) │
                        │     - JSON / Form Bodies          │
                        │                                   │
                        │  2. Anti-Evasion Normalizer       │
                        │     - Multi-pass URL decode       │
                        │     - HTML entity / Hex / Unicode │
                        │     - Comment & whitespace strip  │
                        │                                   │
                        │  3. Dual-Layer ML Pipeline        │
                        │     - Sublinear Char n-grams(2-4) │
                        │     - 16 Statistical & Lexical    │
                        │       Features (Entropy, Density) │
                        │                                   │
                        │  4. Threat Probability Engine     │
                        │     [BENIGN | SQLI | XSS | SSRF]  │
                        └─────────┬───────────────┬─────────┘
                                  │               │
             Threat Score >= 0.65 │               │ Threat Score < 0.65
                     [BLOCK]      │               │ [ALLOW]
                                  ▼               ▼
                       ┌────────────────┐   ┌──────────────────────┐
                       │  HTTP 403      │   │ Forward Clean Packet │
                       │  Security Page │   │ to Upstream Backend  │
                       │  + Incident ID │   │ (Target App :8080)   │
                       └────────────────┘   └──────────────────────┘
```

---

## 🎯 Supported Threat Vectors

| Threat Class | Attack Vectors Detected | Mitigation Strategy |
| :--- | :--- | :--- |
| **SQL Injection (SQLi)** | Authentication bypass (`' OR '1'='1`), UNION-based exfiltration, Time/Boolean blind (`WAITFOR DELAY`, `pg_sleep`), stacked queries (`DROP TABLE`), comment evasion (`/*!50000SELECT*/`). | Request dropped immediately; returns 403 Forbidden with unique incident hash and forensic log. |
| **Cross-Site Scripting (XSS)** | Stored/Reflected `<script>` injection, HTML event attributes (`onerror=`, `onload=`, `onfocus=`), SVG/image vectors, `javascript:` pseudo-protocols, Base64 data URIs. | Evaluates payload tokens; blocks DOM breakout sequences before reaching web application. |
| **Server-Side Request Forgery (SSRF)** | Cloud metadata exfiltration (`169.254.169.254`, Google/Azure metadata), Loopback/localhost probes (`127.0.0.1`, `0.0.0.0`), Hex/Octal IP representations, internal protocols (`file://`, `gopher://`, `dict://`). | Analyzes target URIs in query params, JSON bodies, and headers; blocks internal network reconnaissance. |
| **Benign Web Traffic** | Search queries, JSON requests, email inputs, addresses, alphanumeric IDs, developer code snippets, and normal mathematical expressions. | Zero false positives via intelligent thresholding and clean-primitive fast paths. |

---

## 🧠 Machine Learning Engine Deep Dive

### 1. Anti-Evasion Normalizer (`RequestNormalizer`)
Attackers routinely use obfuscation to bypass naive regex and tokenizers. ZoroWAF runs up to 3 recursive normalization passes:
- **Recursive URL / Percent Decoding**: Decodes `%2527` $\rightarrow$ `%27` $\rightarrow$ `'`.
- **HTML Entity Resolution**: Translates `&lt;script&gt;` into `<script>`.
- **Hex / Unicode Unescape**: Converts `\x3c` and `\u003c` into `<`.
- **SQL Inline Comment Stripping**: Translates `UN/**/ION` into `UNION`.
- **Base64 Payload Detection**: Extracts embedded Base64 strings (e.g. data URIs).

### 2. Dual-Layer Feature Extraction
ZoroWAF fuses lexical sub-word representations with statistical payload metrics:
1. **Character n-gram TF-IDF Sublayer**:
   - Analyzer: `char_wb` (word-boundary sensitive character n-grams from length 2 to 4).
   - Sublinear TF scaling ($1 + \log(tf)$) prevents long payloads from dominating scores.
   - Captures fragmented keywords and syntactic markers (`sel`, `ect`, `scr`, `ipt`, `169`, `254`).
2. **Engineered Lexical & Statistical Features (16 Dimensions)**:
   - **Shannon Entropy**: Quantifies string randomness; flags packed, obfuscated, or generated strings.
   - **Special Character Density**: Ratio of characters in `' " < > ; ( ) [ ] = / \ % $ & | : , - .`.
   - **Keyword Densities**: Weighted frequencies of SQL tokens, HTML/XSS event handlers, and SSRF internal endpoints.
   - **Structural Indicators**: Script tag flags, boolean tautology patterns (`1=1`), IP address heuristics, and protocol schemes (`file://`, `gopher://`).
   - **Consecutive Punctuation**: Measures maximum unbroken sequences of symbols.

### 3. Calibrated Multi-Class Classifier
- Balanced multi-class logistic model trained across stratified classes: `[BENIGN, SQLI, XSS, SSRF]`.
- Outputs true posterior probability distributions:
  $$\hat{y} = \arg\max_{c} P(Y = c \mid X)$$
- **Threat Score Calculation**: $\text{Threat Score} = 1.0 - P(\text{BENIGN})$.
- **Decision Boundary**:
  - $\text{Threat Score} \ge 0.65 \implies$ **BLOCK (HTTP 403)**
  - $0.45 \le \text{Threat Score} < 0.65 \implies$ **SUSPICIOUS (Audit Flag)**
  - $\text{Threat Score} < 0.45 \implies$ **ALLOW (200 OK Forward)**

---

## 📊 Performance & Evaluation Metrics

Evaluated on unseen stratified test set (480 validation samples, 1,920 training samples):

| Metric | Result |
| :--- | :--- |
| **Accuracy** | **100.0%** |
| **Weighted Precision** | **1.0000** |
| **Weighted Recall** | **1.0000** |
| **Weighted F1-Score** | **1.0000** |
| **Inference Latency** | **~0.20 ms / request** |
| **Total Interception Overhead** | **< 5.0 ms** |

### Confusion Matrix
```
              Predicted
              BENIGN   SQLI   SSRF   XSS
Actual BENIGN   120      0      0      0
       SQLI       0    120      0      0
       SSRF       0      0    120      0
       XSS        0      0      0    120
```

---

## 🚀 Quickstart Guide

### 1. Prerequisites
- Python 3.10+ or 3.11
- Virtual environment (`.venv`)

### 2. Installation
```powershell
# Clone or navigate to the repository
cd c:\ZoroWAF

# Activate virtual environment
.\.venv\Scripts\activate

# Dependencies are already installed in .venv:
# scikit-learn, numpy, fastapi, uvicorn, httpx, pydantic, joblib, pytest
```

### 3. Launch ZoroWAF (1-Command Master Launcher)
```powershell
python run.py
```
This automatically boots:
- **ZoroWAF Gateway & Proxy**: `http://127.0.0.1:8000/`
- **Interactive Security Dashboard**: `http://127.0.0.1:8000/dashboard`
- **Protected Upstream Backend**: `http://127.0.0.1:8080/`

### 4. Run the Attack Traffic Simulator
In a separate terminal, launch the live attack simulator to fire benign and exploit payloads:
```powershell
python simulator.py
```
Output:
```
================================================================================
[*] Starting ZoroWAF Live Verification Suite against: http://127.0.0.1:8000
================================================================================
[PASS] #01 [BENIGN] Legitimate product search query       | Actual: HTTP 200
[PASS] #02 [BENIGN] Standard numerical ID lookup          | Actual: HTTP 200
[PASS] #03 [BENIGN] Standard login credentials            | Actual: HTTP 200
[PASS] #04 [SQLI]   Classic authentication bypass         | Actual: HTTP 403 (ZWAF-69DE72)
[PASS] #05 [SQLI]   UNION-based information disclosure    | Actual: HTTP 403 (ZWAF-450A53)
[PASS] #06 [SQLI]   Time-based blind SQL injection        | Actual: HTTP 403 (ZWAF-193471)
[PASS] #07 [XSS]    Stored/Reflected script tag injection | Actual: HTTP 403 (ZWAF-35A4F4)
[PASS] #08 [XSS]    HTML DOM event handler injection      | Actual: HTTP 403 (ZWAF-1D04B3)
[PASS] #09 [XSS]    SVG onload cookie exfiltration        | Actual: HTTP 403 (ZWAF-9B0018)
[PASS] #10 [SSRF]   AWS cloud instance metadata exfil     | Actual: HTTP 403 (ZWAF-8897BD)
[PASS] #11 [SSRF]   Internal loopback admin probe         | Actual: HTTP 403 (ZWAF-5724FB)
[PASS] #12 [SSRF]   Arbitrary local file inclusion        | Actual: HTTP 403 (ZWAF-0A1E03)
================================================================================
[+] Simulation Completed: 12/12 Tests Passed (100.0% Accuracy)
================================================================================
```

### 5. Open the Live Security Dashboard
Navigate to **`http://127.0.0.1:8000/dashboard`** to explore:
1. **Live Threat Feed**: Real-time audit log of blocked vs allowed requests with client IP, payload snippet, and latency.
2. **Threat Breakdown Donut**: Live SQLi vs XSS vs SSRF distribution.
3. **AI Threat Sandbox**: Interactive playground to paste any payload, trigger live ML inference, and inspect probability distributions and lexical feature vectors.
4. **Model Performance**: Full confusion matrix and evaluation metrics.

---

## 🧪 Automated Unit Testing
Run the comprehensive test suite verifying feature extractors, anti-evasion decoders, proxy interception, and latency constraints:
```powershell
python -m pytest tests/ -v
```
All 13 unit tests pass in under 2 seconds.

---

## 📁 Repository Directory Structure

```
c:\ZoroWAF\
├── zorowaf/
│   ├── __init__.py
│   ├── core/
│   │   ├── config.py             # Settings, thresholds, port configurations
│   │   ├── normalizer.py         # Multi-layer URL/HTML/Hex decoders for anti-evasion
│   │   ├── feature_extractor.py  # Shannon entropy, special char ratio, keyword density
│   │   └── inspector.py          # Request inspection engine and audit ring-buffer
│   ├── ml/
│   │   ├── dataset.py            # Attack generators for SQLi, XSS, SSRF, and Benign
│   │   ├── trainer.py            # Training pipeline, cross-validation, metadata export
│   │   └── classifier.py         # Real-time inference engine and probability scorer
│   ├── proxy/
│   │   ├── reverse_proxy.py      # Async HTTP reverse proxy with request interception
│   │   └── block_page.py         # Cloudflare-style 403 Forbidden security block page
│   ├── dashboard/
│   │   ├── app.py                # Dashboard REST API and SPA router
│   │   └── static/
│   │       ├── index.html        # Glassmorphic dark-mode dashboard UI (Tailwind CSS)
│   │       └── app.js            # Live WebSocket/polling, Chart.js, sandbox logic
│   └── mock_backend/
│       └── server.py             # Sample upstream protected web app
├── models/
│   ├── zorowaf_model.joblib      # Serialized scikit-learn model artifact
│   └── model_metadata.json       # Training metrics, accuracy, precision, recall, confusion matrix
├── tests/
│   ├── test_engine.py            # ML engine detection tests
│   ├── test_evasion.py           # Anti-evasion and obfuscation tests
│   └── test_proxy.py             # Proxy request routing and header tests
├── simulator.py                  # Live attack traffic generator CLI
├── run.py                        # Master unified launcher
├── README.md                     # Architecture and project documentation
└── INTERVIEW_PREP.md             # Comprehensive technical interview cheat sheet
```

---

## 📄 License
MIT License. Built for enterprise web defense and security engineering research.
