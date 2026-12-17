<div align="center">

# 🛡️ ZoroWAF — AI-Powered Layer-7 Web Application Firewall

**A hybrid machine learning + deterministic Web Application Firewall engineered to detect, explain, and mitigate OWASP Top 10 web attacks—including SQLi, XSS, SSRF, OS Command Injection, and Path Traversal—in real time.**

[![Python 3.11](https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Async_Gateway-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-Dual--Layer_ML-F7931E?logo=scikit-learn&logoColor=white)](https://scikit-learn.org/)
[![Tests](https://img.shields.io/badge/Tests-117_Passed-22c55e?logo=pytest&logoColor=white)](#automated-test-suite)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

---

## 📌 Why ZoroWAF?

Traditional signature-based WAFs (e.g., static regex rule sets like ModSecurity CRS) struggle with three real-world production challenges:
1. **Evasion Fragility:** Attackers bypass static regexes with nested URL encoding (`%2527`), MySQL conditional comments (`/*!50000UNION*/`), Unicode escapes (`\u003c`), and decimal/hex SSRF IP notations (`2130706433`, `0x7f000001`).
2. **False Positives:** Naive keyword rules break legitimate traffic containing apostrophes (`O'Connor`), technical discussions (`"how to optimize SELECT queries"`), or math inequalities (`x < 10 and y > 5`).
3. **Latency Overhead:** Heavy deep-learning transformers (e.g., BERT/SecBERT) introduce 30–100 ms per packet, while complex regexes risk ReDoS backtracking spikes.

**ZoroWAF** solves this with a **defense-in-depth hybrid pipeline**: an anti-evasion normalizer, sliding-window rate limiter with auto-ban, deterministic virtual patching rules, and a dual-layer machine learning classifier (sublinear character n-grams + 24 statistical/lexical features) running inline inside an asynchronous HTTP reverse proxy.

---

## ✨ Key Capabilities

| Capability | Implementation |
| :--- | :--- |
| **6-Class ML Threat Taxonomy** | Classifies `BENIGN`, `SQLI`, `XSS`, `SSRF`, `CMDI` (OS Command Injection), and `PATH_TRAVERSAL` (LFI) with calibrated posterior probabilities. |
| **Anti-Evasion Normalizer** | Multi-pass recursive URL & IIS `%uXXXX` decoding, HTML entity unescaping (named, decimal, hex), `\x`/`\u` escapes, MySQL conditional comment exposure (`/*!50000...*/`), Base64 fragment decoding, and decimal/hex SSRF IP canonicalization. |
| **Dual-Layer Feature Pipeline** | Fuses **character n-gram TF-IDF** (`char_wb`, 2–4 grams, sublinear TF) with **24 domain-engineered lexical/entropy features** (Shannon entropy, symbol density, keyword hits, shell metacharacters, traversal markers, tautology/script/IP heuristics). |
| **Hybrid Rule & Virtual Patching** | CIDR-aware IP allowlist/blocklist + zero-day regex virtual patches (e.g., Log4Shell `CVE-2021-44228` JNDI injection, `/.env`, `/.git/config` exposure). |
| **Rate Limiting & Auto-Ban** | Thread-safe sliding-window per-IP rate limiter (`429 Too Many Requests` + `Retry-After`) with strike-based automatic IP banning for repeat attackers. |
| **Async Layer-7 Reverse Proxy** | Decomposes URI paths, query parameters, high-risk headers (`User-Agent`, `Referer`, `Cookie`, `X-Forwarded-For`, `X-Original-URL`), and JSON/form bodies. Returns XSS-escaped `403 Forbidden` HTML or JSON responses with cryptographic Incident IDs. |
| **Persistent SQLite Audit & Export** | Persists intercepted events and feature vectors to SQLite (`data/zorowaf_audit.db`) with instant CSV/JSON forensic export (`/api/waf/export`). |
| **Real-Time SOC Dashboard** | Dark-mode Tailwind + Chart.js interface (`/dashboard`) featuring live KPIs, 6-class threat distribution, live block-threshold slider, `BLOCK`/`MONITOR` toggle, incident inspector modal, and an **AI Threat Sandbox** for explainable payload testing. |

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    Client["Client / Attacker HTTP Traffic"] --> Gateway["ZoroWAF Async Reverse Proxy (:8000)"]
    Gateway --> IPPolicy{"1. IP Policy & Auto-Ban"}
    IPPolicy -- "Blocklist / Banned" --> Deny403["HTTP 403 / 429 + Incident ID"]
    IPPolicy -- "Allowlist" --> Upstream["Protected Upstream Backend (:8080)"]
    IPPolicy -- "Continue" --> RateLimit{"2. Sliding-Window Rate Limiter"}
    RateLimit -- "Quota Exceeded" --> Deny429["HTTP 429 Too Many Requests"]
    RateLimit -- "Within Quota" --> Decomp["3. HTTP Decomposition (Path, Query, Headers, JSON/Form Body)"]
    Decomp --> Normalizer["4. Anti-Evasion Normalizer (URL/HTML/Hex/Comments/Base64/IP)"]
    Normalizer --> VirtualPatch{"5. Hybrid Virtual Patch Rules (Log4Shell, .env, .git)"}
    VirtualPatch -- "Matched" --> Deny403
    VirtualPatch -- "No Match" --> ML["6. Dual-Layer ML Engine (Char TF-IDF + 24 Lexical Features)"]
    ML -- "Threat Score >= Threshold (BLOCK Mode)" --> Strike["Record Strike + SQLite Audit Log"] --> Deny403
    ML -- "Threat Score < Threshold or MONITOR Mode" --> Audit["Log Clean/Shadow Event"] --> Upstream
```

---

## 🧠 Machine Learning Pipeline & Benchmarks

### Dual-Layer Feature Engineering
1. **Sublinear Character n-gram TF-IDF (`char_wb`, `ngram_range=(2, 4)`):** Captures sub-word syntactic patterns across word boundaries (`uni`, `sel`, `scr`, `ipt`, `169`, `254`, `../`) resilient to casing and partial obfuscation.
2. **24 Statistical & Lexical Features (`LexicalFeatureExtractor`):**
   - **Information Theory:** Shannon entropy ($H(X) = -\sum p_i \log_2 p_i$) to spot high-randomness obfuscated/encoded strings.
   - **Distributional Ratios:** Special character density, digit ratio, uppercase ratio, max consecutive symbols, quote/angle-bracket counts, parenthesis/brace imbalance.
   - **Domain Indicators:** SQL, XSS, SSRF, CMDI, and Path Traversal keyword densities plus structural flags (`has_script_tag`, `has_sql_tautology`, `has_ip_pattern`, `has_special_protocol`, `has_shell_metachar`, `has_traversal_pattern`).

### Multi-Model Benchmark Results (3,600 Samples, 6 Classes, 80/20 Stratified Split)

Trained and evaluated via `python -m zorowaf.ml.trainer`:

| Candidate Classifier | Holdout Accuracy | Weighted F1 | Batch Inference Latency | Train Time |
| :--- | :---: | :---: | :---: | :---: |
| **LogisticRegression (Active)** | **100.00%** | **1.0000** | **0.161 ms / req** | 0.90 s |
| CalibratedLinearSVC | 100.00% | 1.0000 | 0.156 ms / req | 1.45 s |
| RandomForest (120 trees) | 100.00% | 1.0000 | 0.268 ms / req | 0.85 s |

- **5-Fold Stratified Cross-Validation Weighted F1:** `1.0000 ± 0.0000`
- **Adversarial Evasion Suite:** `12/12 (100.0%)` across double-URL encoding, MySQL conditional comments, HTML entities, `\uXXXX` escapes, Base64 data URIs, and decimal/hex SSRF IPs.

### Single-Request Runtime Latency Benchmark (`python benchmark.py`, 1,000 Sequential Requests)

| Pipeline Stage | Throughput | Mean | p50 | p95 | p99 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **ML Inference Micro-Benchmark** (Normalizer + 24 Features + Classifier) | 403 payloads/s | 2.48 ms | 2.37 ms | 3.59 ms | 4.61 ms |
| **Full `RequestInspector` Pipeline** (Rate Limit + Rules + Decomposition + ML) | 224 req/s | 4.46 ms | 4.13 ms | 6.54 ms | 8.23 ms |

---

## 🚀 Quickstart

### 1. Local Setup
```bash
git clone https://github.com/ninadgowdru/ZoroWAF.git
cd ZoroWAF

python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate

pip install -r requirements.txt
```

### 2. Launch ZoroWAF (Gateway + Protected Backend + SOC Dashboard)
```bash
python run.py
```
- **Protected Reverse Proxy Gateway:** `http://127.0.0.1:8000/`
- **Real-Time SOC Dashboard UI:** `http://127.0.0.1:8000/dashboard`
- **Mock Protected Target App:** `http://127.0.0.1:8080/`

### 3. Run with Docker
```bash
docker build -t zorowaf .
docker run -p 8000:8000 -p 8080:8080 zorowaf
```

---

## 🧪 Automated Test Suite & Attack Simulation

### 1. Unit & Integration Tests (**117 Tests Passing**)
```bash
pytest tests/ --ignore=tests/verify_live.py -v
```
Test coverage breakdown:
- `tests/test_engine.py`: Parametrized SQLi, XSS, SSRF, CMDI, Path Traversal, hard-negative benign inputs, inference latency, and config module toggles.
- `tests/test_normalizer.py`: 17+ encoding bypass cases (double/triple URL, IIS `%u`, HTML decimal/hex, `\x`/`\u`, MySQL comments, Base64, decimal/hex IPs).
- `tests/test_features.py`: Shannon entropy, 24-dim feature vector shape/dtype, and attack marker assertions.
- `tests/test_evasion.py`: End-to-end adversarial obfuscated payloads against the trained classifier.
- `tests/test_rate_limiter_and_rules.py`: Sliding-window rate limiting, auto-ban strikes, CIDR IP rules, Log4Shell/sensitive-file virtual patches, and SQLite persistence/CSV export.
- `tests/test_proxy.py`: FastAPI `TestClient` integration tests for 403 HTML/JSON responses, XSS-escaped block page, Monitor mode shadow pass-through, live threshold API, and CSV export.

### 2. Live Attack Traffic Simulator (Run while `run.py` is active)
```bash
python simulator.py
```
Fires 18 live HTTP requests across Benign traffic, SQLi, XSS, SSRF, CMDI, Path Traversal, MySQL comment evasion, and Log4Shell header injection against `http://127.0.0.1:8000`.

### 3. Re-train & Benchmark ML Models
```bash
python -m zorowaf.ml.trainer
python benchmark.py
```

---

## 🔌 Control Plane REST API

| Endpoint | Method | Description |
| :--- | :---: | :--- |
| `/dashboard` | `GET` | Serves the real-time Security Operations Center (SOC) UI. |
| `/api/waf/metrics` | `GET` | Live request counters, attack breakdown, banned IPs, and recent audit events. |
| `/api/waf/analyze` | `POST` | Analyzes any payload string and returns class probabilities, normalized form, and 24 lexical features. |
| `/api/waf/model_info` | `GET` | Returns trained model metadata, 5-fold CV score, benchmark comparison, and confusion matrix. |
| `/api/waf/set_mode` | `POST` | Switches between `block` (active 403 mitigation) and `monitor` (shadow logging). |
| `/api/waf/set_threshold` | `POST` | Dynamically adjusts ML block threshold (`0.30` – `0.99`). |
| `/api/waf/rules` | `GET` / `POST` | Lists or registers runtime regex virtual-patching rules. |
| `/api/waf/ip_block` / `ip_unblock` | `POST` | Adds/removes IPs or CIDRs from the blocklist and clears auto-bans. |
| `/api/waf/export?format=csv` | `GET` | Downloads persisted SQLite forensic audit logs as CSV or JSON. |
| `/api/waf/simulate` | `POST` | Fires a multi-vector attack burst for instant dashboard demonstration. |

---

## 📁 Project Structure

```text
ZoroWAF/
├── Dockerfile                    # Containerized deployment image
├── run.py                        # Unified launcher (Proxy :8000 + Mock Backend :8080)
├── simulator.py                  # 18-vector live attack verification CLI
├── benchmark.py                  # Throughput & p50/p95/p99 latency benchmark tool
├── requirements.txt
├── models/
│   ├── zorowaf_model.joblib      # Serialized dual-layer scikit-learn pipeline
│   └── model_metadata.json       # Multi-model benchmarks, 5-fold CV & confusion matrix
├── tests/
│   ├── test_engine.py            # 6-class detection & hard-negative benign tests
│   ├── test_normalizer.py        # Anti-evasion normalization tests
│   ├── test_features.py          # 24-dim statistical & lexical feature tests
│   ├── test_evasion.py           # Adversarial obfuscation bypass tests
│   ├── test_rate_limiter_and_rules.py  # Rate limiter, auto-ban, CIDR, virtual patches, SQLite
│   ├── test_proxy.py             # End-to-end FastAPI gateway & REST API tests
│   └── verify_live.py            # Live running server smoke verification
└── zorowaf/
    ├── core/
    │   ├── config.py             # Centralized proxy, ML, rate-limit, and module settings
    │   ├── normalizer.py         # Multi-pass anti-evasion decoder & IP canonicalizer
    │   ├── feature_extractor.py  # Shannon entropy & 24 lexical/statistical features
    │   ├── rate_limiter.py       # Sliding-window rate limiter & strike auto-ban engine
    │   ├── rules.py              # Hybrid IP/CIDR policy & virtual patching rules
    │   ├── storage.py            # Persistent SQLite security audit store & CSV exporter
    │   └── inspector.py          # Unified Layer-7 request inspection orchestrator
    ├── ml/
    │   ├── dataset.py            # 6-class dataset generator with hard negatives
    │   ├── trainer.py            # Multi-model benchmarking, 5-fold CV & export pipeline
    │   └── classifier.py         # Real-time calibrated inference & fast-path engine
    ├── proxy/
    │   ├── reverse_proxy.py      # Async HTTP reverse proxy with 403/429 mitigation
    │   └── block_page.py         # XSS-safe enterprise 403 Forbidden block page
    ├── dashboard/
    │   ├── app.py                # Control plane REST API & SPA router
    │   └── static/               # Tailwind + Chart.js SOC UI (`index.html`, `app.js`)
    └── mock_backend/
        └── server.py             # Demo upstream web application (:8080)
```

---

## 📄 License
This project is licensed under the MIT License.
