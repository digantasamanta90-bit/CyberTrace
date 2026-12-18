# CyberTrace: Interactive Digital Footprint Explorer

CyberTrace is a **100% passive Attack Surface Management (ASM) and OSINT relationship visualization platform** for authorized domain investigation. Instead of dumping disconnected terminal JSON from reconnaissance tools, CyberTrace correlates public DNS records, subdomains, IP/ASN hosting clusters, SSL/TLS certificates, RDAP/WHOIS registration metadata, and HTTP technology fingerprints into an interactive **D3.js force-directed graph** backed by an explainable **0–100 Exposure Score**.

---

## Overview & Motivation

Conventional security demos either wrap a single third-party API in a static table or run intrusive port scans / exploitation payloads that cross ethical boundaries and trigger campus firewalls. CyberTrace stays strictly passive and non-intrusive:

- Queries only **public registries** (public DNS `1.1.1.1` / `8.8.8.8`, RDAP/WHOIS, Certificate Transparency logs via `crt.sh`, Team Cymru DNS-to-ASN) plus a **port-443 TLS handshake** and a **single passive HTTP GET** for headers and HTML fingerprints.
- Surfaces structural attack-surface stories visually—for example, a forgotten `staging.domain` pointing to a non-CDN origin IP with an expired self-signed certificate and disclosed `nginx/1.18.0` server header.

---

## Architecture

```mermaid
flowchart LR
    UI["React + Vite + D3.js\n(Frontend :5173)"] -->|"POST /api/scans\nGET /api/scans/:id/stream (SSE)\nGET /api/fixtures"| GW["Node.js + Express Gateway\n(Validation · Rate Limit · SQLite Cache · SSE :4000)"]
    GW -->|"POST /internal/recon/stream\n(NDJSON over 127.0.0.1)"| PY["Python + FastAPI Recon Engine\n(Async 3-Wave OSINT · SSRF Guard · Graph & Risk :8000)"]
    PY -->|"Wave 1: Root Discovery"| W1["DNS · RDAP/WHOIS · crt.sh / HackerTarget"]
    PY -->|"Wave 2: Infrastructure"| W2["Subdomain DNS · Team Cymru ASN / RDAP IP"]
    PY -->|"Wave 3: Inspection & Scoring"| W3["TLS Certs · Tech Rules · Graph Builder · Risk Scorer"]
```

---

## Key Features

- **Interactive D3.js Force-Directed Graph**: 7 distinct entity types (`domain`, `subdomain`, `ip`, `hosting`, `ssl_cert`, `technology`, `registrar`) with custom shapes, risk rings, zoom/pan, drag-to-pin, double-click-to-unpin, 1-hop hover spotlight, and smooth camera zoom from findings.
- **3-Wave Asynchronous SSE Pipeline**: Executes 6 passive collectors concurrently across 3 waves (`asyncio.gather`) and streams live `progress`, `stage_complete`, and `complete` events through Node.js SSE to React.
- **Explainable 0–100 Exposure Risk Scorer**:

| Rule ID | Trigger Condition | Max Pts | Severity |
| --- | --- | --- | --- |
| `DANGLING_CNAME_RISK` | Subdomain CNAME points to cloud/PaaS host and fails to resolve or returns HTTP 404 | +25 | Critical |
| `EXPOSED_SENSITIVE_SUBDOMAIN` | Live subdomain contains `dev`, `staging`, `test`, `admin`, `jenkins`, `vpn`, `internal`, `db`, etc. | +25 | High |
| `CERT_EXPIRED_OR_INVALID` | TLS certificate is expired, self-signed, untrusted, or expires within 14 days | +20 | High |
| `ORIGIN_IP_EXPOSED` | Root domain sits behind a CDN while a live subdomain resolves to a non-CDN origin IP | +15 | High |
| `MISSING_EMAIL_SECURITY` | Root domain lacks SPF (`v=spf1`) and/or DMARC (`v=DMARC1`) TXT records | +10 | Medium |
| `SERVER_VERSION_DISCLOSURE` | `Server` or `X-Powered-By` header exposes exact software version (e.g. `nginx/1.18.0`) | +10 | Medium |
| `MISSING_SECURITY_HEADERS` | Root domain omits `Strict-Transport-Security` (HSTS) or `Content-Security-Policy` (CSP) | +10 | Low |

- **Rich Node Inspector Drawer**: Entity-aware metadata views (collapsible DNS records, TLS expiry badges & SANs, ASN/CDN attribution, CNAME highlights), node-specific findings with remediation, 1-hop neighbor jump chips, and raw JSON toggle.
- **Layer Filters, Search-to-Focus & Export**: Toggle entity layers, isolate `Flagged Paths`, jump to any node via search, and export either the full JSON report or a 2x HiDPI PNG graph snapshot.
- **Offline Demo Mode**: Pre-captured showcase fixtures (`leaky_staging_org`, `university_portal`, `saas_cloud_app`) work reliably even with zero internet access or when the Python worker is offline.

---

## Security & Ethical Guardrails

- **Authorization Attestation Gate**: The scan trigger remains disabled until the user explicitly confirms ownership or authorization to inspect the target domain.
- **Strict Passive Scope**: Zero port scanning, directory brute-forcing, DNS wordlists, or active payloads.
- **SSRF Protection (`recon-python/app/security.py`)**: Resolves hostnames beforehand and blocks all private (`RFC 1918`), loopback (`127.0.0.1`, `::1`), link-local / cloud metadata (`169.254.169.254`), multicast, reserved, and IPv4-mapped private IPv6 addresses before opening any socket or following HTTP redirects (`follow_redirects=False` with per-hop IP verification).
- **Rate Limiting & 24h SQLite Caching**: Node.js enforces per-IP limits (`15` live scans/hour by default) and caches completed scans in SQLite (`node:sqlite`) for 24 hours.

---

## Project Structure

```text
CyberTrace/
├── .env.example
├── .gitignore
├── README.md
├── start-dev.ps1                      # Windows PowerShell 3-service dev launcher
├── fixtures/
│   ├── leaky_staging_org.json         # High Exposure demo dataset (meridian-labs.example)
│   ├── university_portal.json         # Moderate Exposure demo dataset (northgate-univ.example)
│   ├── saas_cloud_app.json            # Low Exposure hardened reference (cloudpulse-app.example)
│   └── sample_contract.json           # Minimal schema verification fixture
├── frontend/                          # Vite + React + D3.js UI
│   ├── .env.example
│   ├── package.json
│   └── src/
│       ├── api/scanClient.js
│       ├── utils/
│       │   ├── exportUtils.js
│       │   └── graphStyle.js
│       └── components/
│           ├── AuthGateModal.jsx
│           ├── ErrorBoundary.jsx
│           ├── ExposureSidebar.jsx
│           ├── FootprintGraph.jsx
│           ├── GraphFilterBar.jsx
│           ├── GraphLegend.jsx
│           ├── GraphStagePlaceholder.jsx
│           ├── GraphToolbar.jsx
│           ├── InspectorDrawer.jsx
│           ├── ScanControlBar.jsx
│           ├── ScanProgressTracker.jsx
│           └── TopBar.jsx
├── gateway-node/                      # Node.js + Express API Gateway
│   ├── package.json
│   ├── src/
│   │   ├── config.js
│   │   ├── server.js
│   │   ├── db/cache.js
│   │   ├── middleware/
│   │   │   ├── rateLimiter.js
│   │   │   └── validateDomain.js
│   │   ├── routes/
│   │   │   ├── fixtures.js
│   │   │   └── scans.js
│   │   └── services/scanManager.js
│   └── tests/gateway.test.js
└── recon-python/                      # Python + FastAPI OSINT Recon Worker
    ├── requirements.txt
    ├── app/
    │   ├── main.py
    │   ├── schemas.py
    │   ├── security.py
    │   ├── collectors/                # dns, rdap, tls, subdomain, ip_asn, tech + runners
    │   ├── fingerprints/rules.json
    │   └── engine/                    # graph_builder, risk_scorer, pipeline
    └── tests/                         # test_ssrf, test_schemas, test_core/deep, test_graph, test_fixtures
```

---

## Setup & Running Locally

### Prerequisites
- **Python 3.11+** (tested with Python 3.14)
- **Node.js 22.13+ or 24+** (uses built-in `node:sqlite`)

### 1. First-Time Dependency Setup (Windows PowerShell)

```powershell
# 1. Python Recon Engine
cd recon-python
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
cd ..

# 2. Node.js API Gateway
cd gateway-node
npm install
cd ..

# 3. React Frontend
cd frontend
npm install
cd ..
```

### 2. Quick Launch (Windows)

From the repository root:

```powershell
.\start-dev.ps1
```

Open **http://localhost:5173** in your browser.

### 3. Manual Launch (macOS / Linux / Individual Terminals)

```bash
# Terminal 1: Python Recon Engine (127.0.0.1:8000)
cd recon-python
.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000

# Terminal 2: Node.js API Gateway (:4000)
cd gateway-node
npm run dev

# Terminal 3: React Frontend (:5173)
cd frontend
npm run dev
```

---

## Running Tests & Verification

```powershell
# Python unit, SSRF, schema, collector, graph/risk & fixture integrity tests
cd recon-python
.\.venv\Scripts\python.exe -m pytest -v

# Node.js gateway, SQLite cache, SSE bridge & fixture route tests
cd ..\gateway-node
npm test

# Frontend production bundle verification
cd ..\frontend
npm run build
```

---

## 3-Minute Viva Demo Walkthrough

1. **Load High-Risk Demo (`leaky_staging_org`)**: On the landing screen, click **Leaky Staging Org** (`meridian-labs.example`, Score **90/100**). The D3 graph renders immediately offline with zero network delay.
2. **Walk an Attack Path**: In the **Exposure** sidebar, click the critical **Potential Dangling Cloud CNAME** finding (`legacy-docs.meridian-labs.example`) to animate the camera zoom, then inspect the **Direct Origin IP Exposed** (`192.0.2.88`) and **Expired Self-Signed Cert** (`staging.meridian-labs.example`) using 1-hop neighbor jump chips in the **Inspector** tab.
3. **Filter & Contrast**: Toggle **Flagged Paths** and entity layer pills (`Certs`, `Tech`), then switch via the top **Demo** dropdown to **Saas Cloud App** (`cloudpulse-app.example`, Score **0/100**) to contrast a hardened footprint.
4. **Run One Live Scan (`example.com`)**: Type `example.com`, click **Trace Footprint**, check the Authorization Attestation box, and watch the live 3-wave SSE stepper populate the graph in real time. Export a PNG snapshot or JSON report from the filter bar.
