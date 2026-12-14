# VulnSentinel

**Intelligent Vulnerability Assessment & Security Automation Platform**  
*Discover. Validate. Secure.*  
`WEB • API • MOBILE • THICK CLIENT`

VulnSentinel is an independent modular-monolith security assessment platform built with **FastAPI**, **PostgreSQL**, **Celery + Redis**, **React + TypeScript + Tailwind CSS**, and a unified **`vulnsentinel` Typer CLI**. Both the web dashboard and CLI share the exact same backend orchestrator, database, scope enforcement, evidence repository, and CERT-In-style reporting engine—reporting real tool readiness and live assessment telemetry without fabricated data.

---

## Key Capabilities

| Domain | Implemented Features & Tooling |
|---|---|
| **Web Security** | Quick / Standard / Deep profiles, baseline vs. probe response comparison, JS endpoint extraction, adapters for OWASP ZAP, Nuclei, Nmap, Katana, ffuf, Wapiti, Semgrep, Dalfox, Arjun, testssl.sh, Gitleaks, Trivy, and optional Burp Suite REST API |
| **API Security** | OpenAPI 3.x, Swagger 2.0, Postman v2.1, GraphQL & JSON collection parsing, dedicated BOLA/IDOR & BFLA multi-account comparison engine, cryptographic JWT signature/expiry/issuer validation, Schemathesis, OFFAT, RESTler, and InQL adapters |
| **Mobile Security** | Built-in Android (`AndroidManifest.xml`, permissions, components, WebView/crypto) & iOS (`Info.plist`, ATS, URL schemes, Keychain/crypto) static analyzers, plus MobSF, JADX, APKLeaks, Frida & Objection adapters clearly separating `static_analysis` from `dynamic_runtime` |
| **Thick Client** | Built-in PE (ASLR, DEP/NX, CFG, Authenticode), ELF (PIE), Electron (`nodeIntegration`, `contextIsolation`), and config secret analyzers, plus Winchecksec, YARA, capa, FLOSS, Ghidra, and isolated Procmon adapters |
| **Intelligence Engine** | Common finding schema, SHA-256 fingerprint deduplication, multi-scanner corroboration, CVSS v3.1 calculator & v4.0 validator, CWE-to-OWASP mapping, CVE-gated EPSS lookup, and Vulnerability Deep-Dive triage |
| **CERT-In-Style Reporting** | Editable **DOCX**, matching **PDF**, **JSON**, and **CSV** reports across 6 templates with custom client/org branding, document control, scope, evidence/screenshots, and retest tracking |
| **Security Controls** | RBAC (`admin`, `lead_assessor`, `assessor`, `reviewer`, `viewer`), fail-closed `ScopePolicy` (`include`/`exclude` rules + private IP guard), explicit authorization gate for high-impact/deep scans, and immutable audit logs |

---

## Screenshots & Live Walkthrough

### 1. Authentication & Role-Based Sign-In
Sign in at `http://localhost:5173` using your RBAC account (bootstrap admin credentials are configured in `.env`).

![VulnSentinel Sign-In Screen](documentation/screenshots/01_login.png)

### 2. Operations Dashboard & Live Infrastructure Health
Displays live PostgreSQL assessment/finding counts, severity distribution, domain breakdown, remediation progress, scanner failures, and real-time Database / Redis / Docker health.

![VulnSentinel Operations Dashboard](documentation/screenshots/02_dashboard.png)

### 3. Scanner Readiness & Tool Probing
Probes all 25 registered external scanner binaries and Docker images in real time, explicitly reporting `ready`, `missing`, or `docker_unavailable` without simulating unavailable scanners.

![VulnSentinel Scanner Management](documentation/screenshots/03_scanners.png)

### 4. CERT-In-Style Reporting Center
Generate editable DOCX, PDF, JSON, and CSV deliverables from persisted assessment findings and evidence artifacts.

![VulnSentinel Reporting Center](documentation/screenshots/04_reporting.png)

### 5. OpenAPI / Swagger API Documentation
Explore and test all 10 REST API endpoint groups directly at `http://localhost:8000/docs`.

![VulnSentinel Swagger UI](documentation/screenshots/05_swagger_api.png)

---

## Architecture Overview

```mermaid
flowchart LR
    GUI["React + TS Dashboard (:5173)"] --> API["FastAPI Modular Monolith (:8000)"]
    CLI["vulnsentinel Typer CLI"] --> API
    CLI -. "Shared Orchestrator" .-> CORE["ScopeGuard & AuthGuard"]
    API --> CORE
    CORE --> REDIS[("Redis Broker (:6379)")]
    REDIS --> WORKER["Celery Workers"]
    CORE --> PG[("PostgreSQL (:5432)")]
    WORKER --> SCANNERS["Web / API / Mobile / Thick Client Engines"]
    SCANNERS --> INTEL["Vulnerability Intelligence & Evidence Store"]
    INTEL --> PG
    INTEL --> REPORT["DOCX / PDF / JSON / CSV Reporting"]
```

---

## Step-by-Step Setup Guide

### Option A — Docker Compose (Recommended)

**Prerequisites:** [Docker Desktop](https://www.docker.com/products/docker-desktop/) running on Windows, macOS, or Linux.

1. **Clone the repository:**
   ```powershell
   git clone https://github.com/tirumaniranjith-web/VulnSentinel.git
   cd VulnSentinel
   ```

2. **Create your environment file:**
   ```powershell
   Copy-Item .env.example .env
   ```
   > **Important:** Open `.env` and update `SECRET_KEY` and `DEFAULT_ADMIN_PASSWORD` before running non-local or shared deployments.

3. **Build and start all services (`postgres`, `redis`, `backend`, `celery_worker`, `frontend`):**
   ```powershell
   docker-compose -f deployment\docker-compose.yml up --build -d
   ```

4. **Verify all containers and run the automated test suite:**
   ```powershell
   docker-compose -f deployment\docker-compose.yml ps
   docker-compose -f deployment\docker-compose.yml exec backend pytest -v
   ```

5. **Open VulnSentinel:**
   - **Web Dashboard:** `http://localhost:5173`
   - **Default Bootstrap Login:** Username `admin` | Password `ChangeMeNow!123` (from `.env.example`)
   - **Swagger API Docs:** `http://localhost:8000/docs`
   - **System Health JSON:** `http://localhost:8000/api/v1/system/health`

---

### Option B — Native Windows Setup (Without Containerized App)

**Prerequisites:** Python 3.11+, Node.js 20+, PostgreSQL 16, and Redis 7.

1. **Install Python & Node.js (if not already installed):**
   ```powershell
   winget install Python.Python.3.12
   winget install OpenJS.NodeJS.LTS
   ```

2. **Run the Windows bootstrap script in a new PowerShell window:**
   ```powershell
   cd VulnSentinel
   .\deployment\windows\setup.ps1
   ```

3. **Initialize the database, verify health, and start the backend + frontend:**
   ```powershell
   .\.venv\Scripts\pytest.exe -v
   .\.venv\Scripts\vulnsentinel.exe db init
   .\.venv\Scripts\vulnsentinel.exe system health
   .\.venv\Scripts\vulnsentinel.exe tools check
   .\.venv\Scripts\uvicorn.exe core.app:app --reload --host 0.0.0.0 --port 8000
   ```
   In a second terminal:
   ```powershell
   cd frontend
   npm run dev
   ```

---

## First-Time Usage Walkthrough

1. **Sign In:** Open `http://localhost:5173` and log in with `admin` / `ChangeMeNow!123`.
2. **Create a Project:** Go to **Projects & Scope**, enter a **Project Name** and **Client Name**, and click **Create Project**.
3. **Configure Scope Rules (Mandatory):** Under **Scope Enforcement Rules**, add at least one `include` rule (for example, `domain = app.example.com`). Assessments fail closed with `403 scope_violation` unless the target matches an active `include` rule and no `exclude` rule.
4. **Register a Target:** Under **Registered Targets**, select `web`, `api`, `android`, `ios`, or `thick_client` and enter the target URL or artifact path.
5. **Run an Assessment:** Open the matching assessment page (**Web Security**, **API Security**, etc.), select the project, target, and scan profile (`quick`, `standard`, or `deep`), and click **Start Assessment**. *(High-impact / `deep` profiles require `admin` or `lead_assessor` role plus an explicit RoE reference.)*
6. **Review Findings & Evidence:** Open **Vulnerability Intel** to click any finding for its Deep-Dive view (CVSS v3.1, CWE/OWASP, remediation, evidence download, status updates, and retest tracking).
7. **Export Reports:** Go to **Reporting Center**, select a template (`Consolidated`, `Web`, `API`, `Android`, `iOS`, or `Thick Client`) and format (`PDF`, `DOCX`, `JSON`, or `CSV`), and click **Generate CERT-In-Style Report**.

---

## Unified CLI Reference (`vulnsentinel`)

Run commands directly in your virtualenv or via Docker (`docker-compose -f deployment\docker-compose.yml exec backend vulnsentinel ...`):

```powershell
vulnsentinel system health
vulnsentinel tools check
vulnsentinel db init

vulnsentinel project create --name "Acme Portal VAPT" --client "Acme Corp"
vulnsentinel project list
vulnsentinel scope add --project-id <PROJECT_UUID> --rule-type include --pattern-type domain --pattern "portal.acme.example"
vulnsentinel target add --project-id <PROJECT_UUID> --name "Acme Portal" --asset-type web --identifier "https://portal.acme.example"

vulnsentinel web scan --project-id <PROJECT_UUID> --target-id <TARGET_UUID> --profile standard
vulnsentinel api scan --project-id <PROJECT_UUID> --target-id <TARGET_UUID> --profile standard
vulnsentinel mobile scan --project-id <PROJECT_UUID> --target-id <TARGET_UUID> --platform android
vulnsentinel thickclient scan --project-id <PROJECT_UUID> --target-id <TARGET_UUID>
vulnsentinel scan-all --project-id <PROJECT_UUID>

vulnsentinel findings list --project-id <PROJECT_UUID>
vulnsentinel report generate --project-id <PROJECT_UUID> --format pdf --client "Acme Corp"
```

---

## Documentation Index

- [Complete User Manual](documentation/USER_MANUAL.md)
- [System Architecture & Folder Structure](documentation/ARCHITECTURE.md)
- [PostgreSQL Database Schema](documentation/DATABASE_SCHEMA.md)
- [Scanner Integration Interfaces](documentation/SCANNER_INTERFACES.md)
- [GUI & CLI Architecture](documentation/GUI_AND_CLI_ARCHITECTURE.md)
- [Security Controls & RBAC](documentation/SECURITY_CONTROLS.md)
- [Scanner Installation Guide](documentation/SCANNER_INSTALL_GUIDE.md)
- [Dependencies & External Tools](documentation/DEPENDENCIES_AND_TOOLS.md)
- [Troubleshooting & Known Limitations](documentation/TROUBLESHOOTING.md)
- [Phased Implementation Roadmap](documentation/ROADMAP.md)
