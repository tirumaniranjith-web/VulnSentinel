# VulnSentinel — Complete User Guide

This guide walks through installing VulnSentinel, navigating the web interface, configuring scope and RBAC, running assessments via GUI or CLI, triaging findings, and generating CERT-In-style VAPT reports.

---

## 1. Installation & Startup

### Docker Compose (All Services)
```powershell
git clone https://github.com/tirumaniranjith-web/VulnSentinel.git
cd VulnSentinel
Copy-Item .env.example .env
docker-compose -f deployment\docker-compose.yml up --build -d
```

Verify that all containers are running and all tests pass:
```powershell
docker-compose -f deployment\docker-compose.yml ps
docker-compose -f deployment\docker-compose.yml exec backend pytest -v
```

---

## 2. Signing In & Role-Based Access Control (RBAC)

1. Open `http://localhost:5173` in your browser.
2. Sign in with the bootstrap administrator configured in `.env`:
   - **Username:** `admin`
   - **Password:** `ChangeMeNow!123`

![Sign-In Screen](screenshots/01_login.png)

3. Go to **System Settings** in the left navigation bar to create separate team accounts with least-privilege roles:
   - `admin`: Full platform, scanner, user, and authorization control.
   - `lead_assessor`: Manages projects/scope, runs scans, and authorizes `deep` / high-impact scans.
   - `assessor`: Adds targets, runs `quick` / `standard` scans, triages findings, generates reports.
   - `reviewer`: Confirms/marks false positives, records retests, generates reports.
   - `viewer`: Read-only access to projects, findings, and report downloads.

---

## 3. Operations Dashboard & Scanner Readiness

After signing in, the **Dashboard** shows real-time operational metrics read directly from PostgreSQL along with live Database, Redis, and Docker Engine health checks.

![Operations Dashboard](screenshots/02_dashboard.png)

Open **Scanner Management** to inspect every external scanner adapter (`OWASP ZAP`, `Nuclei`, `Semgrep`, `Dalfox`, `Arjun`, `Schemathesis`, `RESTler`, `MobSF`, `Frida`, `Ghidra`, `capa`, `FLOSS`, etc.). Click **Probe & Sync Scanner Inventory** to persist an updated availability snapshot in PostgreSQL.

![Scanner Management](screenshots/03_scanners.png)

> See [SCANNER_INSTALL_GUIDE.md](SCANNER_INSTALL_GUIDE.md) for instructions on installing individual scanner binaries or pulling scanner Docker images. Built-in static analyzers (Android `AndroidManifest.xml`, iOS `Info.plist`, Thick Client PE/ELF/Electron, JWT signature/claim verification, and BOLA/BFLA comparison) operate out of the box without external binaries.

---

## 4. Running an Assessment (Step-by-Step)

### Step A: Create Project, Scope Rules & Target
1. Open **Projects & Scope**.
2. Enter a **Project Name** and **Client Name** and click **Create Project**.
3. Under **Registered Targets**, choose the asset type (`web`, `api`, `android`, `ios`, or `thick_client`) and enter the target URL or local artifact path.
4. Under **Scope Enforcement Rules**, add at least one `include` rule (`domain`, `url_prefix`, `cidr`, `package_id`, or `file_hash`). Any `exclude` rule overrides includes, and private/loopback targets are blocked unless `ALLOW_PRIVATE_NETWORK_TARGETS=true` is explicitly set in `.env`.

### Step B: Launch Assessment
1. Select the matching assessment page from the sidebar (**Web Security**, **API Security**, **Android Security**, **iOS Security**, or **Thick Client**).
2. Choose your project, target, and profile (`quick`, `standard`, or `deep`).
3. If selecting `deep` or high-impact fuzzing, check **High-impact / active fuzzing explicitly authorized** and provide an engagement authorization reference (e.g., `ROE-2026-01`).
4. Click **Start Assessment**.

---

## 5. Vulnerability Intelligence, Evidence & Reporting

1. Open **Vulnerability Intel** to review deduplicated, correlated findings with CVSS v3.1 scores, CWE/OWASP mappings, and confidence scores.
2. Click any finding row to open **Vulnerability Deep-Dive**, inspect reproduction steps, download attached evidence artifacts (or review them under **Evidence Repository**), update validation status (`confirmed`, `likely`, `potential`, `false_positive`, `needs_manual_review`), post comments, and record verification retests.
3. Open **Reporting Center** to generate editable **DOCX**, **PDF**, **JSON**, or **CSV** reports configured with your client name, organization, assessment dates, version, preparer/reviewer, confidentiality classification, and optional logo.

![Reporting Center](screenshots/04_reporting.png)

---

## 6. Interactive REST API (Swagger / OpenAPI)

All dashboard and CLI capabilities are backed by the FastAPI REST API documented at `http://localhost:8000/docs`.

![Swagger UI](screenshots/05_swagger_api.png)
