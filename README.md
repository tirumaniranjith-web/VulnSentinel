# VulnSentinel

**Intelligent Security Assessment Platform** — *Discover. Validate. Secure.*  
Coverage: `WEB • API • MOBILE • THICK CLIENT`

VulnSentinel is an independent modular monolith security assessment and vulnerability intelligence platform built with FastAPI, PostgreSQL, Celery/Redis, React + TypeScript + Tailwind CSS, and a unified `vulnsentinel` Typer CLI.

---

## Documentation
- [System Architecture & Folder Structure](documentation/ARCHITECTURE.md)
- [PostgreSQL Database Schema](documentation/DATABASE_SCHEMA.md)
- [Scanner Integration Interfaces](documentation/SCANNER_INTERFACES.md)
- [GUI & CLI Architecture](documentation/GUI_AND_CLI_ARCHITECTURE.md)
- [Security Controls & Permissions](documentation/SECURITY_CONTROLS.md)
- [Dependencies & External Tools](documentation/DEPENDENCIES_AND_TOOLS.md)
- [Phased Implementation Roadmap](documentation/ROADMAP.md)
- [User Manual](documentation/USER_MANUAL.md)
- [Scanner Installation Guide](documentation/SCANNER_INSTALL_GUIDE.md)
- [Troubleshooting & Known Limitations](documentation/TROUBLESHOOTING.md)

---

## Option A — Start Everything via Docker Desktop (Fastest)

1. Start **Docker Desktop** on Windows and wait for it to show **Engine running**.
2. Run:
```powershell
cd C:\Users\user\.gemini\antigravity\scratch\VulnSentinel
Copy-Item .env.example .env -Force
docker-compose -f deployment\docker-compose.yml up --build -d
```
3. Verify the test suite inside the backend container:
```powershell
docker-compose -f deployment\docker-compose.yml exec backend pytest -v
```
4. Open:
   - **Frontend UI:** `http://localhost:5173`
   - **Backend API & OpenAPI Docs:** `http://localhost:8000/docs`
   - **Health Check:** `http://localhost:8000/api/v1/system/health`

---

## Option B — Local Native Setup (Windows)

If running natively without containers, install Python 3.11+ and Node.js 20+ first:
```powershell
winget install Python.Python.3.12
winget install OpenJS.NodeJS.LTS
```
Then open a **new** PowerShell terminal and run:
```powershell
cd C:\Users\user\.gemini\antigravity\scratch\VulnSentinel
.\deployment\windows\setup.ps1
.\.venv\Scripts\pytest.exe -v
.\.venv\Scripts\vulnsentinel.exe db init
.\.venv\Scripts\vulnsentinel.exe system health
.\.venv\Scripts\vulnsentinel.exe tools check
.\.venv\Scripts\uvicorn.exe core.app:app --reload --port 8000
```
And in a second terminal:
```powershell
cd C:\Users\user\.gemini\antigravity\scratch\VulnSentinel\frontend
npm run dev
```
