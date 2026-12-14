# VulnSentinel — Dependencies & External Tools

---

## 1. Core Platform Stack
- **Backend Runtime:** Python 3.11+, FastAPI, Uvicorn, Pydantic v2, pydantic-settings
- **Database & Migrations:** PostgreSQL 16, SQLAlchemy 2.0, psycopg (v3), Alembic
- **Queue & Cache:** Redis 7, Celery 5
- **CLI:** Typer, Rich, httpx
- **Security & Auth:** PyJWT, Passlib / PBKDF2-SHA256, python-multipart
- **Reporting (Phase 7):** python-docx, ReportLab
- **Frontend:** Node.js 20+, React 18, TypeScript 5, Vite, Tailwind CSS, Lucide Icons
- **Testing & Quality:** pytest, pytest-asyncio, httpx (TestClient), ruff

---

## 2. External Scanner Dependencies by Phase

| Priority | Tool | Domain | Execution Mode | OS / Worker Note |
|---|---|---|---|---|
| 1 | OWASP ZAP | Web & API DAST | Docker / Subprocess | Cross-platform (Docker preferred) |
| 2 | Nuclei | Template Vulnerability Scan | Subprocess / Docker | Windows & Linux |
| 3 | Semgrep | SAST | Subprocess / Docker | Linux / WSL2 / Docker |
| 4 | Dalfox | XSS Detection | Subprocess / Docker | Windows & Linux |
| 5 | Arjun | Parameter Discovery | Subprocess (Python) | Cross-platform |
| 6 | Schemathesis | OpenAPI/GraphQL Fuzzing | Subprocess (Python) | Cross-platform |
| 7 | RESTler | Stateful API Fuzzing | Docker / Subprocess | Linux / Docker |
| 8 | MobSF | Mobile Static/Dynamic | Docker (REST API) | Docker container |
| 9 | Frida + Objection | Mobile Runtime | Subprocess + Device | Authorized emulator/device |
| 10 | Ghidra (Headless) | Binary Reverse Engineering | Subprocess / Docker | Cross-platform (JDK 17+) |
| 11 | capa | Binary Capability Analysis | Subprocess | Windows & Linux |
| 12 | FLOSS | Obfuscated String Extraction | Subprocess | Windows & Linux |
| — | Nmap, Katana, ffuf, Wapiti, testssl.sh, Gitleaks, Dependency-Check, Trivy, OFFAT, InQL, JADX, APKLeaks, Winchecksec, pefile, LIEF, YARA, ILSpy, Sysinternals Procmon | Specialized Web/API/Mobile/Thick Client | Subprocess / Docker | Routed to OS-appropriate Celery workers (`linux`, `windows`, `mobile`) |

> **Windows Installation Note:** Linux-first tools (`testssl.sh`, `Semgrep`, `RESTler`, `MobSF`) should run via Docker Desktop containers or dedicated Linux Celery workers, while Windows-native tools (`Winchecksec`, `ILSpy`, `Sysinternals Process Monitor`) run on isolated Windows analysis workers.
