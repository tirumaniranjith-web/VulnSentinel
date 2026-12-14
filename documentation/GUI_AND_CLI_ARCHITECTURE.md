# VulnSentinel — GUI & CLI Architecture

Both interfaces consume the **same FastAPI backend, PostgreSQL database, and Celery scanner orchestrator**. Neither interface fabricates operational counts or scanner states.

---

## 1. React + TypeScript + Tailwind GUI (`frontend/`)

### Design System
- **Themes:** Dark (default security-ops palette) and Light theme toggle persisted in `localStorage`.
- **Layout:** Fixed left navigation sidebar + top operational status bar (API health, theme toggle, active user/role) + main content viewport.
- **Data Binding:** Every metric, table row, and status indicator fetches live JSON from `/api/v1/*` endpoints. Empty databases render explicit empty states (`0` assessments, `0` findings, or "No scans run yet") rather than placeholder numbers.

### Route & Page Map
| Route | Page | Phase |
|---|---|---|
| `/` | Security Operations Dashboard | Phase 0/1 |
| `/projects` | Projects, Targets & Scope Rules | Phase 0/1 |
| `/scanners` | Scanner Status & Health Check | Phase 0/1 |
| `/assessments/web` | Web Security Assessment | Phase 2 |
| `/assessments/api` | API Security Assessment | Phase 3 |
| `/assessments/android` | Android Security Assessment | Phase 4 |
| `/assessments/ios` | iOS Security Assessment | Phase 4 |
| `/assessments/thick-client` | Thick Client Security Assessment | Phase 5 |
| `/intelligence` | Vulnerability Intelligence & Deep-Dive | Phase 6 |
| `/evidence` | Evidence Repository | Phase 6 |
| `/reports` | CERT-In-Style Reporting Center | Phase 7 |
| `/settings` | System Settings, Users & RBAC | Phase 0/1 |

---

## 2. Typer CLI (`cli/main.py`)

Executable entry point: `vulnsentinel` (defined in `pyproject.toml` `[project.scripts]`).

### Command Architecture
- **Shared Core Mode / API Client Mode:** CLI commands either talk to the configured FastAPI server (`--api-url`) or invoke the shared `core` / `database` / `scanner_adapters` services directly for local administrative operations (`db init`, `tools check`, `system health`).
- **Command Hierarchy:**
  - `vulnsentinel system health` — Checks backend settings, database connectivity, Redis reachability, and Docker daemon status.
  - `vulnsentinel tools check` — Runs real `ScannerRegistry` availability probes across all registered tools.
  - `vulnsentinel db init` — Applies schema initialization and seeds default RBAC roles.
  - `vulnsentinel project create` / `list` — Creates and lists projects in PostgreSQL.
  - `vulnsentinel target add` / `list` — Registers targets and scope rules.
  - `vulnsentinel web|api|mobile|thickclient scan` / `scan-all` — Orchestrates scans via the shared orchestrator (Phases 2–5).
  - `vulnsentinel findings list` — Queries persisted findings (Phase 6).
  - `vulnsentinel report generate` — Generates reports via `reporting/` (Phase 7).
