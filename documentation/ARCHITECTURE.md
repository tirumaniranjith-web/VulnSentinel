# VulnSentinel — System Architecture & Folder Structure

**Product:** VulnSentinel — Intelligent Security Assessment Platform  
**Tagline:** *Discover. Validate. Secure.*  
**Coverage:** `WEB • API • MOBILE • THICK CLIENT`  
**Architecture Style:** Modular Monolith (FastAPI + Celery/Redis + PostgreSQL + React/TypeScript + Typer CLI)

---

## 1. Architectural Principles

1. **Single Source of Truth:** Both the React GUI and the `vulnsentinel` Typer CLI operate against the same FastAPI service layer, PostgreSQL database, and Celery scanner orchestrator. No business logic or scan state is duplicated in the UI or CLI.
2. **Real Tool Execution Only:** Every scanner adapter wraps an actual external tool (subprocess or isolated Docker container) and inspects real tool availability via `tools check` / `/api/v1/scanners/status`. Missing binaries or unreachable Docker engines are reported explicitly—never simulated.
3. **Safe-by-Default & Scope-Enforced:** Every scan job requires a valid `Project`, an active `Target`, and a compiled `ScopePolicy`. Targets outside authorized scope or destructive/high-impact scan profiles are blocked unless an explicit `AuthorizationGrant` is recorded and audited.
4. **Isolated Execution Boundaries:** Untrusted binaries (Thick Client EXEs/DLLs/MSIs, Electron apps, Mobile APKs/IPAs) and active scanners run in isolated Docker containers or constrained subprocesses with CPU/memory/timeout limits and restricted networking.
5. **Modular Monolith First:** All 16 top-level modules live in one repository with explicit internal interfaces (`scanner_adapters`, `vulnerability_engine`, `evidence_engine`, `reporting`), allowing heavy scanner workers to be split onto dedicated OS workers (Linux, Windows, macOS/mobile device lab) via Celery queues without rewriting core logic.

---

## 2. High-Level System Architecture

```mermaid
flowchart TB
    subgraph Clients["Presentation & Automation Interfaces"]
        GUI["React + TypeScript + Tailwind GUI"]
        CLI["Typer CLI (vulnsentinel)"]
        CI["CI/CD & Webhooks"]
    end

    subgraph API["FastAPI Modular Monolith (core/)"]
        Auth["Authentication & RBAC (authentication/)"]
        Router["REST & OpenAPI Router (/api/v1)"]
        Scope["Scope & Authorization Guard (core/scope.py)"]
        Orch["Unified Scanner Orchestrator (core/orchestrator.py)"]
        VulnEng["Vulnerability Intelligence Engine (vulnerability_engine/)"]
        EvidEng["Evidence Engine (evidence_engine/)"]
        RepEng["CERT-In-Style Reporting Engine (reporting/)"]
    end

    subgraph Queue["Async Execution Layer"]
        Redis[("Redis Broker & Result Backend")]
        WorkerLinux["Celery Worker: Linux / Web / API"]
        WorkerWin["Celery Worker: Windows Thick Client"]
        WorkerMob["Celery Worker: Mobile Device / Emulator"]
    end

    subgraph Adapters["Scanner Adapters & Isolated Runners (scanner_adapters/)"]
        WebMod["web_scanner/ (ZAP, Nuclei, Katana, ffuf, Semgrep, Dalfox...)"]
        ApiMod["api_scanner/ (Schemathesis, RESTler, OFFAT, InQL...)"]
        MobMod["mobile_scanner/ (MobSF, JADX, APKLeaks, Frida, Objection)"]
        ThickMod["thickclient_scanner/ (Winchecksec, pefile, LIEF, Ghidra, capa, FLOSS...)"]
    end

    subgraph Storage["Persistence & Artifacts"]
        PG[("PostgreSQL (database/)")]
        FS[("Evidence & Report Artifact Store")]
    end

    GUI --> Router
    CLI --> Router
    CLI -. "Direct DB/Core mode (optional local ops)" .-> Orch
    CI --> Router

    Router --> Auth
    Router --> Scope
    Router --> Orch
    Router --> VulnEng
    Router --> RepEng

    Orch --> Redis
    Redis --> WorkerLinux
    Redis --> WorkerWin
    Redis --> WorkerMob

    WorkerLinux --> WebMod
    WorkerLinux --> ApiMod
    WorkerMob --> MobMod
    WorkerWin --> ThickMod

    WebMod --> EvidEng
    ApiMod --> EvidEng
    MobMod --> EvidEng
    ThickMod --> EvidEng

    EvidEng --> FS
    EvidEng --> VulnEng
    VulnEng --> PG
    Orch --> PG
    Auth --> PG
    RepEng --> PG
    RepEng --> FS
```

---

## 3. Core Data Flow

1. **Project & Target Setup:** An authorized user creates a `Project`, registers `Target` assets (Web URL, API spec/endpoint, Mobile binary, Thick Client binary), and defines explicit `ScopeRules` (allowed domains, CIDRs, paths, excluded routes).
2. **Assessment Creation & Preflight:** When an assessment is triggered (from GUI or CLI), `ScopeGuard` validates the target against `ScopeRules`, `AuthorizationGuard` checks whether high-impact profiles require signed-off authorization, and `ScannerRegistry` verifies that the required external tools are installed/healthy.
3. **Async Orchestration:** The orchestrator creates an `Assessment` and per-tool `ScanJob` rows in PostgreSQL, then dispatches tasks to Celery queues (`web`, `api`, `mobile`, `thickclient`, `default`).
4. **Isolated Adapter Execution:** Each adapter executes inside a Docker container (preferred on Linux/cross-platform) or a constrained subprocess with strict timeouts, working-directory isolation, and structured stdout/stderr capture.
5. **Evidence & Intelligence Pipeline:** Raw tool outputs and request/response/log/screenshot artifacts are stored via `evidence_engine/` with SHA-256 integrity hashes, then normalized, deduplicated, correlated, CVSS-scored, and mapped to CWE/OWASP by `vulnerability_engine/`.
6. **Reporting:** `reporting/` renders structured assessment data into CERT-In-style DOCX, PDF, JSON, and CSV deliverables without fabricating missing fields or claiming official certification.

---

## 4. Complete Project Folder Structure

```text
VulnSentinel/
├── pyproject.toml                  # Python package, dependencies, pytest/ruff config, `vulnsentinel` entry point
├── requirements.txt                # Pinned runtime dependencies for pip-based installs
├── .env.example                    # Centralized environment variable template
├── README.md                       # Quickstart, architecture summary, verification commands
├── core/                           # FastAPI app, config, logging, Celery, orchestrator, scope guard
│   ├── __init__.py
│   ├── config.py                   # Pydantic Settings (DB, Redis, JWT, storage, execution limits)
│   ├── logging.py                  # Structured JSON / console logging with correlation IDs
│   ├── exceptions.py               # Domain exception hierarchy & HTTP error handlers
│   ├── scope.py                    # ScopePolicy validation & target matching
│   ├── authorization.py            # Explicit scan authorization checks & safe-by-default enforcement
│   ├── celery_app.py               # Celery app configuration & queue routing
│   ├── orchestrator.py             # Shared assessment & scan job orchestration service
│   ├── app.py                      # FastAPI application factory & lifespan hooks
│   └── api/
│       ├── __init__.py
│       └── v1/
│           ├── __init__.py
│           ├── router.py           # v1 API router aggregator
│           ├── health.py           # Liveness, readiness, DB/Redis/Docker/tool health
│           ├── auth.py             # Login, token refresh, current user, user/role management
│           ├── projects.py         # Project CRUD & scope management
│           ├── targets.py          # Target registration & validation
│           ├── assessments.py      # Assessment & scan job lifecycle endpoints
│           └── scanners.py         # Live scanner registry & tool availability check
├── database/                       # SQLAlchemy 2.0 async/sync engines, models, migrations
│   ├── __init__.py
│   ├── session.py                  # Engine, sessionmaker, FastAPI DB dependency
│   ├── base.py                     # DeclarativeBase + UUID/Timestamp mixins
│   ├── models.py                   # All core PostgreSQL tables & relationships
│   ├── init_db.py                  # Schema initialization & default RBAC role/admin seeding
│   └── migrations/                 # Alembic configuration & migration versions
├── authentication/                 # RBAC, password hashing, JWT tokens, audit helper
│   ├── __init__.py
│   ├── security.py                 # Password hashing (PBKDF2/Argon2) & JWT issue/verify
│   ├── rbac.py                     # Role/permission matrix & FastAPI dependency guards
│   └── service.py                  # User authentication, registration, role assignment
├── scanner_adapters/               # Unified scanner contracts, registry, Docker & subprocess runners
│   ├── __init__.py
│   ├── base.py                     # ScannerAdapter ABC, ScanContext, RawFinding, HealthCheckResult
│   ├── subprocess_runner.py        # Safe constrained subprocess wrapper with timeouts
│   ├── docker_runner.py            # Isolated Docker container runner with resource/network caps
│   └── registry.py                 # Tool catalog, availability probing, health aggregation
├── web_scanner/                    # Phase 2: Web DAST/SAST engine interfaces & orchestrator contracts
│   ├── __init__.py
│   └── contracts.py
├── api_scanner/                    # Phase 3: API/BOLA/GraphQL engine interfaces & contracts
│   ├── __init__.py
│   └── contracts.py
├── mobile_scanner/                 # Phase 4: Android/iOS static & dynamic engine contracts
│   ├── __init__.py
│   └── contracts.py
├── thickclient_scanner/            # Phase 5: Windows/Linux/Electron/.NET thick client contracts
│   ├── __init__.py
│   └── contracts.py
├── vulnerability_engine/           # Phase 6: Common schema, normalization, deduplication, CVSS/CWE
│   ├── __init__.py
│   └── schema.py
├── evidence_engine/                # Evidence artifact storage, hashing, redaction & retrieval contracts
│   ├── __init__.py
│   └── models.py
├── reporting/                      # Phase 7: CERT-In-style DOCX/PDF/JSON/CSV generator contracts
│   ├── __init__.py
│   └── contracts.py
├── cli/                            # Typer-based `vulnsentinel` CLI sharing core/database/registry
│   ├── __init__.py
│   └── main.py
├── frontend/                       # React + TypeScript + Tailwind CSS dashboard application
│   ├── package.json
│   ├── tsconfig.json
│   ├── vite.config.ts
│   ├── tailwind.config.js
│   ├── index.html
│   └── src/
│       ├── main.tsx
│       ├── App.tsx
│       ├── index.css
│       ├── api/
│       ├── components/
│       └── pages/
├── tests/                          # Unit, integration, and end-to-end test suite
│   ├── conftest.py
│   ├── unit/
│   └── integration/
├── deployment/                     # Dockerfiles, docker-compose, Windows & Linux setup scripts
│   ├── Dockerfile.backend
│   ├── Dockerfile.frontend
│   ├── docker-compose.yml
│   └── windows/
│       └── setup.ps1
└── documentation/                  # Architecture, DB schema, scanner contracts, security & roadmap
    ├── ARCHITECTURE.md
    ├── DATABASE_SCHEMA.md
    ├── SCANNER_INTERFACES.md
    ├── GUI_AND_CLI_ARCHITECTURE.md
    ├── SECURITY_CONTROLS.md
    ├── DEPENDENCIES_AND_TOOLS.md
    └── ROADMAP.md
```
