# VulnSentinel — Phased Implementation Roadmap

| Phase | Milestone | Primary Modules | Exit Gate |
|---|---|---|---|
| **Phase 0** | Project Initialization & Architecture | `core/`, `database/`, `authentication/`, `scanner_adapters/`, `cli/`, `frontend/`, `deployment/`, `tests/`, `documentation/` | Architecture docs complete; DB schema, auth/RBAC, health & scanner registry APIs, CLI, React shell, Docker Compose & unit tests verified |
| **Phase 1** | Full Operations GUI & CLI | `frontend/`, `cli/`, `core/api/v1/` | All navigation pages, live assessment metrics, target/scope UI, user/role management, and `vulnsentinel` CLI parity backed by live DB |
| **Phase 2** | Web Application Security Engine | `web_scanner/`, `scanner_adapters/` | OWASP ZAP, Nuclei, Nmap, Katana, ffuf, Wapiti, Semgrep, Dalfox, Arjun, testssl.sh, Gitleaks, Dependency-Check, Trivy integrated & tested against local vulnerable app |
| **Phase 3** | Advanced API Security Engine | `api_scanner/`, `scanner_adapters/` | OpenAPI/Swagger/Postman/GraphQL parsing, Schemathesis, RESTler, OFFAT, InQL, BOLA/BFLA & verified JWT checks |
| **Phase 4** | Android & iOS Mobile Security Engine | `mobile_scanner/`, `scanner_adapters/` | MobSF, JADX, APKLeaks, static manifest/plist/storage checks + Frida/Objection runtime distinction |
| **Phase 5** | Thick Client Security Engine | `thickclient_scanner/`, `scanner_adapters/` | Winchecksec, pefile, LIEF, YARA, Ghidra, capa, FLOSS, ILSpy, isolated runtime monitoring |
| **Phase 6** | Vulnerability Intelligence & Validation | `vulnerability_engine/`, `evidence_engine/` | Common schema, deduplication, cross-scanner correlation, CVSS 4.0/3.1, CWE/OWASP, CVE/EPSS enrichment, Deep-Dive UI |
| **Phase 7** | CERT-In-Style VAPT Reporting | `reporting/` | Editable DOCX, PDF, JSON, CSV templates with custom branding & verified output |
| **Phase 8** | End-to-End QA & Release Packaging | `tests/`, `deployment/`, `documentation/` | Full E2E integration tests against intentionally vulnerable targets, installers, user manual |
| **Phase 9** | Advanced Intelligence & Integrations | `core/`, `vulnerability_engine/`, `frontend/` | Attack surface inventory, auth/OIDC automation, AI assistant, continuous monitoring, Jira/GitHub/GitLab/CI/CD |
