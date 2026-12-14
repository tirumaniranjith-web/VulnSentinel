# VulnSentinel — PostgreSQL Database Schema

All persistent state for the GUI, CLI, Celery workers, Intelligence Engine, Evidence Repository, and Reporting Center resides in PostgreSQL, accessed via SQLAlchemy 2.0 ORM models in `database/models.py`.

---

## 1. Entity-Relationship Overview

```mermaid
erDiagram
    roles ||--o{ user_roles : grants
    users ||--o{ user_roles : has
    users ||--o{ projects : creates
    users ||--o{ audit_logs : performs

    projects ||--o{ targets : contains
    projects ||--o{ scope_rules : enforces
    projects ||--o{ assessments : runs
    projects ||--o{ reports : generates

    targets ||--o{ assessments : evaluated_by
    assessments ||--o{ scan_jobs : dispatches
    scanner_tools ||--o{ scan_jobs : executes

    assessments ||--o{ findings : produces
    scan_jobs ||--o{ findings : discovers
    targets ||--o{ findings : affects

    findings ||--o{ evidence_artifacts : supported_by
    findings ||--o{ finding_retests : tracked_by
    assessments ||--o{ reports : summarized_in
```

---

## 2. Core Tables & Constraints

### 2.1 Authentication & RBAC
- **`users`**: `id (UUID PK)`, `email (VARCHAR(255) UNIQUE NOT NULL)`, `username (VARCHAR(100) UNIQUE NOT NULL)`, `full_name (VARCHAR(255))`, `password_hash (TEXT NOT NULL)`, `is_active (BOOLEAN DEFAULT TRUE)`, `is_superuser (BOOLEAN DEFAULT FALSE)`, `last_login_at (TIMESTAMPTZ)`, `created_at`, `updated_at`.
- **`roles`**: `id (UUID PK)`, `name (VARCHAR(64) UNIQUE NOT NULL)` (`admin`, `lead_assessor`, `assessor`, `reviewer`, `viewer`), `description (TEXT)`, `permissions (JSONB NOT NULL)`, `created_at`, `updated_at`.
- **`user_roles`**: `user_id (UUID FK -> users.id ON DELETE CASCADE)`, `role_id (UUID FK -> roles.id ON DELETE CASCADE)`, `assigned_at (TIMESTAMPTZ)`, `PRIMARY KEY (user_id, role_id)`.

### 2.2 Projects, Targets & Scope Control
- **`projects`**: `id (UUID PK)`, `name (VARCHAR(200) NOT NULL)`, `slug (VARCHAR(200) UNIQUE NOT NULL)`, `client_name (VARCHAR(200) NOT NULL)`, `organization_name (VARCHAR(200))`, `description (TEXT)`, `status (VARCHAR(32) DEFAULT 'active')`, `created_by (UUID FK -> users.id)`, `created_at`, `updated_at`.
- **`targets`**: `id (UUID PK)`, `project_id (UUID FK -> projects.id ON DELETE CASCADE)`, `name (VARCHAR(200) NOT NULL)`, `asset_type (VARCHAR(32) NOT NULL)` (`web`, `api`, `android`, `ios`, `thick_client`), `uri_or_identifier (TEXT NOT NULL)`, `metadata (JSONB DEFAULT '{}')`, `is_active (BOOLEAN DEFAULT TRUE)`, `created_at`, `updated_at`.
- **`scope_rules`**: `id (UUID PK)`, `project_id (UUID FK -> projects.id ON DELETE CASCADE)`, `rule_type (VARCHAR(16) NOT NULL)` (`include` | `exclude`), `pattern_type (VARCHAR(32) NOT NULL)` (`domain`, `cidr`, `url_prefix`, `package_id`, `file_hash`), `pattern (TEXT NOT NULL)`, `notes (TEXT)`, `created_at`.

### 2.3 Assessments, Scan Jobs & Scanner Inventory
- **`assessments`**: `id (UUID PK)`, `project_id (UUID FK -> projects.id ON DELETE CASCADE)`, `target_id (UUID FK -> targets.id ON DELETE SET NULL)`, `name (VARCHAR(255) NOT NULL)`, `assessment_type (VARCHAR(32) NOT NULL)` (`web`, `api`, `android`, `ios`, `thick_client`, `consolidated`), `profile (VARCHAR(32) NOT NULL DEFAULT 'standard')` (`quick`, `standard`, `deep`), `status (VARCHAR(32) NOT NULL DEFAULT 'pending')` (`pending`, `queued`, `running`, `completed`, `failed`, `cancelled`), `high_impact_authorized (BOOLEAN NOT NULL DEFAULT FALSE)`, `authorization_reference (VARCHAR(255))`, `authorized_by (UUID FK -> users.id)`, `progress_pct (INTEGER DEFAULT 0 CHECK (progress_pct BETWEEN 0 AND 100))`, `started_at`, `completed_at`, `created_by (UUID FK -> users.id)`, `created_at`, `updated_at`.
- **`scanner_tools`**: `id (UUID PK)`, `name (VARCHAR(100) UNIQUE NOT NULL)`, `category (VARCHAR(32) NOT NULL)`, `execution_mode (VARCHAR(32) NOT NULL)` (`subprocess`, `docker`), `binary_or_image (VARCHAR(255) NOT NULL)`, `version (VARCHAR(100))`, `is_available (BOOLEAN DEFAULT FALSE)`, `last_checked_at (TIMESTAMPTZ)`, `health_details (JSONB DEFAULT '{}')`.
- **`scan_jobs`**: `id (UUID PK)`, `assessment_id (UUID FK -> assessments.id ON DELETE CASCADE)`, `scanner_name (VARCHAR(100) NOT NULL)`, `celery_task_id (VARCHAR(255))`, `queue_name (VARCHAR(64) NOT NULL DEFAULT 'default')`, `status (VARCHAR(32) NOT NULL DEFAULT 'queued')`, `exit_code (INTEGER)`, `error_message (TEXT)`, `metrics (JSONB DEFAULT '{}')`, `started_at`, `completed_at`, `created_at`.

### 2.4 Vulnerability Intelligence & Evidence
- **`findings`**: `id (UUID PK)`, `project_id (UUID FK -> projects.id ON DELETE CASCADE)`, `assessment_id (UUID FK -> assessments.id ON DELETE CASCADE)`, `scan_job_id (UUID FK -> scan_jobs.id ON DELETE SET NULL)`, `target_id (UUID FK -> targets.id ON DELETE SET NULL)`, `fingerprint (VARCHAR(64) NOT NULL)`, `title (VARCHAR(500) NOT NULL)`, `description (TEXT NOT NULL)`, `affected_asset (TEXT NOT NULL)`, `url_or_component (TEXT)`, `http_method (VARCHAR(16))`, `parameter (VARCHAR(255))`, `scanner_source (VARCHAR(100) NOT NULL)`, `severity (VARCHAR(16) NOT NULL)` (`critical`, `high`, `medium`, `low`, `informational`), `confidence (NUMERIC(5,2) NOT NULL DEFAULT 0.0)`, `validation_status (VARCHAR(32) NOT NULL DEFAULT 'potential')` (`confirmed`, `likely`, `potential`, `informational`, `false_positive`, `needs_manual_review`), `retest_status (VARCHAR(32) NOT NULL DEFAULT 'not_retested')`, `cvss_v4_score (NUMERIC(3,1))`, `cvss_v3_score (NUMERIC(3,1))`, `cvss_vector (VARCHAR(255))`, `epss_score (NUMERIC(6,5))`, `cwe_id (VARCHAR(32))`, `cve_id (VARCHAR(32))`, `owasp_category (VARCHAR(128))`, `reproduction_steps (TEXT)`, `actual_result (TEXT)`, `expected_result (TEXT)`, `technical_impact (TEXT)`, `business_impact (TEXT)`, `remediation (TEXT)`, `references (JSONB DEFAULT '[]')`, `detected_at (TIMESTAMPTZ NOT NULL)`, `created_at`, `updated_at`.
  - Indexes: `(project_id, severity)`, `(assessment_id, validation_status)`, `UNIQUE (assessment_id, fingerprint)`.
- **`evidence_artifacts`**: `id (UUID PK)`, `finding_id (UUID FK -> findings.id ON DELETE CASCADE)`, `scan_job_id (UUID FK -> scan_jobs.id ON DELETE SET NULL)`, `artifact_type (VARCHAR(32) NOT NULL)` (`http_request`, `http_response`, `screenshot`, `log`, `tool_raw_output`, `binary_metadata`, `frida_trace`), `storage_path (TEXT NOT NULL)`, `sha256_digest (VARCHAR(64) NOT NULL)`, `mime_type (VARCHAR(128))`, `size_bytes (BIGINT NOT NULL DEFAULT 0)`, `redacted (BOOLEAN DEFAULT FALSE)`, `metadata (JSONB DEFAULT '{}')`, `created_at`.
- **`finding_retests`**: `id (UUID PK)`, `finding_id (UUID FK -> findings.id ON DELETE CASCADE)`, `tested_by (UUID FK -> users.id)`, `previous_status (VARCHAR(32))`, `new_status (VARCHAR(32) NOT NULL)`, `notes (TEXT)`, `tested_at (TIMESTAMPTZ NOT NULL)`.

### 2.5 Reporting & Audit Trail
- **`reports`**: `id (UUID PK)`, `project_id (UUID FK -> projects.id ON DELETE CASCADE)`, `assessment_id (UUID FK -> assessments.id ON DELETE SET NULL)`, `template_type (VARCHAR(64) NOT NULL)`, `format (VARCHAR(16) NOT NULL)` (`docx`, `pdf`, `json`, `csv`), `title (VARCHAR(255) NOT NULL)`, `config (JSONB NOT NULL DEFAULT '{}')`, `file_path (TEXT)`, `sha256_digest (VARCHAR(64))`, `status (VARCHAR(32) NOT NULL DEFAULT 'pending')`, `generated_by (UUID FK -> users.id)`, `created_at`, `completed_at`.
- **`audit_logs`**: `id (UUID PK)`, `actor_id (UUID FK -> users.id ON DELETE SET NULL)`, `action (VARCHAR(128) NOT NULL)`, `resource_type (VARCHAR(64) NOT NULL)`, `resource_id (VARCHAR(128))`, `ip_address (VARCHAR(64))`, `details (JSONB DEFAULT '{}')`, `created_at (TIMESTAMPTZ NOT NULL)`.
