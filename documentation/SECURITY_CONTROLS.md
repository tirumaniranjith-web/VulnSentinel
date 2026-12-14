# VulnSentinel — Security Controls & Permissions

---

## 1. Role-Based Access Control (RBAC)

| Role | Projects & Targets | Run Standard Scans | Authorize High-Impact Tests | Triage / Confirm Findings | Generate Reports | User & System Admin |
|---|---|---|---|---|---|---|
| `admin` | Full | Yes | Yes | Yes | Yes | Yes |
| `lead_assessor` | Create / Edit | Yes | Yes | Yes | Yes | Read-only |
| `assessor` | Read / Add Targets | Yes | No (requires Lead/Admin) | Propose / Update | Yes | No |
| `reviewer` | Read | No | No | Confirm / Mark FP / Retest | Yes | No |
| `viewer` | Read | No | No | No | Download only | No |

---

## 2. Scope Enforcement (`core/scope.py`)
- Every project defines explicit `include` and `exclude` `ScopeRule` records (`domain`, `cidr`, `url_prefix`, `package_id`, `file_hash`).
- Before any scan job is queued or executed:
  1. Target identifier must match at least one `include` rule (fail-closed if no include rules exist).
  2. Target identifier must not match any `exclude` rule (excludes always override includes).
  3. Built-in loopback/link-local/cloud-metadata protections block unintended internal pivots unless explicitly allowlisted in an authorized test environment.

---

## 3. Safe-by-Default Execution (`core/authorization.py`)
- **Scan Profiles:**
  - `quick`: Passive/discovery & low-rate checks only.
  - `standard`: Balanced non-destructive verification checks.
  - `deep`: High-concurrency fuzzing, intrusive payloads, or active state-changing tests.
- **Authorization Gate:** `deep` profile or tools marked `requires_high_impact_auth=True` are rejected at both API and orchestrator layers unless `high_impact_authorized=True` is set by an `admin` or `lead_assessor` alongside a non-empty `authorization_reference` (e.g., signed Rules of Engagement ticket ID).

---

## 4. Untrusted Binary & Runtime Isolation
- **Thick Client & Mobile Binaries:** Static analysis runs in isolated temp workspaces with `shell=False` and size limits. Unknown executables are **never** launched directly on the host OS; dynamic analysis requires an explicitly isolated VM/sandbox container (`--network=none` by default) or an authorized mobile test device.
- **Credential & Evidence Hygiene:** Passwords use PBKDF2/Argon2 hashing; JWTs are signed with HS256/RS256 using configured secrets; authorization headers/cookies in logs and evidence artifacts support automated redaction; all sensitive actions write immutable records to `audit_logs`.
