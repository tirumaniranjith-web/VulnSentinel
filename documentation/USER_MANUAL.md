# VulnSentinel User Manual

## 1. Initial Login & RBAC
1. Start VulnSentinel via Docker Compose or local Python + Node.js.
2. Open the React dashboard (`http://localhost:5173`) and sign in with the bootstrap administrator account configured in `.env` (`DEFAULT_ADMIN_USERNAME` / `DEFAULT_ADMIN_PASSWORD`).
3. Create dedicated `lead_assessor`, `assessor`, `reviewer`, and `viewer` accounts under **System Settings**.

## 2. Assessment Workflow (GUI or CLI)
1. **Create a Project:** Under **Projects & Scope** (or `vulnsentinel project create`), register the engagement and client metadata.
2. **Define Scope Rules (Mandatory):** Add at least one `include` rule (`domain`, `url_prefix`, `cidr`, `package_id`, or `file_hash`) and any `exclude` rules. Assessments fail closed if no include rules exist.
3. **Register Targets:** Add Web, API, Android, iOS, or Thick Client targets.
4. **Launch Assessment:**
   - Choose `quick`, `standard`, or `deep` profile.
   - `deep` or high-impact tools require `high_impact_authorized=True`, an authorization reference (e.g., RoE ticket), and `admin` or `lead_assessor` role.
5. **Triage & Retest:** Review correlated findings in **Vulnerability Intel**, inspect attached evidence in **Evidence Repository**, update validation status, and record retests.
6. **Generate Reports:** Export editable DOCX, PDF, JSON, or CSV reports under **Reporting Center** (or `vulnsentinel report generate`).
