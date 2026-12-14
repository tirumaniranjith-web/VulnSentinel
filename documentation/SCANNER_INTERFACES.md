# VulnSentinel — Scanner Integration Interfaces

All security scanners integrate through a single typed contract defined in `scanner_adapters/base.py` and managed by `scanner_adapters/registry.py`.

---

## 1. Core Contracts

### `ScannerAdapter` (Abstract Base Class)
Every adapter must implement:
- `metadata() -> ScannerMetadata`: Declares `name`, `category` (`web`, `api`, `mobile`, `thick_client`, `sast`, `secrets`, `network`), `execution_mode` (`subprocess` or `docker`), `binary_or_image`, `supported_profiles` (`quick`, `standard`, `deep`), and `requires_high_impact_auth`.
- `check_health() -> ScannerHealthStatus`: Probes whether the binary or Docker image is actually installed and runnable, returning the real detected version or an explicit unavailability reason.
- `validate_context(context: ScanContext) -> None`: Verifies target compatibility, `ScopePolicy` compliance, and `AuthorizationGrant` if required.
- `execute(context: ScanContext) -> RawScannerOutput`: Runs the real tool via `SubprocessRunner` or `DockerRunner` with strict timeouts, working-directory isolation, and resource limits, returning raw artifacts and parsed candidate findings.

### `ScanContext`
- `assessment_id: UUID`
- `scan_job_id: UUID`
- `project_id: UUID`
- `target_identifier: str`
- `asset_type: AssetType`
- `profile: ScanProfile` (`quick`, `standard`, `deep`)
- `scope_policy: ScopePolicy`
- `high_impact_authorized: bool`
- `authorization_reference: str | None`
- `work_dir: Path`
- `timeout_seconds: int`
- `auth_config: dict[str, Any]` (masked in logs)

### `Execution Runners`
1. **`SubprocessRunner`** (`scanner_adapters/subprocess_runner.py`):
   - Uses `subprocess.run` with explicit argument arrays (`shell=False` always).
   - Resolves executable via `shutil.which` or configured binary path.
   - Captures `stdout`, `stderr`, `exit_code`, and `duration_ms` with guaranteed timeout termination.
2. **`DockerRunner`** (`scanner_adapters/docker_runner.py`):
   - Verifies Docker daemon reachability before invocation.
   - Enforces `--rm`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, CPU/memory limits (`--cpus`, `--memory`), read-only rootfs where compatible, and explicit network mode (`none` for static/binary analysis, controlled bridge for authorized DAST).

---

## 2. Non-Fabrication Rules
- If a tool binary or Docker image is missing, `check_health()` returns `available=False` with `status="missing"`.
- Adapters never emit simulated or mock findings when a tool fails or is unavailable; failed executions transition the `ScanJob` to `failed` with captured stderr and exit code.
