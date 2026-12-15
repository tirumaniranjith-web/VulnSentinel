"""Unified domain assessment dispatcher shared by FastAPI, Celery, and CLI."""

from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from api_scanner.engine import DefaultApiScannerEngine
from core.authorization import ScanProfile
from core.config import get_settings
from core.scope import ScopePolicy
from database.base import utc_now
from database.models import Assessment, AttackSurfaceAsset, EvidenceArtifact, ScanJob, Target
from evidence_engine.screenshots import capture_target_screenshot
from mobile_scanner.engine import DefaultMobileScannerEngine
from scanner_adapters.base import ScanContext
from thickclient_scanner.engine import DefaultThickClientEngine
from vulnerability_engine.engine import VulnerabilityIntelligenceEngine
from web_scanner.builtin_http_audit import BuiltinWebAuditAdapter
from web_scanner.engine import DefaultWebScannerEngine


def dispatch_domain_assessment(
    *,
    db: Session,
    assessment: Assessment,
    target: Target,
    scope_policy: ScopePolicy,
    actor_roles: frozenset[str],
    selected_scanners: list[str] | None = None,
    options: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute domain engines and external adapters, persisting ScanJobs, Evidence, and Findings."""
    settings = get_settings()
    opts = options or {}
    intel = VulnerabilityIntelligenceEngine(db)
    total_findings = 0
    executed_jobs: list[dict[str, Any]] = []

    work_root = settings.scan_work_dir.resolve() / str(assessment.project_id) / str(assessment.id)
    work_root.mkdir(parents=True, exist_ok=True)

    # 1. Built-in real static analyzers for mobile / thick_client when target is a local path
    target_path = Path(target.uri_or_identifier)
    if assessment.assessment_type in {"android", "ios"} and target_path.exists():
        job = ScanJob(
            assessment_id=assessment.id,
            scanner_name=f"{assessment.assessment_type}_static",
            queue_name="mobile",
            status="running",
            started_at=utc_now(),
        )
        db.add(job)
        db.flush()
        static_records = DefaultMobileScannerEngine.run_builtin_static(
            assessment.assessment_type,  # type: ignore[arg-type]
            target_path,
        )
        findings = intel.ingest_records(
            project_id=assessment.project_id,
            assessment_id=assessment.id,
            target_id=target.id,
            scan_job_id=job.id,
            default_asset=target.uri_or_identifier,
            scanner_name=job.scanner_name,
            raw_records=static_records,
        )
        total_findings += len(findings)
        job.status = "completed"
        job.exit_code = 0
        job.completed_at = utc_now()
        job.metrics = {"findings": len(findings)}
        db.commit()
        executed_jobs.append({"scanner": job.scanner_name, "status": "completed", "findings": len(findings)})

    elif assessment.assessment_type == "thick_client" and target_path.exists():
        job = ScanJob(
            assessment_id=assessment.id,
            scanner_name="pe_elf_static",
            queue_name="thickclient",
            status="running",
            started_at=utc_now(),
        )
        db.add(job)
        db.flush()
        static_records = DefaultThickClientEngine.run_builtin_static(target_path)
        findings = intel.ingest_records(
            project_id=assessment.project_id,
            assessment_id=assessment.id,
            target_id=target.id,
            scan_job_id=job.id,
            default_asset=target.uri_or_identifier,
            scanner_name="pe_elf_static",
            raw_records=static_records,
        )
        total_findings += len(findings)
        job.status = "completed"
        job.exit_code = 0
        job.completed_at = utc_now()
        job.metrics = {"findings": len(findings)}
        db.commit()
        executed_jobs.append({"scanner": "pe_elf_static", "status": "completed", "findings": len(findings)})

    # 2. Select external + builtin adapters for the domain
    adapter_map: dict = {}
    default_tools: list[str] = []
    if assessment.assessment_type == "web":
        adapter_map = {"builtin_web": BuiltinWebAuditAdapter, **DefaultWebScannerEngine.ADAPTERS}
        default_tools = ["builtin_web"] + [
            name
            for name in ("zap", "wapiti", "nmap", "katana", "nuclei", "dalfox", "arjun", "testssl", "burp")
            if adapter_map[name]().check_health().available
        ]
    elif assessment.assessment_type == "api":
        adapter_map = {"builtin_web": BuiltinWebAuditAdapter, **DefaultApiScannerEngine.ADAPTERS}
        default_tools = [
            name
            for name in ("schemathesis", "offat", "restler", "inql", "zap", "nuclei", "builtin_web")
            if adapter_map[name]().check_health().available
        ]
    elif assessment.assessment_type in {"android", "ios"}:
        adapter_map = DefaultMobileScannerEngine.ADAPTERS
        default_tools = [
            name
            for name in ("mobsf", "jadx", "apkleaks")
            if adapter_map[name]().check_health().available
        ]
    elif assessment.assessment_type == "thick_client":
        adapter_map = DefaultThickClientEngine.ADAPTERS
        default_tools = [
            name
            for name in ("winchecksec", "yara", "capa", "floss", "ghidra")
            if adapter_map[name]().check_health().available
        ]

    tools_to_run = [t for t in (selected_scanners if selected_scanners is not None else default_tools) if t in adapter_map]

    # Attempt real Playwright screenshot capture for web targets if Chromium is available
    captured_shot = None
    if assessment.assessment_type == "web" and target.uri_or_identifier.startswith(("http://", "https://")):
        captured_shot = capture_target_screenshot(
            url=target.uri_or_identifier,
            project_id=assessment.project_id,
            assessment_id=assessment.id,
        )

    total_steps = max(1, len(tools_to_run))
    for idx, tool_name in enumerate(tools_to_run, start=1):
        adapter = adapter_map[tool_name]()
        job = ScanJob(
            assessment_id=assessment.id,
            scanner_name=tool_name,
            queue_name=assessment.assessment_type,
            status="running",
            started_at=utc_now(),
        )
        db.add(job)
        db.flush()

        health = adapter.check_health()
        if not health.available:
            job.status = "failed"
            job.error_message = f"Tool unavailable ({health.status}): {health.message}"
            job.completed_at = utc_now()
            db.commit()
            executed_jobs.append({"scanner": tool_name, "status": "failed", "error": job.error_message})
            continue

        tool_dir = work_root / tool_name
        tool_dir.mkdir(parents=True, exist_ok=True)
        ctx = ScanContext(
            assessment_id=assessment.id,
            scan_job_id=job.id,
            project_id=assessment.project_id,
            target_identifier=target.uri_or_identifier,
            asset_type=target.asset_type,
            profile=assessment.profile,  # type: ignore[arg-type]
            scope_policy=scope_policy,
            actor_roles=actor_roles,
            work_dir=tool_dir,
            timeout_seconds=settings.default_scan_timeout_seconds,
            high_impact_authorized=assessment.high_impact_authorized,
            authorization_reference=assessment.authorization_reference,
            auth_config=opts,
        )
        try:
            raw_out = adapter.execute(ctx)
            vuln_records = [r for r in raw_out.parsed_records if "asset_kind" not in r]
            asset_records = [r for r in raw_out.parsed_records if "asset_kind" in r]
            for asset in asset_records:
                exists = db.query(AttackSurfaceAsset).filter(
                    AttackSurfaceAsset.project_id == assessment.project_id,
                    AttackSurfaceAsset.asset_kind == asset["asset_kind"],
                    AttackSurfaceAsset.identifier == asset["identifier"],
                ).first()
                if exists is None:
                    db.add(
                        AttackSurfaceAsset(
                            project_id=assessment.project_id,
                            assessment_id=assessment.id,
                            asset_kind=asset["asset_kind"],
                            identifier=asset["identifier"],
                            metadata_json={"method": asset.get("method"), "source": asset.get("source")},
                        )
                    )

            evidence_bytes = raw_out.stdout.encode("utf-8", errors="replace") if raw_out.stdout else None
            evidence_name = f"{tool_name}_output.txt"
            if not evidence_bytes and raw_out.artifact_paths:
                first_art = raw_out.artifact_paths[0]
                if first_art.is_file():
                    evidence_bytes = first_art.read_bytes()
                    evidence_name = first_art.name

            findings = intel.ingest_records(
                project_id=assessment.project_id,
                assessment_id=assessment.id,
                target_id=target.id,
                scan_job_id=job.id,
                default_asset=target.uri_or_identifier,
                scanner_name=tool_name,
                raw_records=vuln_records,
                evidence_bytes=evidence_bytes,
                evidence_filename=evidence_name if evidence_bytes else None,
            )
            if captured_shot and findings:
                shot_path, shot_digest, shot_size = captured_shot
                first_f = findings[0]
                has_shot = db.query(EvidenceArtifact).filter(
                    EvidenceArtifact.finding_id == first_f.id,
                    EvidenceArtifact.sha256_digest == shot_digest,
                ).first()
                if has_shot is None:
                    db.add(
                        EvidenceArtifact(
                            finding_id=first_f.id,
                            scan_job_id=job.id,
                            artifact_type="screenshot",
                            storage_path=str(shot_path),
                            sha256_digest=shot_digest,
                            mime_type="image/png",
                            size_bytes=shot_size,
                        )
                    )
            total_findings += len(findings)
            if raw_out.exit_code != 0 and not vuln_records and not asset_records:
                job.status = "failed"
                job.error_message = (raw_out.stderr or raw_out.stdout or f"Exited with {raw_out.exit_code}")[:1000]
            else:
                job.status = "completed"
            job.exit_code = raw_out.exit_code
            job.completed_at = utc_now()
            job.metrics = {"duration_ms": raw_out.duration_ms, "findings": len(findings)}
            assessment.progress_pct = min(95, int((idx / total_steps) * 90) + 5)
            db.commit()
            executed_jobs.append({"scanner": tool_name, "status": job.status, "findings": len(findings)})
        except Exception as exc:
            job.status = "failed"
            job.error_message = str(exc)
            job.completed_at = utc_now()
            db.commit()
            executed_jobs.append({"scanner": tool_name, "status": "failed", "error": str(exc)})

    return {
        "assessment_id": str(assessment.id),
        "jobs": executed_jobs,
        "findings_persisted": total_findings,
    }
