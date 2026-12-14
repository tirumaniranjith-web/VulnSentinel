"""Unified `vulnsentinel` CLI sharing core, database, and scanner orchestration."""

from datetime import date
from pathlib import Path
from typing import Optional
from uuid import UUID

import typer
from rich.console import Console
from rich.table import Table
from sqlalchemy import select

from core.api.v1.health import check_database, check_redis
from core.config import get_settings
from core.orchestrator import AssessmentOrchestrator
from database.init_db import init_database
from database.models import Finding, Project, Target
from database.session import SessionLocal
from reporting.contracts import ReportConfig
from reporting.generator import CertInStyleReportGenerator
from scanner_adapters.docker_runner import DockerRunner
from scanner_adapters.registry import get_scanner_registry

app = typer.Typer(
    name="vulnsentinel",
    help="VulnSentinel — Intelligent Vulnerability Assessment & Security Automation Platform",
    no_args_is_help=True,
)
system_app = typer.Typer(help="System health and diagnostics.")
tools_app = typer.Typer(help="External scanner availability checks.")
db_app = typer.Typer(help="Database initialization and maintenance.")
project_app = typer.Typer(help="Project management.")
target_app = typer.Typer(help="Target registration.")
scope_app = typer.Typer(help="Scope rule management.")
web_app = typer.Typer(help="Web application security assessments.")
api_app = typer.Typer(help="API security assessments.")
mobile_app = typer.Typer(help="Mobile (Android/iOS) security assessments.")
thick_app = typer.Typer(help="Thick client security assessments.")
findings_app = typer.Typer(help="Vulnerability findings queries.")
report_app = typer.Typer(help="CERT-In-style VAPT report generation.")

app.add_typer(system_app, name="system")
app.add_typer(tools_app, name="tools")
app.add_typer(db_app, name="db")
app.add_typer(project_app, name="project")
app.add_typer(target_app, name="target")
app.add_typer(scope_app, name="scope")
app.add_typer(web_app, name="web")
app.add_typer(api_app, name="api")
app.add_typer(mobile_app, name="mobile")
app.add_typer(thick_app, name="thickclient")
app.add_typer(findings_app, name="findings")
app.add_typer(report_app, name="report")

console = Console()


@system_app.command("health")
def system_health() -> None:
    """Check database, Redis, Docker daemon, and storage readiness."""
    settings = get_settings()
    settings.ensure_directories()

    with SessionLocal() as db:
        db_status = check_database(db)
    redis_status = check_redis(settings.redis_url)
    docker_ok, docker_msg = DockerRunner.is_daemon_available()

    table = Table(title="VulnSentinel System Health")
    table.add_column("Component", style="cyan")
    table.add_column("Status")
    table.add_column("Details")

    table.add_row(
        "Database",
        "[green]HEALTHY[/green]" if db_status["healthy"] else "[red]UNAVAILABLE[/red]",
        str(db_status["detail"]),
    )
    table.add_row(
        "Redis",
        "[green]HEALTHY[/green]" if redis_status["healthy"] else "[yellow]UNAVAILABLE[/yellow]",
        str(redis_status["detail"]),
    )
    table.add_row(
        "Docker",
        "[green]READY[/green]" if docker_ok else "[yellow]UNAVAILABLE[/yellow]",
        docker_msg,
    )
    table.add_row("Artifacts Dir", "[green]READY[/green]", str(settings.artifact_storage_dir.resolve()))
    console.print(table)


@tools_app.command("check")
def tools_check() -> None:
    """Probe real installation status of all registered external security tools."""
    statuses = get_scanner_registry().probe_all()
    table = Table(title="VulnSentinel Scanner Availability")
    table.add_column("Tool", style="cyan")
    table.add_column("Category")
    table.add_column("Mode")
    table.add_column("Status")
    table.add_column("Version / Message")

    for item in statuses:
        badge = "[green]READY[/green]" if item.available else f"[red]{item.status.upper()}[/red]"
        table.add_row(item.display_name, item.category, item.execution_mode, badge, item.version or item.message)

    console.print(table)


@db_app.command("init")
def db_init() -> None:
    """Initialize database tables and seed default RBAC roles and bootstrap admin."""
    init_database()
    console.print("[green]Database schema initialized and RBAC roles seeded.[/green]")


@project_app.command("create")
def project_create(
    name: str = typer.Option(..., "--name", "-n", help="Project display name"),
    client: str = typer.Option(..., "--client", "-c", help="Client name"),
    organization: Optional[str] = typer.Option(None, "--org", help="Organization name"),
    description: Optional[str] = typer.Option(None, "--desc", help="Project description"),
) -> None:
    """Create a new assessment project in the database."""
    with SessionLocal() as db:
        project = AssessmentOrchestrator.create_project(
            db, name=name, client_name=client, organization_name=organization, description=description
        )
        console.print(f"[green]Created project[/green] {project.name} (id={project.id}, slug={project.slug})")


@project_app.command("list")
def project_list() -> None:
    """List persisted assessment projects."""
    with SessionLocal() as db:
        projects = list(db.scalars(select(Project).order_by(Project.created_at.desc())))

    table = Table(title="Projects")
    table.add_column("ID")
    table.add_column("Name", style="cyan")
    table.add_column("Client")
    table.add_column("Status")
    for proj in projects:
        table.add_row(str(proj.id), proj.name, proj.client_name, proj.status)
    console.print(table)


@scope_app.command("add")
def scope_add(
    project_id: UUID = typer.Option(..., "--project-id", help="Project UUID"),
    rule_type: str = typer.Option("include", "--rule-type", help="include | exclude"),
    pattern_type: str = typer.Option("domain", "--pattern-type", help="domain | cidr | url_prefix | package_id | file_hash"),
    pattern: str = typer.Option(..., "--pattern", help="Scope pattern"),
) -> None:
    """Add an include or exclude scope rule to a project."""
    with SessionLocal() as db:
        rule = AssessmentOrchestrator.add_scope_rule(
            db, project_id=project_id, rule_type=rule_type, pattern_type=pattern_type, pattern=pattern
        )
        console.print(f"[green]Added scope rule[/green] {rule.rule_type} {rule.pattern_type}={rule.pattern}")


@target_app.command("add")
def target_add(
    project_id: UUID = typer.Option(..., "--project-id", help="Project UUID"),
    name: str = typer.Option(..., "--name", help="Target name"),
    asset_type: str = typer.Option("web", "--asset-type", help="web | api | android | ios | thick_client"),
    identifier: str = typer.Option(..., "--identifier", help="Target URL, package ID, or file path"),
) -> None:
    """Register a target under a project."""
    with SessionLocal() as db:
        target = AssessmentOrchestrator.add_target(
            db, project_id=project_id, name=name, asset_type=asset_type, uri_or_identifier=identifier
        )
        console.print(f"[green]Added target[/green] {target.name} (id={target.id})")


def _run_cli_scan(
    *,
    project_id: UUID,
    target_id: UUID,
    assessment_type: str,
    name: str,
    profile: str,
    scanners: Optional[str],
    high_impact_authorized: bool,
    auth_ref: Optional[str],
) -> None:
    settings = get_settings()
    scanner_list = [s.strip() for s in scanners.split(",") if s.strip()] if scanners else None
    with SessionLocal() as db:
        assessment = AssessmentOrchestrator.create_assessment(
            db,
            project_id=project_id,
            target_id=target_id,
            name=name,
            assessment_type=assessment_type,
            profile=profile,  # type: ignore[arg-type]
            high_impact_authorized=high_impact_authorized,
            authorization_reference=auth_ref,
            actor_id=None,
            actor_roles=frozenset({"admin"}),
            allow_private_networks=settings.allow_private_network_targets,
        )
        result = AssessmentOrchestrator.execute_assessment_sync(
            db,
            assessment_id=assessment.id,
            actor_roles=frozenset({"admin"}),
            selected_scanners=scanner_list,
        )
    console.print(
        f"[green]Assessment finished[/green] id={assessment.id} status={result.get('status')} "
        f"findings={result.get('findings_persisted', 0)}"
    )


@web_app.command("scan")
def web_scan(
    project_id: UUID = typer.Option(..., "--project-id"),
    target_id: UUID = typer.Option(..., "--target-id"),
    name: str = typer.Option("CLI Web Scan", "--name"),
    profile: str = typer.Option("standard", "--profile", help="quick | standard | deep"),
    scanners: Optional[str] = typer.Option(None, "--scanners", help="Comma-separated scanner names"),
    authorize_high_impact: bool = typer.Option(False, "--authorize-high-impact"),
    auth_ref: Optional[str] = typer.Option(None, "--auth-ref"),
) -> None:
    """Execute a Web Application security assessment."""
    _run_cli_scan(
        project_id=project_id,
        target_id=target_id,
        assessment_type="web",
        name=name,
        profile=profile,
        scanners=scanners,
        high_impact_authorized=authorize_high_impact,
        auth_ref=auth_ref,
    )


@api_app.command("scan")
def api_scan(
    project_id: UUID = typer.Option(..., "--project-id"),
    target_id: UUID = typer.Option(..., "--target-id"),
    name: str = typer.Option("CLI API Scan", "--name"),
    profile: str = typer.Option("standard", "--profile"),
    scanners: Optional[str] = typer.Option(None, "--scanners"),
    authorize_high_impact: bool = typer.Option(False, "--authorize-high-impact"),
    auth_ref: Optional[str] = typer.Option(None, "--auth-ref"),
) -> None:
    """Execute an API security assessment."""
    _run_cli_scan(
        project_id=project_id,
        target_id=target_id,
        assessment_type="api",
        name=name,
        profile=profile,
        scanners=scanners,
        high_impact_authorized=authorize_high_impact,
        auth_ref=auth_ref,
    )


@mobile_app.command("scan")
def mobile_scan(
    project_id: UUID = typer.Option(..., "--project-id"),
    target_id: UUID = typer.Option(..., "--target-id"),
    platform: str = typer.Option("android", "--platform", help="android | ios"),
    name: str = typer.Option("CLI Mobile Scan", "--name"),
    scanners: Optional[str] = typer.Option(None, "--scanners"),
) -> None:
    """Execute an Android or iOS mobile application assessment."""
    atype = "android" if platform.lower() == "android" else "ios"
    _run_cli_scan(
        project_id=project_id,
        target_id=target_id,
        assessment_type=atype,
        name=name,
        profile="standard",
        scanners=scanners,
        high_impact_authorized=False,
        auth_ref=None,
    )


@thick_app.command("scan")
def thickclient_scan(
    project_id: UUID = typer.Option(..., "--project-id"),
    target_id: UUID = typer.Option(..., "--target-id"),
    name: str = typer.Option("CLI Thick Client Scan", "--name"),
    scanners: Optional[str] = typer.Option(None, "--scanners"),
) -> None:
    """Execute a Thick Client binary security assessment."""
    _run_cli_scan(
        project_id=project_id,
        target_id=target_id,
        assessment_type="thick_client",
        name=name,
        profile="standard",
        scanners=scanners,
        high_impact_authorized=False,
        auth_ref=None,
    )


@app.command("scan-all")
def scan_all(
    project_id: UUID = typer.Option(..., "--project-id"),
    profile: str = typer.Option("standard", "--profile"),
) -> None:
    """Run assessments across all active targets in a project."""
    with SessionLocal() as db:
        targets = list(db.scalars(select(Target).where(Target.project_id == project_id, Target.is_active.is_(True))))
    if not targets:
        console.print("[yellow]No active targets registered for this project.[/yellow]")
        return
    for tgt in targets:
        _run_cli_scan(
            project_id=project_id,
            target_id=tgt.id,
            assessment_type=tgt.asset_type,
            name=f"Batch {tgt.asset_type} - {tgt.name}",
            profile=profile,
            scanners=None,
            high_impact_authorized=False,
            auth_ref=None,
        )


@findings_app.command("list")
def findings_list(
    project_id: Optional[UUID] = typer.Option(None, "--project-id"),
    severity: Optional[str] = typer.Option(None, "--severity"),
) -> None:
    """List persisted vulnerability findings."""
    with SessionLocal() as db:
        stmt = select(Finding).order_by(Finding.detected_at.desc())
        if project_id:
            stmt = stmt.where(Finding.project_id == project_id)
        if severity:
            stmt = stmt.where(Finding.severity == severity)
        items = list(db.scalars(stmt))

    table = Table(title="Vulnerability Findings")
    table.add_column("ID")
    table.add_column("Severity")
    table.add_column("Status")
    table.add_column("Title", style="cyan")
    table.add_column("Scanner")
    for item in items:
        table.add_row(str(item.id)[:8], item.severity.upper(), item.validation_status, item.title, item.scanner_source)
    console.print(table)


@report_app.command("generate")
def report_generate(
    project_id: UUID = typer.Option(..., "--project-id"),
    assessment_id: Optional[UUID] = typer.Option(None, "--assessment-id"),
    template_type: str = typer.Option("consolidated_vapt", "--template"),
    fmt: str = typer.Option("pdf", "--format", help="docx | pdf | json | csv"),
    client_name: str = typer.Option(..., "--client"),
    org_name: str = typer.Option("Security Team", "--org"),
    prepared_by: str = typer.Option("VulnSentinel Assessor", "--prepared-by"),
    output_dir: Optional[Path] = typer.Option(None, "--out"),
) -> None:
    """Generate a CERT-In-style VAPT report from actual assessment data."""
    settings = get_settings()
    settings.ensure_directories()
    out = output_dir or settings.report_storage_dir
    cfg = ReportConfig(
        project_id=project_id,
        assessment_id=assessment_id,
        template_type=template_type,  # type: ignore[arg-type]
        format=fmt,  # type: ignore[arg-type]
        client_name=client_name,
        organization_name=org_name,
        assessment_start_date=date.today(),
        assessment_end_date=date.today(),
        prepared_by=prepared_by,
    )
    with SessionLocal() as db:
        path = CertInStyleReportGenerator(db).render(cfg, out)
    console.print(f"[green]Generated report:[/green] {path}")


if __name__ == "__main__":
    app()
