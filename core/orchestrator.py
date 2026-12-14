"""Shared assessment orchestration and scope/authorization preflight service."""

import re
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from authentication.service import record_audit_log
from core.authorization import AuthorizationRequest, ScanProfile, validate_scan_authorization
from core.exceptions import ConflictError, ResourceNotFoundError
from core.scope import ScopePolicy, ScopeRuleSpec
from database.models import Assessment, Project, ScopeRule, Target


def slugify_project_name(name: str) -> str:
    """Generate a URL-safe slug from project name."""
    slug = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")
    return slug or "project"


class AssessmentOrchestrator:
    """Central service used by both GUI API routes and CLI commands."""

    @staticmethod
    def create_project(
        db: Session,
        *,
        name: str,
        client_name: str,
        organization_name: str | None = None,
        description: str | None = None,
        slug: str | None = None,
        actor_id: UUID | None = None,
    ) -> Project:
        resolved_slug = slugify_project_name(slug or name)
        existing = db.scalar(select(Project).where(Project.slug == resolved_slug))
        if existing is not None:
            raise ConflictError(f"Project with slug '{resolved_slug}' already exists.")

        project = Project(
            name=name.strip(),
            slug=resolved_slug,
            client_name=client_name.strip(),
            organization_name=organization_name.strip() if organization_name else None,
            description=description,
            created_by=actor_id,
        )
        db.add(project)
        db.flush()
        record_audit_log(
            db,
            actor_id=actor_id,
            action="project.create",
            resource_type="project",
            resource_id=str(project.id),
            details={"slug": resolved_slug, "client_name": client_name},
        )
        db.commit()
        db.refresh(project)
        return project

    @staticmethod
    def add_scope_rule(
        db: Session,
        *,
        project_id: UUID,
        rule_type: str,
        pattern_type: str,
        pattern: str,
        notes: str | None = None,
        actor_id: UUID | None = None,
    ) -> ScopeRule:
        project = db.get(Project, project_id)
        if project is None:
            raise ResourceNotFoundError(f"Project '{project_id}' not found.")

        rule = ScopeRule(
            project_id=project_id,
            rule_type=rule_type,
            pattern_type=pattern_type,
            pattern=pattern.strip(),
            notes=notes,
        )
        db.add(rule)
        db.flush()
        record_audit_log(
            db,
            actor_id=actor_id,
            action="scope_rule.create",
            resource_type="scope_rule",
            resource_id=str(rule.id),
            details={"project_id": str(project_id), "rule_type": rule_type, "pattern": pattern},
        )
        db.commit()
        db.refresh(rule)
        return rule

    @staticmethod
    def add_target(
        db: Session,
        *,
        project_id: UUID,
        name: str,
        asset_type: str,
        uri_or_identifier: str,
        metadata_json: dict | None = None,
        actor_id: UUID | None = None,
    ) -> Target:
        project = db.get(Project, project_id)
        if project is None:
            raise ResourceNotFoundError(f"Project '{project_id}' not found.")

        target = Target(
            project_id=project_id,
            name=name.strip(),
            asset_type=asset_type,
            uri_or_identifier=uri_or_identifier.strip(),
            metadata_json=metadata_json or {},
        )
        db.add(target)
        db.flush()
        record_audit_log(
            db,
            actor_id=actor_id,
            action="target.create",
            resource_type="target",
            resource_id=str(target.id),
            details={"project_id": str(project_id), "asset_type": asset_type},
        )
        db.commit()
        db.refresh(target)
        return target

    @staticmethod
    def build_project_scope_policy(
        db: Session, project_id: UUID, *, allow_private_networks: bool = False
    ) -> ScopePolicy:
        rules = list(db.scalars(select(ScopeRule).where(ScopeRule.project_id == project_id)))
        specs = [
            ScopeRuleSpec(
                rule_type=r.rule_type,  # type: ignore[arg-type]
                pattern_type=r.pattern_type,  # type: ignore[arg-type]
                pattern=r.pattern,
            )
            for r in rules
        ]
        return ScopePolicy(specs, allow_private_networks=allow_private_networks)

    @classmethod
    def create_assessment(
        cls,
        db: Session,
        *,
        project_id: UUID,
        target_id: UUID,
        name: str,
        assessment_type: str,
        profile: ScanProfile,
        high_impact_authorized: bool,
        authorization_reference: str | None,
        actor_id: UUID | None,
        actor_roles: frozenset[str],
        allow_private_networks: bool = False,
    ) -> Assessment:
        project = db.get(Project, project_id)
        if project is None:
            raise ResourceNotFoundError(f"Project '{project_id}' not found.")

        target = db.get(Target, target_id)
        if target is None or target.project_id != project_id:
            raise ResourceNotFoundError(
                f"Target '{target_id}' not found under project '{project_id}'."
            )

        scope_policy = cls.build_project_scope_policy(
            db, project_id, allow_private_networks=allow_private_networks
        )
        scope_policy.assert_in_scope(target.uri_or_identifier)

        validate_scan_authorization(
            AuthorizationRequest(
                profile=profile,
                high_impact_authorized=high_impact_authorized,
                authorization_reference=authorization_reference,
                actor_roles=actor_roles,
            )
        )

        assessment = Assessment(
            project_id=project_id,
            target_id=target_id,
            name=name.strip(),
            assessment_type=assessment_type,
            profile=profile,
            status="pending",
            high_impact_authorized=high_impact_authorized,
            authorization_reference=authorization_reference,
            authorized_by=actor_id if high_impact_authorized else None,
            created_by=actor_id,
        )
        db.add(assessment)
        db.flush()
        record_audit_log(
            db,
            actor_id=actor_id,
            action="assessment.create",
            resource_type="assessment",
            resource_id=str(assessment.id),
            details={"profile": profile, "assessment_type": assessment_type},
        )
        db.commit()
        db.refresh(assessment)
        return assessment

    @classmethod
    def execute_assessment_sync(
        cls,
        db: Session,
        *,
        assessment_id: UUID,
        actor_roles: frozenset[str],
        selected_scanners: list[str] | None = None,
        options: dict | None = None,
    ) -> dict:
        """Run an assessment through the domain engine, persist evidence & correlated findings."""
        from core.config import get_settings
        from database.base import utc_now
        from database.models import ScanJob
        from scanner_adapters.engine_dispatch import dispatch_domain_assessment

        assessment = db.get(Assessment, assessment_id)
        if assessment is None:
            raise ResourceNotFoundError(f"Assessment '{assessment_id}' not found.")

        target = db.get(Target, assessment.target_id) if assessment.target_id else None
        if target is None:
            raise ResourceNotFoundError("Assessment has no associated target.")

        settings = get_settings()
        scope_policy = cls.build_project_scope_policy(
            db,
            assessment.project_id,
            allow_private_networks=settings.allow_private_network_targets,
        )
        scope_policy.assert_in_scope(target.uri_or_identifier)

        assessment.status = "running"
        assessment.started_at = utc_now()
        assessment.progress_pct = 10
        db.commit()

        result = dispatch_domain_assessment(
            db=db,
            assessment=assessment,
            target=target,
            scope_policy=scope_policy,
            actor_roles=actor_roles,
            selected_scanners=selected_scanners,
            options=options or {},
        )

        failed_jobs = db.query(ScanJob).filter(
            ScanJob.assessment_id == assessment.id, ScanJob.status == "failed"
        ).count()
        completed_jobs = db.query(ScanJob).filter(
            ScanJob.assessment_id == assessment.id, ScanJob.status == "completed"
        ).count()

        assessment.completed_at = utc_now()
        assessment.progress_pct = 100
        if completed_jobs == 0 and failed_jobs > 0:
            assessment.status = "failed"
        else:
            assessment.status = "completed"
        db.commit()
        return result
