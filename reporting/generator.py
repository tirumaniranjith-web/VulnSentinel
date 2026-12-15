"""CERT-In-style VAPT Report Generator supporting DOCX, PDF, JSON, and CSV."""

import csv
import json
from pathlib import Path
from typing import Any

from docx import Document
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Image as RLImage, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from database.base import utc_now
from database.models import Assessment, Finding, Project, ScanJob, ScopeRule
from reporting.contracts import ReportConfig, ReportGenerator

TEMPLATE_TITLES = {
    "web_vapt": "Web Application Vulnerability Assessment & Penetration Testing Report",
    "api_assessment": "API Security Assessment Report",
    "android_vapt": "Android Application Security Assessment Report",
    "ios_vapt": "iOS Application Security Assessment Report",
    "thick_client_assessment": "Thick Client Security Assessment Report",
    "consolidated_vapt": "Consolidated Security Assessment Report",
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def _add_docx_page_number(run) -> None:
    fld_begin = OxmlElement("w:fldChar")
    fld_begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = "PAGE"
    fld_end = OxmlElement("w:fldChar")
    fld_end.set(qn("w:fldCharType"), "end")
    run._r.append(fld_begin)
    run._r.append(instr)
    run._r.append(fld_end)


class CertInStyleReportGenerator(ReportGenerator):
    """Generates editable DOCX, matching PDF, JSON, and CSV from persisted DB data."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def _collect_dataset(self, config: ReportConfig) -> dict[str, Any]:
        project = self.db.get(Project, config.project_id)
        scope_rules = list(self.db.scalars(select(ScopeRule).where(ScopeRule.project_id == config.project_id)))

        finding_stmt = (
            select(Finding)
            .options(selectinload(Finding.evidence_artifacts))
            .where(Finding.project_id == config.project_id)
        )
        if config.target_id:
            finding_stmt = finding_stmt.where(Finding.target_id == config.target_id)
        if config.assessment_id:
            finding_stmt = finding_stmt.where(Finding.assessment_id == config.assessment_id)
        findings = sorted(
            self.db.scalars(finding_stmt),
            key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.title),
        )

        job_stmt = select(ScanJob).join(Assessment).where(Assessment.project_id == config.project_id)
        if config.assessment_id:
            job_stmt = job_stmt.where(ScanJob.assessment_id == config.assessment_id)
        jobs = list(self.db.scalars(job_stmt))

        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
        for f in findings:
            if f.severity in sev_counts:
                sev_counts[f.severity] += 1

        return {
            "project": project,
            "scope_rules": scope_rules,
            "findings": findings,
            "jobs": jobs,
            "severity_counts": sev_counts,
            "generated_at": utc_now().isoformat(),
        }

    def render(self, config: ReportConfig, output_dir: Path) -> Path:
        output_dir.mkdir(parents=True, exist_ok=True)
        dataset = self._collect_dataset(config)
        timestamp = utc_now().strftime("%Y%m%d_%H%M%S")
        stem = f"vulnsentinel_{config.template_type}_{timestamp}"

        if config.format == "json":
            out = output_dir / f"{stem}.json"
            self._render_json(config, dataset, out)
            return out
        if config.format == "csv":
            out = output_dir / f"{stem}.csv"
            self._render_csv(dataset, out)
            return out
        if config.format == "docx":
            out = output_dir / f"{stem}.docx"
            self._render_docx(config, dataset, out)
            return out
        out = output_dir / f"{stem}.pdf"
        self._render_pdf(config, dataset, out)
        return out

    def _render_json(self, config: ReportConfig, dataset: dict[str, Any], out: Path) -> None:
        payload = {
            "report_style": "CERT-In-style VAPT reporting (not an official CERT-In certification)",
            "title": TEMPLATE_TITLES[config.template_type],
            "metadata": config.model_dump(mode="json"),
            "generated_at": dataset["generated_at"],
            "severity_summary": dataset["severity_counts"],
            "scope_rules": [
                {"rule_type": r.rule_type, "pattern_type": r.pattern_type, "pattern": r.pattern}
                for r in dataset["scope_rules"]
            ],
            "findings": [
                {
                    "id": str(f.id),
                    "title": f.title,
                    "severity": f.severity,
                    "validation_status": f.validation_status,
                    "retest_status": f.retest_status,
                    "cvss_v3_score": float(f.cvss_v3_score) if f.cvss_v3_score is not None else None,
                    "cvss_vector": f.cvss_vector,
                    "cwe": f.cwe_id,
                    "cve": f.cve_id,
                    "owasp_category": f.owasp_category,
                    "affected_url_or_component": f.url_or_component or f.affected_asset,
                    "description": f.description,
                    "steps_to_reproduce": f.reproduction_steps,
                    "actual_result": f.actual_result,
                    "expected_result": f.expected_result,
                    "technical_impact": f.technical_impact,
                    "business_impact": f.business_impact,
                    "remediation": f.remediation,
                    "references": f.references,
                }
                for f in dataset["findings"]
            ],
        }
        out.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def _render_csv(self, dataset: dict[str, Any], out: Path) -> None:
        fields = [
            "id", "title", "severity", "validation_status", "retest_status",
            "cvss_v3_score", "cvss_vector", "cwe_id", "cve_id", "owasp_category",
            "affected_asset", "url_or_component", "scanner_source", "remediation",
        ]
        with out.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fields)
            writer.writeheader()
            for f in dataset["findings"]:
                writer.writerow(
                    {
                        "id": str(f.id),
                        "title": f.title,
                        "severity": f.severity,
                        "validation_status": f.validation_status,
                        "retest_status": f.retest_status,
                        "cvss_v3_score": f.cvss_v3_score,
                        "cvss_vector": f.cvss_vector,
                        "cwe_id": f.cwe_id,
                        "cve_id": f.cve_id,
                        "owasp_category": f.owasp_category,
                        "affected_asset": f.affected_asset,
                        "url_or_component": f.url_or_component,
                        "scanner_source": f.scanner_source,
                        "remediation": f.remediation,
                    }
                )

    def _render_docx(self, config: ReportConfig, dataset: dict[str, Any], out: Path) -> None:
        doc = Document()
        section = doc.sections[0]
        header = section.header.paragraphs[0]
        header.text = f"VulnSentinel | {config.client_name} — {config.confidentiality_classification}"
        footer = section.footer.paragraphs[0]
        footer.text = f"CERT-In-style VAPT Report (v{config.report_version}) | Page "
        _add_docx_page_number(footer.add_run())

        if config.logo_path and Path(config.logo_path).is_file():
            doc.add_picture(config.logo_path, width=Inches(1.8))

        doc.add_heading(TEMPLATE_TITLES[config.template_type], level=0)
        doc.add_paragraph(
            f"Client: {config.client_name}\n"
            f"Organization: {config.organization_name}\n"
            f"Assessment Period: {config.assessment_start_date or 'N/A'} to {config.assessment_end_date or 'N/A'}\n"
            f"Version: {config.report_version} | Classification: {config.confidentiality_classification}"
        )
        doc.add_page_break()

        doc.add_heading("1. Document Control & Confidentiality Statement", level=1)
        ctrl = doc.add_table(rows=5, cols=2)
        ctrl.style = "Table Grid"
        rows_data = [
            ("Prepared By", config.prepared_by),
            ("Reviewed By", config.reviewed_by or "Pending Review"),
            ("Report Version", config.report_version),
            ("Classification", config.confidentiality_classification),
            ("Format Standard", "CERT-In-style VAPT structure (non-certifying assessment deliverable)"),
        ]
        for idx, (k, v) in enumerate(rows_data):
            ctrl.rows[idx].cells[0].text = k
            ctrl.rows[idx].cells[1].text = v

        doc.add_paragraph(
            "CONFIDENTIALITY: This document contains sensitive security assessment details and must be "
            "handled in accordance with the recipient organization's information classification policy."
        )

        doc.add_heading("2. Executive Summary & Risk Classification", level=1)
        counts = dataset["severity_counts"]
        doc.add_paragraph(
            f"Total findings recorded: {len(dataset['findings'])} "
            f"(Critical: {counts['critical']}, High: {counts['high']}, Medium: {counts['medium']}, "
            f"Low: {counts['low']}, Informational: {counts['informational']})."
        )

        doc.add_heading("3. Assessment Scope, Methodology, Tools & Limitations", level=1)
        for rule in dataset["scope_rules"]:
            doc.add_paragraph(f"- {rule.rule_type.upper()} ({rule.pattern_type}): {rule.pattern}")
        tools_used = sorted({j.scanner_name for j in dataset["jobs"]}) or ["None executed"]
        doc.add_paragraph(f"Tools Executed: {', '.join(tools_used)}")
        doc.add_paragraph(
            "Limitations: Assessment coverage reflects only the explicitly authorized scope, credentials, "
            "and timeframe documented above."
        )

        doc.add_heading("4. Detailed Technical Findings", level=1)
        if not dataset["findings"]:
            doc.add_paragraph("No vulnerabilities were persisted for the selected project/assessment.")
        for idx, f in enumerate(dataset["findings"], start=1):
            doc.add_heading(f"4.{idx} {f.title} [{f.severity.upper()}]", level=2)
            doc.add_paragraph(
                f"Severity: {f.severity.upper()} | Validation: {f.validation_status} | Retest: {f.retest_status}\n"
                f"CVSS v3.1: {f.cvss_v3_score or 'N/A'} ({f.cvss_vector or 'N/A'})\n"
                f"CWE: {f.cwe_id or 'N/A'} | CVE: {f.cve_id or 'N/A'} | OWASP: {f.owasp_category or 'N/A'}\n"
                f"Affected URL/Component: {f.url_or_component or f.affected_asset}\n"
                f"Description: {f.description}\n"
                f"Steps to Reproduce: {f.reproduction_steps or 'See attached scanner evidence.'}\n"
                f"Actual Result: {f.actual_result or 'Observed vulnerability condition.'}\n"
                f"Expected Result: {f.expected_result or 'Enforce secure validation/control.'}\n"
                f"Technical Impact: {f.technical_impact or 'Security control weakness.'}\n"
                f"Business Impact: {f.business_impact or 'Potential exposure of confidentiality, integrity, or availability.'}\n"
                f"Remediation: {f.remediation or 'Apply defense-in-depth remediation and retest.'}"
            )
            for ev in f.evidence_artifacts:
                if ev.artifact_type == "screenshot" and Path(ev.storage_path).is_file():
                    doc.add_picture(ev.storage_path, width=Inches(4.5))
                else:
                    doc.add_paragraph(f"Evidence [{ev.artifact_type}] SHA-256: {ev.sha256_digest}")

        doc.add_heading("5. Conclusion", level=1)
        doc.add_paragraph("Remediate Critical and High findings within SLA timelines and schedule verification retesting.")
        doc.save(str(out))

    def _render_pdf(self, config: ReportConfig, dataset: dict[str, Any], out: Path) -> None:
        styles = getSampleStyleSheet()
        body = styles["BodyText"]
        h1 = styles["Heading1"]
        h2 = styles["Heading2"]
        title_style = ParagraphStyle("VSTitle", parent=styles["Title"], fontSize=20, spaceAfter=14)

        story: list[Any] = []
        if config.logo_path and Path(config.logo_path).is_file():
            story.append(RLImage(config.logo_path, width=140, height=50))
            story.append(Spacer(1, 12))

        story.append(Paragraph(TEMPLATE_TITLES[config.template_type], title_style))
        story.append(Paragraph(f"<b>Client:</b> {config.client_name}", body))
        story.append(Paragraph(f"<b>Organization:</b> {config.organization_name}", body))
        story.append(Paragraph(f"<b>Prepared By:</b> {config.prepared_by} | <b>Reviewed By:</b> {config.reviewed_by or 'Pending'}", body))
        story.append(Paragraph(f"<b>Classification:</b> {config.confidentiality_classification} | <b>Version:</b> {config.report_version}", body))
        story.append(Paragraph("<i>Note: Prepared using CERT-In-style VAPT structure; does not claim official CERT-In certification.</i>", body))
        story.append(PageBreak())

        story.append(Paragraph("1. Executive Summary & Vulnerability Counts", h1))
        c = dataset["severity_counts"]
        summary_tbl = Table(
            [
                ["Critical", "High", "Medium", "Low", "Informational"],
                [str(c["critical"]), str(c["high"]), str(c["medium"]), str(c["low"]), str(c["informational"])],
            ]
        )
        summary_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ]
            )
        )
        story.append(summary_tbl)
        story.append(Spacer(1, 14))

        story.append(Paragraph("2. Detailed Technical Findings", h1))
        if not dataset["findings"]:
            story.append(Paragraph("No findings recorded for the selected project/assessment.", body))
        for idx, f in enumerate(dataset["findings"], start=1):
            story.append(Paragraph(f"2.{idx} {f.title} [{f.severity.upper()}]", h2))
            story.append(Paragraph(f"<b>Affected:</b> {f.url_or_component or f.affected_asset}", body))
            story.append(Paragraph(f"<b>CVSS v3.1:</b> {f.cvss_v3_score or 'N/A'} | <b>CWE:</b> {f.cwe_id or 'N/A'} | <b>CVE:</b> {f.cve_id or 'N/A'}", body))
            story.append(Paragraph(f"<b>Description:</b> {f.description}", body))
            story.append(Paragraph(f"<b>Remediation:</b> {f.remediation or 'Apply recommended remediation.'}", body))
            for ev in f.evidence_artifacts:
                ev_path = Path(ev.storage_path)
                if ev.artifact_type == "screenshot" and ev_path.is_file():
                    try:
                        img = RLImage(str(ev_path), width=420, height=240, kind="proportional")
                        story.append(Spacer(1, 4))
                        story.append(img)
                        story.append(Paragraph(f"<i>Evidence Screenshot ({ev_path.name}, SHA-256: {ev.sha256_digest[:16]})</i>", body))
                    except Exception:
                        story.append(Paragraph(f"<b>Evidence Screenshot:</b> {ev_path.name} (SHA-256: {ev.sha256_digest[:16]})", body))
                else:
                    story.append(Paragraph(f"<b>Evidence [{ev.artifact_type}]:</b> SHA-256 {ev.sha256_digest[:16]}", body))
            story.append(Spacer(1, 8))

        def _footer(canvas, doc_obj):
            canvas.saveState()
            canvas.setFont("Helvetica", 8)
            canvas.drawString(40, 25, f"VulnSentinel | {config.client_name} | {config.confidentiality_classification}")
            canvas.drawRightString(A4[0] - 40, 25, f"Page {doc_obj.page}")
            canvas.restoreState()

        doc = SimpleDocTemplate(str(out), pagesize=A4, title=TEMPLATE_TITLES[config.template_type])
        doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
