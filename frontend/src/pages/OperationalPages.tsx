import { FormEvent, useEffect, useState } from "react";
import { apiClient, EvidenceItem, ReportItem, ScannerStatus, TargetOverviewItem } from "../api/client";

export function ScannersPage({
  scanners,
  onRefresh,
  onError,
}: {
  scanners: ScannerStatus[];
  onRefresh: () => void;
  onError: (msg: string) => void;
}) {
  const handleSync = async () => {
    try {
      await apiClient.syncScanners();
      onRefresh();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Sync failed");
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex justify-between items-center">
        <p className="text-xs text-slate-500">
          Every scanner listed as <strong>ready</strong> runs automatically during matching assessments.
        </p>
        <button onClick={() => void handleSync()} className="px-4 py-2 rounded-lg bg-emerald-600 text-white text-xs font-medium">
          Probe & Sync Scanner Inventory
        </button>
      </div>
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <table className="w-full text-sm text-left">
          <thead className="bg-slate-50 dark:bg-slate-800/50 text-xs uppercase text-slate-500">
            <tr>
              <th className="px-4 py-3">Scanner</th>
              <th className="px-4 py-3">Category</th>
              <th className="px-4 py-3">Mode</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Version / Diagnostic</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
            {scanners.map((s) => (
              <tr key={s.name}>
                <td className="px-4 py-3 font-medium">{s.display_name}</td>
                <td className="px-4 py-3">{s.category}</td>
                <td className="px-4 py-3 font-mono text-xs">{s.execution_mode}</td>
                <td className="px-4 py-3">
                  <span className={`px-2 py-0.5 rounded text-xs font-medium ${s.available ? "bg-emerald-500/15 text-emerald-400" : "bg-amber-500/15 text-amber-400"}`}>
                    {s.status}
                  </span>
                </td>
                <td className="px-4 py-3 text-xs text-slate-500 dark:text-slate-400">{s.version || s.message}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function EvidencePage({ evidence }: { evidence: EvidenceItem[] }) {
  return (
    <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
      <table className="w-full text-sm text-left">
        <thead className="bg-slate-50 dark:bg-slate-800/50 text-xs uppercase text-slate-500">
          <tr>
            <th className="px-4 py-3">Type</th>
            <th className="px-4 py-3">SHA-256</th>
            <th className="px-4 py-3">Size (Bytes)</th>
            <th className="px-4 py-3">Action</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
          {evidence.length === 0 ? (
            <tr>
              <td colSpan={4} className="px-4 py-8 text-center text-slate-500">No evidence artifacts collected yet.</td>
            </tr>
          ) : (
            evidence.map((e) => (
              <tr key={e.id}>
                <td className="px-4 py-3 font-medium">{e.artifact_type}</td>
                <td className="px-4 py-3 font-mono text-xs">{e.sha256_digest.slice(0, 16)}...</td>
                <td className="px-4 py-3 text-xs">{e.size_bytes}</td>
                <td className="px-4 py-3 text-xs">
                  <a href={`${apiClient.baseUrl}/api/v1/evidence/${e.id}/download`} target="_blank" rel="noreferrer" className="text-emerald-400 hover:underline">
                    Download
                  </a>
                </td>
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  );
}

export function ReportingPage({
  targets,
  reports,
  onChanged,
  onError,
}: {
  targets: TargetOverviewItem[];
  reports: ReportItem[];
  onChanged: () => void;
  onError: (msg: string) => void;
}) {
  const [targetId, setTargetId] = useState("");
  const [templateType, setTemplateType] = useState("consolidated_vapt");
  const [format, setFormat] = useState("pdf");
  const [clientName, setClientName] = useState("Assessment Client");
  const [orgName, setOrgName] = useState("VulnSentinel Security");
  const [preparedBy, setPreparedBy] = useState("Security Assessor");

  useEffect(() => {
    if (!targetId && targets.length > 0) setTargetId(targets[0].id);
  }, [targets, targetId]);

  const handleGenerate = async (e: FormEvent) => {
    e.preventDefault();
    const targetObj = targets.find((t) => t.id === targetId);
    if (!targetObj) {
      onError("Run at least one scan before generating a report.");
      return;
    }
    try {
      await apiClient.generateReport({
        project_id: targetObj.project_id,
        target_id: targetObj.id,
        template_type: templateType,
        format,
        client_name: clientName,
        organization_name: orgName,
        prepared_by: preparedBy,
      });
      onChanged();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Report generation failed");
    }
  };

  return (
    <div className="space-y-6">
      <form onSubmit={(e) => void handleGenerate(e)} className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 grid grid-cols-1 md:grid-cols-3 gap-4">
        <select value={targetId} onChange={(e) => setTargetId(e.target.value)} className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm">
          {targets.map((t) => (
            <option key={t.id} value={t.id}>{t.uri_or_identifier} ({t.finding_count} findings)</option>
          ))}
        </select>
        <select value={templateType} onChange={(e) => setTemplateType(e.target.value)} className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm">
          <option value="web_vapt">Web Application VAPT</option>
          <option value="api_assessment">API Security Assessment</option>
          <option value="android_vapt">Android Application VAPT</option>
          <option value="ios_vapt">iOS Application VAPT</option>
          <option value="thick_client_assessment">Thick Client Security Assessment</option>
          <option value="consolidated_vapt">Consolidated Security Assessment</option>
        </select>
        <select value={format} onChange={(e) => setFormat(e.target.value)} className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm">
          <option value="pdf">PDF (With Embedded Screenshots)</option>
          <option value="docx">DOCX (Editable With Screenshots)</option>
          <option value="json">JSON</option>
          <option value="csv">CSV</option>
        </select>
        <input value={clientName} onChange={(e) => setClientName(e.target.value)} placeholder="Client Name" required className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm" />
        <input value={orgName} onChange={(e) => setOrgName(e.target.value)} placeholder="Organization" required className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm" />
        <input value={preparedBy} onChange={(e) => setPreparedBy(e.target.value)} placeholder="Prepared By" required className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm" />
        <button type="submit" className="md:col-span-3 py-2 rounded-lg bg-emerald-600 text-white text-sm font-medium">
          Generate CERT-In-Style Report
        </button>
      </form>

      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <table className="w-full text-sm text-left">
          <thead className="bg-slate-50 dark:bg-slate-800/50 text-xs uppercase text-slate-500">
            <tr>
              <th className="px-4 py-3">Title</th>
              <th className="px-4 py-3">Template</th>
              <th className="px-4 py-3">Format</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Download</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
            {reports.map((r) => (
              <tr key={r.id}>
                <td className="px-4 py-3 font-medium">{r.title}</td>
                <td className="px-4 py-3 text-xs">{r.template_type}</td>
                <td className="px-4 py-3 uppercase text-xs">{r.format}</td>
                <td className="px-4 py-3 text-xs">{r.status}</td>
                <td className="px-4 py-3 text-xs">
                  <a href={`${apiClient.baseUrl}/api/v1/reports/${r.id}/download`} target="_blank" rel="noreferrer" className="text-emerald-400 hover:underline">
                    Download
                  </a>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
