import { ChangeEvent, useEffect, useState } from "react";
import { FileText, ImagePlus } from "lucide-react";
import { apiClient, FindingDetail, FindingItem, TargetOverviewItem } from "../api/client";

export function ResultsByTargetPage({
  targets,
  selectedTargetId,
  onSelectTarget,
  onChanged,
  onError,
}: {
  targets: TargetOverviewItem[];
  selectedTargetId: string | null;
  onSelectTarget: (id: string) => void;
  onChanged: () => void;
  onError: (msg: string) => void;
}) {
  const activeTarget = targets.find((t) => t.id === selectedTargetId) ?? targets[0] ?? null;
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [selected, setSelected] = useState<FindingDetail | null>(null);
  const [reportBusy, setReportBusy] = useState(false);

  const loadTargetFindings = async (targetId: string) => {
    try {
      const list = await apiClient.getFindings({ target_id: targetId });
      setFindings(list);
      if (list.length > 0) {
        setSelected(await apiClient.getFindingDetail(list[0].id));
      } else {
        setSelected(null);
      }
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to load findings");
    }
  };

  useEffect(() => {
    if (activeTarget) {
      void loadTargetFindings(activeTarget.id);
    } else {
      setFindings([]);
      setSelected(null);
    }
  }, [activeTarget?.id]);

  const handleScreenshotUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file || !selected) return;
    try {
      await apiClient.uploadFindingScreenshot(selected.id, file);
      setSelected(await apiClient.getFindingDetail(selected.id));
      onChanged();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Screenshot upload failed");
    } finally {
      e.target.value = "";
    }
  };

  const handleQuickReport = async (format: "pdf" | "docx") => {
    if (!activeTarget) return;
    setReportBusy(true);
    try {
      const rep = await apiClient.generateReport({
        project_id: activeTarget.project_id,
        target_id: activeTarget.id,
        template_type: "consolidated_vapt",
        format,
        client_name: activeTarget.name,
        organization_name: "VulnSentinel Assessment",
        prepared_by: "Security Assessor",
      });
      window.open(`${apiClient.baseUrl}/api/v1/reports/${rep.id}/download`, "_blank");
      onChanged();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Report generation failed");
    } finally {
      setReportBusy(false);
    }
  };

  const sevCounts = {
    critical: findings.filter((f) => f.severity === "critical").length,
    high: findings.filter((f) => f.severity === "high").length,
    medium: findings.filter((f) => f.severity === "medium").length,
    low: findings.filter((f) => f.severity === "low").length,
    informational: findings.filter((f) => f.severity === "informational").length,
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
      {/* Left: Scanned Targets / URLs */}
      <div className="lg:col-span-3 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-2">
        <h3 className="text-xs font-semibold uppercase text-slate-500">Scanned URLs & Apps</h3>
        {targets.length === 0 ? (
          <p className="text-xs text-slate-500">No targets scanned yet.</p>
        ) : (
          <div className="space-y-1.5">
            {targets.map((t) => (
              <button
                key={t.id}
                onClick={() => onSelectTarget(t.id)}
                className={`w-full text-left p-2.5 rounded-lg border text-xs ${
                  activeTarget?.id === t.id
                    ? "border-emerald-500 bg-emerald-500/10"
                    : "border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/40"
                }`}
              >
                <div className="font-semibold truncate">{t.uri_or_identifier}</div>
                <div className="flex justify-between text-[11px] text-slate-500 mt-1">
                  <span className="uppercase">{t.asset_type}</span>
                  <span>{t.finding_count} findings</span>
                </div>
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Middle: Total Findings List for Selected Target */}
      <div className="lg:col-span-5 space-y-4">
        {activeTarget && (
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="text-sm font-semibold break-all">{activeTarget.uri_or_identifier}</div>
                <div className="text-xs text-slate-500">
                  Total Findings: <strong>{findings.length}</strong> (C:{sevCounts.critical} H:{sevCounts.high} M:{sevCounts.medium} L:{sevCounts.low} I:{sevCounts.informational})
                </div>
              </div>
              <div className="flex gap-2">
                <button
                  onClick={() => void handleQuickReport("pdf")}
                  disabled={reportBusy}
                  className="flex items-center gap-1 px-2.5 py-1.5 rounded bg-emerald-600 text-white text-xs font-medium"
                >
                  <FileText className="w-3.5 h-3.5" />
                  PDF Report
                </button>
                <button
                  onClick={() => void handleQuickReport("docx")}
                  disabled={reportBusy}
                  className="flex items-center gap-1 px-2.5 py-1.5 rounded border border-slate-300 dark:border-slate-700 text-xs font-medium"
                >
                  DOCX
                </button>
              </div>
            </div>
          </div>
        )}

        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 dark:bg-slate-800/50 uppercase text-slate-500">
              <tr>
                <th className="px-3 py-2.5">Severity</th>
                <th className="px-3 py-2.5">Finding</th>
                <th className="px-3 py-2.5">Tools</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {findings.length === 0 ? (
                <tr>
                  <td colSpan={3} className="px-4 py-8 text-center text-slate-500">
                    No findings recorded for this target yet.
                  </td>
                </tr>
              ) : (
                findings.map((f) => (
                  <tr
                    key={f.id}
                    onClick={() => void apiClient.getFindingDetail(f.id).then(setSelected)}
                    className={`cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/40 ${
                      selected?.id === f.id ? "bg-emerald-500/10" : ""
                    }`}
                  >
                    <td className="px-3 py-2.5 font-semibold uppercase">{f.severity}</td>
                    <td className="px-3 py-2.5 font-medium">{f.title}</td>
                    <td className="px-3 py-2.5">
                      {(f.corroborated_by?.length ? f.corroborated_by : [f.scanner_source]).join(" + ")}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Right: Deep-Dive + Screenshot Upload/Preview */}
      <div className="lg:col-span-4 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-3">
        {!selected ? (
          <p className="text-xs text-slate-500">Select a finding to inspect evidence & attach screenshots.</p>
        ) : (
          <>
            <div>
              <div className="text-[11px] uppercase text-slate-500">
                {selected.severity} • {selected.cwe_id || "No CWE"} • CVSS {selected.cvss_v3_score ?? "N/A"}
              </div>
              <h4 className="text-sm font-semibold mt-1">{selected.title}</h4>
              <p className="text-xs text-slate-400 break-all mt-1">{selected.url_or_component || selected.affected_asset}</p>
            </div>
            <p className="text-xs">{selected.description}</p>
            {selected.reproduction_steps && (
              <pre className="p-2 rounded bg-slate-950 text-slate-200 text-[11px] overflow-x-auto whitespace-pre-wrap">
                {selected.reproduction_steps}
              </pre>
            )}
            {selected.remediation && (
              <p className="text-xs"><strong>Remediation:</strong> {selected.remediation}</p>
            )}

            <div className="pt-2 border-t border-slate-200 dark:border-slate-800 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold">
                  Screenshots & Evidence ({selected.evidence_artifacts.length})
                </span>
                <label className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-600 text-white text-xs cursor-pointer">
                  <ImagePlus className="w-3.5 h-3.5" />
                  Add Screenshot
                  <input type="file" accept="image/*" onChange={(e) => void handleScreenshotUpload(e)} className="hidden" />
                </label>
              </div>
              {selected.evidence_artifacts.map((ev) => (
                <div key={ev.id} className="space-y-1">
                  {ev.artifact_type === "screenshot" ? (
                    <img
                      src={`${apiClient.baseUrl}/api/v1/evidence/${ev.id}/download`}
                      alt="Evidence screenshot"
                      className="rounded border border-slate-300 dark:border-slate-700 max-h-40 object-contain"
                    />
                  ) : (
                    <a
                      href={`${apiClient.baseUrl}/api/v1/evidence/${ev.id}/download`}
                      target="_blank"
                      rel="noreferrer"
                      className="block text-xs text-emerald-500 hover:underline"
                    >
                      Download {ev.artifact_type} ({ev.size_bytes}B)
                    </a>
                  )}
                </div>
              ))}
            </div>
          </>
        )}
      </div>
    </div>
  );
}
