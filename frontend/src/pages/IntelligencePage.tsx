import { ChangeEvent, useState } from "react";
import { apiClient, AssessmentItem, FindingDetail, FindingItem } from "../api/client";

export function IntelligencePage({
  token,
  assessments,
  findings,
  onChanged,
  onError,
}: {
  token: string;
  assessments: AssessmentItem[];
  findings: FindingItem[];
  onChanged: () => void;
  onError: (msg: string) => void;
}) {
  const [selected, setSelected] = useState<FindingDetail | null>(null);
  const [commentBody, setCommentBody] = useState("");
  const [importAssessmentId, setImportAssessmentId] = useState(assessments[0]?.id ?? "");
  const [importMsg, setImportMsg] = useState<string | null>(null);

  const handleBurpUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    const targetAssess = assessments.find((a) => a.id === (importAssessmentId || assessments[0]?.id));
    if (!file || !targetAssess) {
      onError("Select an assessment before importing Burp XML.");
      return;
    }
    try {
      const res = await apiClient.importBurpXml(token, targetAssess.project_id, targetAssess.id, file);
      setImportMsg(`Imported ${res.imported_findings} Burp Suite finding(s) & correlated.`);
      onChanged();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Burp XML import failed");
    } finally {
      e.target.value = "";
    }
  };

  const openDeepDive = async (id: string) => {
    try {
      setSelected(await apiClient.getFindingDetail(token, id));
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to load finding details");
    }
  };

  const handleStatusChange = async (id: string, status: string) => {
    try {
      await apiClient.updateFindingStatus(token, id, status);
      await openDeepDive(id);
      onChanged();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to update status");
    }
  };

  const handleRetest = async (id: string, retestStatus: string) => {
    try {
      await apiClient.retestFinding(token, id, retestStatus);
      await openDeepDive(id);
      onChanged();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to record retest");
    }
  };

  const handleAddComment = async () => {
    if (!selected || !commentBody.trim()) return;
    try {
      await apiClient.addFindingComment(token, selected.id, commentBody);
      setCommentBody("");
      await openDeepDive(selected.id);
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to add comment");
    }
  };

  return (
    <div className="space-y-4">
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 flex flex-wrap items-center gap-3 text-xs">
        <span className="font-semibold">Import Burp Suite XML for Accuracy Correlation:</span>
        <select
          value={importAssessmentId || assessments[0]?.id || ""}
          onChange={(e) => setImportAssessmentId(e.target.value)}
          className="px-2.5 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
        >
          {assessments.map((a) => (
            <option key={a.id} value={a.id}>{a.name} ({a.assessment_type})</option>
          ))}
        </select>
        <label className="px-3 py-1.5 rounded bg-emerald-600 text-white cursor-pointer font-medium">
          Upload Burp XML
          <input type="file" accept=".xml" onChange={(e) => void handleBurpUpload(e)} className="hidden" />
        </label>
        {importMsg && <span className="text-emerald-400">{importMsg}</span>}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      <div className="lg:col-span-2 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <table className="w-full text-sm text-left">
          <thead className="bg-slate-50 dark:bg-slate-800/50 text-xs uppercase text-slate-500">
            <tr>
              <th className="px-4 py-3">Severity</th>
              <th className="px-4 py-3">Title</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Confidence</th>
              <th className="px-4 py-3">Source</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
            {findings.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                  No vulnerability findings persisted yet.
                </td>
              </tr>
            ) : (
              findings.map((f) => (
                <tr
                  key={f.id}
                  onClick={() => void openDeepDive(f.id)}
                  className="cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/40"
                >
                  <td className="px-4 py-3 font-semibold uppercase text-xs">{f.severity}</td>
                  <td className="px-4 py-3 font-medium">{f.title}</td>
                  <td className="px-4 py-3 text-xs">{f.validation_status}</td>
                  <td className="px-4 py-3 text-xs">{f.confidence}%</td>
                  <td className="px-4 py-3 text-xs">
                    {(f.corroborated_by && f.corroborated_by.length > 0 ? f.corroborated_by : [f.scanner_source]).join(" + ")}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Vulnerability Deep-Dive */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
        {!selected ? (
          <p className="text-sm text-slate-500">Select a finding to open Vulnerability Deep-Dive.</p>
        ) : (
          <>
            <div>
              <div className="text-xs uppercase text-slate-500">
                {selected.severity} • {selected.scanner_source} • {selected.analysis_mode}
              </div>
              <h3 className="text-base font-semibold mt-1">{selected.title}</h3>
              <p className="text-xs text-slate-400 mt-1 break-all">{selected.url_or_component || selected.affected_asset}</p>
            </div>

            <div className="grid grid-cols-2 gap-2 text-xs">
              <div className="p-2 rounded bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                CVSS v3.1: <strong>{selected.cvss_v3_score ?? "N/A"}</strong>
              </div>
              <div className="p-2 rounded bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                CWE / CVE: <strong>{selected.cwe_id || "—"} {selected.cve_id ? `/ ${selected.cve_id}` : ""}</strong>
              </div>
            </div>

            <div className="text-xs space-y-2">
              <p><strong>Description:</strong> {selected.description}</p>
              {selected.reproduction_steps && <p><strong>Reproduction:</strong> {selected.reproduction_steps}</p>}
              {selected.technical_impact && <p><strong>Technical Impact:</strong> {selected.technical_impact}</p>}
              {selected.business_impact && <p><strong>Business Impact:</strong> {selected.business_impact}</p>}
              {selected.remediation && <p><strong>Remediation:</strong> {selected.remediation}</p>}
            </div>

            <div className="space-y-2 pt-2 border-t border-slate-200 dark:border-slate-800">
              <label className="block text-xs font-medium">Validation Status</label>
              <select
                value={selected.validation_status}
                onChange={(e) => void handleStatusChange(selected.id, e.target.value)}
                className="w-full px-2.5 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
              >
                <option value="confirmed">Confirmed</option>
                <option value="likely">Likely</option>
                <option value="potential">Potential</option>
                <option value="informational">Informational</option>
                <option value="false_positive">False Positive</option>
                <option value="needs_manual_review">Needs Manual Review</option>
              </select>

              <label className="block text-xs font-medium">Retest Status</label>
              <select
                value={selected.retest_status}
                onChange={(e) => void handleRetest(selected.id, e.target.value)}
                className="w-full px-2.5 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
              >
                <option value="not_retested">Not Retested</option>
                <option value="still_vulnerable">Still Vulnerable</option>
                <option value="partially_remediated">Partially Remediated</option>
                <option value="remediated">Remediated</option>
              </select>
            </div>

            <div className="space-y-2 pt-2 border-t border-slate-200 dark:border-slate-800">
              <div className="text-xs font-medium">Evidence Artifacts ({selected.evidence_artifacts.length})</div>
              {selected.evidence_artifacts.map((ev) => (
                <div key={ev.id} className="text-xs flex justify-between items-center p-2 rounded bg-slate-50 dark:bg-slate-950">
                  <span>{ev.artifact_type}</span>
                  <a
                    href={`${apiClient.baseUrl}/api/v1/evidence/${ev.id}/download`}
                    target="_blank"
                    rel="noreferrer"
                    className="text-emerald-400 hover:underline"
                  >
                    Download
                  </a>
                </div>
              ))}
            </div>

            <div className="space-y-2 pt-2 border-t border-slate-200 dark:border-slate-800">
              <div className="text-xs font-medium">Comments ({selected.comments.length})</div>
              <div className="flex gap-2">
                <input
                  value={commentBody}
                  onChange={(e) => setCommentBody(e.target.value)}
                  placeholder="Add triage note..."
                  className="flex-1 px-2.5 py-1 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
                />
                <button onClick={() => void handleAddComment()} className="px-3 py-1 rounded bg-emerald-600 text-white text-xs">
                  Post
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
    </div>
  );
}
