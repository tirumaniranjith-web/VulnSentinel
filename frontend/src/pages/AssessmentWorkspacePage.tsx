import { FormEvent, useEffect, useState } from "react";
import { Play } from "lucide-react";
import { apiClient, AssessmentItem, ProjectItem, TargetItem } from "../api/client";

export function AssessmentWorkspacePage({
  token,
  domain,
  title,
  projects,
  assessments,
  onChanged,
  onError,
}: {
  token: string;
  domain: "web" | "api" | "android" | "ios" | "thick_client";
  title: string;
  projects: ProjectItem[];
  assessments: AssessmentItem[];
  onChanged: () => void;
  onError: (msg: string) => void;
}) {
  const [projectId, setProjectId] = useState("");
  const [targets, setTargets] = useState<TargetItem[]>([]);
  const [targetId, setTargetId] = useState("");
  const [name, setName] = useState("");
  const [profile, setProfile] = useState("standard");
  const [highImpactAuthorized, setHighImpactAuthorized] = useState(false);
  const [authRef, setAuthRef] = useState("");
  const [busyId, setBusyId] = useState<string | null>(null);

  useEffect(() => {
    if (!projectId && projects.length > 0) setProjectId(projects[0].id);
  }, [projects, projectId]);

  useEffect(() => {
    if (!projectId) return;
    void apiClient.getTargets(token, projectId).then((list) => {
      const filtered = list.filter((t) => t.asset_type === domain);
      setTargets(filtered);
      setTargetId(filtered[0]?.id ?? "");
    });
  }, [projectId, domain, token]);

  const handleLaunch = async (e: FormEvent) => {
    e.preventDefault();
    if (!projectId || !targetId) {
      onError(`Register a ${domain} target under Projects & Scope first.`);
      return;
    }
    try {
      const created = await apiClient.createAssessment(token, {
        project_id: projectId,
        target_id: targetId,
        name: name || `${title} Run`,
        assessment_type: domain,
        profile,
        high_impact_authorized: highImpactAuthorized,
        authorization_reference: authRef || undefined,
      });
      setBusyId(created.id);
      await apiClient.executeAssessment(token, created.id);
      setName("");
      onChanged();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to run assessment");
    } finally {
      setBusyId(null);
    }
  };

  const filteredAssessments = assessments.filter((a) => a.assessment_type === domain);

  return (
    <div className="space-y-6">
      <form onSubmit={handleLaunch} className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
        <h3 className="text-sm font-semibold">Launch {title}</h3>
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <select value={projectId} onChange={(e) => setProjectId(e.target.value)} className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm">
            {projects.map((p) => (
              <option key={p.id} value={p.id}>{p.name}</option>
            ))}
          </select>
          <select value={targetId} onChange={(e) => setTargetId(e.target.value)} className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm">
            {targets.length === 0 ? (
              <option value="">No {domain} targets registered</option>
            ) : (
              targets.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)
            )}
          </select>
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Assessment Name" className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm" />
          <select value={profile} onChange={(e) => setProfile(e.target.value)} className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm">
            <option value="quick">Quick Profile (Passive/Low-Rate)</option>
            <option value="standard">Standard Profile (Safe Default)</option>
            <option value="deep">Deep Profile (Requires Explicit Auth)</option>
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-4 text-xs">
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={highImpactAuthorized} onChange={(e) => setHighImpactAuthorized(e.target.checked)} />
            High-impact / active fuzzing explicitly authorized
          </label>
          {highImpactAuthorized && (
            <input
              value={authRef}
              onChange={(e) => setAuthRef(e.target.value)}
              placeholder="RoE / Ticket Reference (required)"
              className="px-3 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
            />
          )}
          <button
            type="submit"
            disabled={busyId !== null}
            className="ml-auto flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-medium"
          >
            <Play className="w-3.5 h-3.5" />
            {busyId ? "Running..." : "Start Assessment"}
          </button>
        </div>
      </form>

      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <table className="w-full text-sm text-left">
          <thead className="bg-slate-50 dark:bg-slate-800/50 text-xs uppercase text-slate-500">
            <tr>
              <th className="px-4 py-3">Assessment</th>
              <th className="px-4 py-3">Profile</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Progress</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
            {filteredAssessments.length === 0 ? (
              <tr>
                <td colSpan={4} className="px-4 py-6 text-center text-slate-500">
                  No {domain} assessments recorded yet.
                </td>
              </tr>
            ) : (
              filteredAssessments.map((a) => (
                <tr key={a.id}>
                  <td className="px-4 py-3 font-medium">{a.name}</td>
                  <td className="px-4 py-3">{a.profile}</td>
                  <td className="px-4 py-3">{a.status}</td>
                  <td className="px-4 py-3">{a.progress_pct}%</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
