import { FormEvent, useEffect, useState } from "react";
import { apiClient, ProjectItem, ScopeRuleItem, TargetItem } from "../api/client";

export function ProjectsPage({
  token,
  projects,
  onChanged,
  onError,
}: {
  token: string;
  projects: ProjectItem[];
  onChanged: () => void;
  onError: (msg: string) => void;
}) {
  const [selectedId, setSelectedId] = useState<string>("");
  const [targets, setTargets] = useState<TargetItem[]>([]);
  const [rules, setRules] = useState<ScopeRuleItem[]>([]);

  const [name, setName] = useState("");
  const [clientName, setClientName] = useState("");

  const [targetName, setTargetName] = useState("");
  const [assetType, setAssetType] = useState("web");
  const [identifier, setIdentifier] = useState("");

  const [ruleType, setRuleType] = useState("include");
  const [patternType, setPatternType] = useState("domain");
  const [pattern, setPattern] = useState("");

  useEffect(() => {
    if (!selectedId && projects.length > 0) setSelectedId(projects[0].id);
  }, [projects, selectedId]);

  useEffect(() => {
    if (!selectedId) return;
    void Promise.all([apiClient.getTargets(token, selectedId), apiClient.getScopeRules(token, selectedId)])
      .then(([t, r]) => {
        setTargets(t);
        setRules(r);
      })
      .catch((e) => onError(e.message));
  }, [selectedId, token, onError]);

  const handleCreateProject = async (e: FormEvent) => {
    e.preventDefault();
    try {
      const created = await apiClient.createProject(token, { name, client_name: clientName });
      setName("");
      setClientName("");
      setSelectedId(created.id);
      onChanged();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Create project failed");
    }
  };

  const handleAddTarget = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedId) return;
    try {
      await apiClient.createTarget(token, selectedId, { name: targetName, asset_type: assetType, uri_or_identifier: identifier });
      setTargetName("");
      setIdentifier("");
      setTargets(await apiClient.getTargets(token, selectedId));
    } catch (err) {
      onError(err instanceof Error ? err.message : "Add target failed");
    }
  };

  const handleAddRule = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedId) return;
    try {
      await apiClient.createScopeRule(token, selectedId, { rule_type: ruleType, pattern_type: patternType, pattern });
      setPattern("");
      setRules(await apiClient.getScopeRules(token, selectedId));
    } catch (err) {
      onError(err instanceof Error ? err.message : "Add scope rule failed");
    }
  };

  return (
    <div className="space-y-6">
      <form onSubmit={handleCreateProject} className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 grid grid-cols-1 md:grid-cols-3 gap-4 items-end">
        <div>
          <label className="block text-xs font-medium mb-1">Project Name</label>
          <input value={name} onChange={(e) => setName(e.target.value)} required className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm" />
        </div>
        <div>
          <label className="block text-xs font-medium mb-1">Client Name</label>
          <input value={clientName} onChange={(e) => setClientName(e.target.value)} required className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm" />
        </div>
        <button type="submit" className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-medium">
          Create Project
        </button>
      </form>

      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5">
        <label className="block text-xs font-medium mb-2">Active Project</label>
        <select value={selectedId} onChange={(e) => setSelectedId(e.target.value)} className="w-full md:w-96 px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm">
          {projects.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name} ({p.client_name})
            </option>
          ))}
        </select>
      </div>

      {selectedId && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
            <h3 className="text-sm font-semibold">Registered Targets</h3>
            <form onSubmit={handleAddTarget} className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <input value={targetName} onChange={(e) => setTargetName(e.target.value)} placeholder="Name" required className="px-2.5 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs" />
              <select value={assetType} onChange={(e) => setAssetType(e.target.value)} className="px-2.5 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs">
                <option value="web">Web</option>
                <option value="api">API</option>
                <option value="android">Android</option>
                <option value="ios">iOS</option>
                <option value="thick_client">Thick Client</option>
              </select>
              <input value={identifier} onChange={(e) => setIdentifier(e.target.value)} placeholder="URL or file path" required className="px-2.5 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs" />
              <button type="submit" className="sm:col-span-3 py-1.5 rounded bg-emerald-600 text-white text-xs font-medium">
                Add Target
              </button>
            </form>
            <ul className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {targets.map((t) => (
                <li key={t.id} className="py-2 flex justify-between">
                  <span className="font-medium">{t.name} ({t.asset_type})</span>
                  <span className="font-mono text-slate-500">{t.uri_or_identifier}</span>
                </li>
              ))}
            </ul>
          </div>

          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
            <h3 className="text-sm font-semibold">Scope Enforcement Rules</h3>
            <form onSubmit={handleAddRule} className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <select value={ruleType} onChange={(e) => setRuleType(e.target.value)} className="px-2.5 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs">
                <option value="include">Include</option>
                <option value="exclude">Exclude</option>
              </select>
              <select value={patternType} onChange={(e) => setPatternType(e.target.value)} className="px-2.5 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs">
                <option value="domain">Domain</option>
                <option value="url_prefix">URL Prefix</option>
                <option value="cidr">CIDR</option>
                <option value="package_id">Package ID</option>
                <option value="file_hash">File Hash</option>
              </select>
              <input value={pattern} onChange={(e) => setPattern(e.target.value)} placeholder="*.example.com" required className="px-2.5 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs" />
              <button type="submit" className="sm:col-span-3 py-1.5 rounded bg-emerald-600 text-white text-xs font-medium">
                Add Scope Rule
              </button>
            </form>
            <ul className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {rules.map((r) => (
                <li key={r.id} className="py-2 flex justify-between">
                  <span className={r.rule_type === "include" ? "text-emerald-400" : "text-rose-400"}>
                    {r.rule_type.toUpperCase()} ({r.pattern_type})
                  </span>
                  <span className="font-mono">{r.pattern}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}
    </div>
  );
}
