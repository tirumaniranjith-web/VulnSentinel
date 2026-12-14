import { FormEvent, useEffect, useState } from "react";
import { apiClient, EvidenceItem, ProjectItem, ReportItem, ScannerStatus, UserAccount } from "../api/client";

export function ScannersPage({
  token,
  scanners,
  onRefresh,
  onError,
}: {
  token: string;
  scanners: ScannerStatus[];
  onRefresh: () => void;
  onError: (msg: string) => void;
}) {
  const handleSync = async () => {
    try {
      await apiClient.syncScanners(token);
      onRefresh();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Sync failed");
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex justify-end">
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
  token,
  projects,
  reports,
  onChanged,
  onError,
}: {
  token: string;
  projects: ProjectItem[];
  reports: ReportItem[];
  onChanged: () => void;
  onError: (msg: string) => void;
}) {
  const [projectId, setProjectId] = useState("");
  const [templateType, setTemplateType] = useState("consolidated_vapt");
  const [format, setFormat] = useState("pdf");
  const [clientName, setClientName] = useState("Acme Corp");
  const [orgName, setOrgName] = useState("VulnSentinel Security");
  const [preparedBy, setPreparedBy] = useState("Lead Security Assessor");

  useEffect(() => {
    if (!projectId && projects.length > 0) setProjectId(projects[0].id);
  }, [projects, projectId]);

  const handleGenerate = async (e: FormEvent) => {
    e.preventDefault();
    if (!projectId) {
      onError("Create a project before generating a report.");
      return;
    }
    try {
      await apiClient.generateReport(token, {
        project_id: projectId,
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
      <form onSubmit={handleGenerate} className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 grid grid-cols-1 md:grid-cols-3 gap-4">
        <select value={projectId} onChange={(e) => setProjectId(e.target.value)} className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm">
          {projects.map((p) => (
            <option key={p.id} value={p.id}>{p.name}</option>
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
          <option value="pdf">PDF (CERT-In-style)</option>
          <option value="docx">DOCX (Editable)</option>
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

export function SettingsPage({ token, onError }: { token: string; onError: (msg: string) => void }) {
  const [users, setUsers] = useState<UserAccount[]>([]);
  const [email, setEmail] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("assessor");

  const loadUsers = () => {
    void apiClient.getUsers(token).then(setUsers).catch((e) => onError(e.message));
  };

  useEffect(() => {
    loadUsers();
  }, [token]);

  const handleCreateUser = async (e: FormEvent) => {
    e.preventDefault();
    try {
      await apiClient.createUser(token, { email, username, password, roles: [role] });
      setEmail("");
      setUsername("");
      setPassword("");
      loadUsers();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to create user");
    }
  };

  return (
    <div className="space-y-6">
      <form onSubmit={handleCreateUser} className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 grid grid-cols-1 md:grid-cols-4 gap-3">
        <input value={email} onChange={(e) => setEmail(e.target.value)} placeholder="Email" required className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm" />
        <input value={username} onChange={(e) => setUsername(e.target.value)} placeholder="Username" required className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm" />
        <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Password (min 8)" required className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm" />
        <select value={role} onChange={(e) => setRole(e.target.value)} className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm">
          <option value="admin">Admin</option>
          <option value="lead_assessor">Lead Assessor</option>
          <option value="assessor">Assessor</option>
          <option value="reviewer">Reviewer</option>
          <option value="viewer">Viewer</option>
        </select>
        <button type="submit" className="md:col-span-4 py-2 rounded-lg bg-emerald-600 text-white text-sm font-medium">
          Create RBAC User
        </button>
      </form>

      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <table className="w-full text-sm text-left">
          <thead className="bg-slate-50 dark:bg-slate-800/50 text-xs uppercase text-slate-500">
            <tr>
              <th className="px-4 py-3">Username</th>
              <th className="px-4 py-3">Email</th>
              <th className="px-4 py-3">Roles</th>
              <th className="px-4 py-3">Active</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
            {users.map((u) => (
              <tr key={u.id}>
                <td className="px-4 py-3 font-medium">{u.username}</td>
                <td className="px-4 py-3">{u.email}</td>
                <td className="px-4 py-3 text-xs">{u.roles.join(", ")}</td>
                <td className="px-4 py-3 text-xs">{u.is_active ? "Yes" : "No"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
