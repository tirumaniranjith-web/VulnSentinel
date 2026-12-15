import { FormEvent, useCallback, useEffect, useState } from "react";
import {
  Cpu,
  Database,
  FileText,
  FolderKanban,
  Globe,
  LayoutDashboard,
  LogOut,
  Moon,
  Radar,
  Settings,
  Shield,
  Smartphone,
  Sun,
  Terminal,
  Wrench,
} from "lucide-react";
import {
  apiClient,
  AssessmentItem,
  DashboardSummary,
  EvidenceItem,
  FindingItem,
  ProjectItem,
  ReportItem,
  ScannerStatus,
  SystemHealthResponse,
  UserPrincipal,
} from "./api/client";
import { AssessmentWorkspacePage } from "./pages/AssessmentWorkspacePage";
import { DashboardPage } from "./pages/DashboardPage";
import { IntelligencePage } from "./pages/IntelligencePage";
import { EvidencePage, ReportingPage, ScannersPage, SettingsPage } from "./pages/OperationalPages";
import { ProjectsPage } from "./pages/ProjectsPage";

type NavSection =
  | "dashboard"
  | "projects"
  | "web"
  | "api"
  | "android"
  | "ios"
  | "thick_client"
  | "scanners"
  | "intelligence"
  | "evidence"
  | "reports"
  | "settings";

const NAV_ITEMS: Array<{ id: NavSection; label: string; icon: typeof LayoutDashboard }> = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "projects", label: "Projects & Scope", icon: FolderKanban },
  { id: "web", label: "Web Security", icon: Globe },
  { id: "api", label: "API Security", icon: Terminal },
  { id: "android", label: "Android Security", icon: Smartphone },
  { id: "ios", label: "iOS Security", icon: Smartphone },
  { id: "thick_client", label: "Thick Client", icon: Cpu },
  { id: "scanners", label: "Scanner Management", icon: Wrench },
  { id: "intelligence", label: "Vulnerability Intel", icon: Radar },
  { id: "evidence", label: "Evidence Repository", icon: Database },
  { id: "reports", label: "Reporting Center", icon: FileText },
  { id: "settings", label: "System Settings", icon: Settings },
];

export default function App() {
  const [dark, setDark] = useState(true);
  const [section, setSection] = useState<NavSection>("dashboard");
  const [token, setToken] = useState<string | null>(() => localStorage.getItem("vs_token"));
  const [principal, setPrincipal] = useState<UserPrincipal | null>(null);
  const [health, setHealth] = useState<SystemHealthResponse | null>(null);
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [scanners, setScanners] = useState<ScannerStatus[]>([]);
  const [projects, setProjects] = useState<ProjectItem[]>([]);
  const [assessments, setAssessments] = useState<AssessmentItem[]>([]);
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [evidence, setEvidence] = useState<EvidenceItem[]>([]);
  const [reports, setReports] = useState<ReportItem[]>([]);
  const [error, setError] = useState<string | null>(null);

  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
  }, [dark]);

  const loadAll = useCallback(async (activeToken: string) => {
    try {
      const [h, me, dash, projList, scannerList, assessList, findingList, evList, repList] =
        await Promise.all([
          apiClient.getHealth(),
          apiClient.getMe(activeToken),
          apiClient.getDashboardSummary(activeToken),
          apiClient.getProjects(activeToken),
          apiClient.getScanners(activeToken),
          apiClient.getAssessments(activeToken),
          apiClient.getFindings(activeToken),
          apiClient.getEvidence(activeToken),
          apiClient.getReports(activeToken),
        ]);
      setHealth(h);
      setPrincipal(me);
      setSummary(dash);
      setProjects(projList);
      setScanners(scannerList);
      setAssessments(assessList);
      setFindings(findingList);
      setEvidence(evList);
      setReports(repList);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load data");
    }
  }, []);

  useEffect(() => {
    void apiClient.getHealth().then(setHealth).catch((e) => setError(e.message));
  }, []);

  useEffect(() => {
    if (token) void loadAll(token);
  }, [token, loadAll]);

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault();
    try {
      const res = await apiClient.login(username, password);
      localStorage.setItem("vs_token", res.access_token);
      setToken(res.access_token);
      setPassword("");
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    }
  };

  const handleLogout = () => {
    localStorage.removeItem("vs_token");
    setToken(null);
    setPrincipal(null);
  };

  return (
    <div className="min-h-screen flex bg-slate-100 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      <aside className="w-64 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-col">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-center gap-2 font-bold text-lg tracking-tight">
            <Shield className="w-6 h-6 text-emerald-500" />
            <span>VulnSentinel</span>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Discover. Validate. Secure.
          </p>
        </div>

        <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              onClick={() => setSection(id)}
              className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-sm font-medium ${
                section === id
                  ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                  : "hover:bg-slate-100 dark:hover:bg-slate-800"
              }`}
            >
              <Icon className="w-4 h-4" />
              {label}
            </button>
          ))}
        </nav>

        <div className="p-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <button
            onClick={() => setDark((d) => !d)}
            className="flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded border border-slate-300 dark:border-slate-700"
          >
            {dark ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
            {dark ? "Light" : "Dark"}
          </button>
          {principal && (
            <button onClick={handleLogout} className="flex items-center gap-1 text-xs text-rose-500 hover:underline">
              <LogOut className="w-3.5 h-3.5" />
              Sign out
            </button>
          )}
        </div>
      </aside>

      <main className="flex-1 p-8 overflow-y-auto">
        <header className="flex items-center justify-between mb-6">
          <div>
            <h1 className="text-2xl font-semibold">
              {NAV_ITEMS.find((n) => n.id === section)?.label}
            </h1>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              INTELLIGENT SECURITY ASSESSMENT PLATFORM • WEB • API • MOBILE • THICK CLIENT
            </p>
          </div>
          {principal && (
            <div className="text-right text-xs">
              <div className="font-medium">{principal.username}</div>
              <div className="text-slate-500">Roles: {principal.roles.join(", ")}</div>
            </div>
          )}
        </header>

        {error && (
          <div className="mb-6 p-3 rounded-lg border border-rose-500/40 bg-rose-500/10 text-rose-400 text-sm">
            {error}
          </div>
        )}

        {!principal || !token ? (
          <div className="max-w-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6">
            <h2 className="text-lg font-medium mb-2">Sign in to VulnSentinel</h2>
            <form onSubmit={handleLogin} className="space-y-4">
              <input value={username} onChange={(e) => setUsername(e.target.value)} placeholder="Username" required className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm" />
              <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Password" required className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm" />
              <button type="submit" className="w-full py-2 rounded-lg bg-emerald-600 text-white text-sm font-medium">
                Sign In
              </button>
            </form>
          </div>
        ) : (
          <>
            {section === "dashboard" && <DashboardPage summary={summary} health={health} />}
            {section === "projects" && <ProjectsPage token={token} projects={projects} onChanged={() => void loadAll(token)} onError={setError} />}
            {section === "web" && <AssessmentWorkspacePage token={token} domain="web" title="Web Security Assessment" projects={projects} assessments={assessments} onChanged={() => void loadAll(token)} onError={setError} />}
            {section === "api" && <AssessmentWorkspacePage token={token} domain="api" title="API Security Assessment" projects={projects} assessments={assessments} onChanged={() => void loadAll(token)} onError={setError} />}
            {section === "android" && <AssessmentWorkspacePage token={token} domain="android" title="Android Security Assessment" projects={projects} assessments={assessments} onChanged={() => void loadAll(token)} onError={setError} />}
            {section === "ios" && <AssessmentWorkspacePage token={token} domain="ios" title="iOS Security Assessment" projects={projects} assessments={assessments} onChanged={() => void loadAll(token)} onError={setError} />}
            {section === "thick_client" && <AssessmentWorkspacePage token={token} domain="thick_client" title="Thick Client Security Assessment" projects={projects} assessments={assessments} onChanged={() => void loadAll(token)} onError={setError} />}
            {section === "scanners" && <ScannersPage token={token} scanners={scanners} onRefresh={() => void loadAll(token)} onError={setError} />}
            {section === "intelligence" && <IntelligencePage token={token} assessments={assessments} findings={findings} onChanged={() => void loadAll(token)} onError={setError} />}
            {section === "evidence" && <EvidencePage evidence={evidence} />}
            {section === "reports" && <ReportingPage token={token} projects={projects} reports={reports} onChanged={() => void loadAll(token)} onError={setError} />}
            {section === "settings" && <SettingsPage token={token} onError={setError} />}
          </>
        )}
      </main>
    </div>
  );
}
