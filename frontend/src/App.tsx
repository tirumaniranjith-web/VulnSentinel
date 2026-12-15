import { useCallback, useEffect, useState } from "react";
import {
  Cpu,
  Database,
  FileText,
  Globe,
  LayoutDashboard,
  Moon,
  Radar,
  Shield,
  Smartphone,
  Sun,
  Terminal,
  Wrench,
} from "lucide-react";
import {
  apiClient,
  AttackSurfaceItem,
  DashboardSummary,
  EvidenceItem,
  LiveAssessment,
  ReportItem,
  ScannerStatus,
  SystemHealthResponse,
  TargetOverviewItem,
} from "./api/client";
import { LiveScanWindow } from "./components/LiveScanWindow";
import { DashboardPage } from "./pages/DashboardPage";
import { EvidencePage, ReportingPage, ScannersPage } from "./pages/OperationalPages";
import { ResultsByTargetPage } from "./pages/ResultsByTargetPage";
import { ScanLauncherPage } from "./pages/ScanLauncherPage";

type NavSection =
  | "dashboard"
  | "web"
  | "api"
  | "mobile"
  | "thick_client"
  | "results"
  | "scanners"
  | "evidence"
  | "reports";

const NAV_ITEMS: Array<{ id: NavSection; label: string; icon: typeof LayoutDashboard }> = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "web", label: "Web URL Scan", icon: Globe },
  { id: "api", label: "API Scan", icon: Terminal },
  { id: "mobile", label: "Mobile (.apk / .ipa)", icon: Smartphone },
  { id: "thick_client", label: "Thick Client (.exe)", icon: Cpu },
  { id: "results", label: "Results by Target", icon: Radar },
  { id: "scanners", label: "Scanner Readiness", icon: Wrench },
  { id: "evidence", label: "Evidence & Screenshots", icon: Database },
  { id: "reports", label: "Reports (PDF / DOCX)", icon: FileText },
];

export default function App() {
  const [dark, setDark] = useState(true);
  const [section, setSection] = useState<NavSection>("web");
  const [selectedTargetId, setSelectedTargetId] = useState<string | null>(null);
  const [health, setHealth] = useState<SystemHealthResponse | null>(null);
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [scanners, setScanners] = useState<ScannerStatus[]>([]);
  const [targets, setTargets] = useState<TargetOverviewItem[]>([]);
  const [liveAssessments, setLiveAssessments] = useState<LiveAssessment[]>([]);
  const [crawlResults, setCrawlResults] = useState<AttackSurfaceItem[]>([]);
  const [evidence, setEvidence] = useState<EvidenceItem[]>([]);
  const [reports, setReports] = useState<ReportItem[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
  }, [dark]);

  const loadAll = useCallback(async () => {
    try {
      const [h, dash, scannerList, tgtList, liveList, evList, repList, surfaceList] =
        await Promise.all([
          apiClient.getHealth(),
          apiClient.getDashboardSummary(),
          apiClient.getScanners(),
          apiClient.getTargets(),
          apiClient.getLiveAssessments(),
          apiClient.getEvidence(),
          apiClient.getReports(),
          apiClient.getAttackSurface(),
        ]);
      setHealth(h);
      setSummary(dash);
      setScanners(scannerList);
      setTargets(tgtList);
      setLiveAssessments(liveList);
      setEvidence(evList);
      setReports(repList);
      setCrawlResults(surfaceList);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to connect to VulnSentinel backend");
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  // Live poll every 1.5s while any scan is queued or running
  const hasRunningScan = liveAssessments.some(
    (a) => a.status === "queued" || a.status === "running"
  );
  useEffect(() => {
    if (!hasRunningScan) return;
    const timer = window.setInterval(() => {
      void loadAll();
    }, 1500);
    return () => window.clearInterval(timer);
  }, [hasRunningScan, loadAll]);

  const openTargetResults = (targetId: string | null) => {
    if (targetId) setSelectedTargetId(targetId);
    setSection("results");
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
          <span className="text-[11px] text-emerald-500 font-medium">Local Workbench</span>
        </div>
      </aside>

      <main className="flex-1 p-8 overflow-y-auto pb-32">
        <header className="flex items-center justify-between mb-6">
          <div>
            <h1 className="text-2xl font-semibold">
              {NAV_ITEMS.find((n) => n.id === section)?.label}
            </h1>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              WEB • API • MOBILE (.APK/.IPA) • THICK CLIENT (.EXE) • LOCAL WORKBENCH
            </p>
          </div>
          <div className="text-xs text-slate-500">
            Scanners Ready: <strong className="text-emerald-500">{health?.scanners.ready ?? 0}</strong> / {health?.scanners.total ?? 0}
          </div>
        </header>

        {error && (
          <div className="mb-6 p-3 rounded-lg border border-rose-500/40 bg-rose-500/10 text-rose-400 text-sm">
            {error}
          </div>
        )}

        {section === "dashboard" && <DashboardPage summary={summary} health={health} />}
        {section === "web" && (
          <ScanLauncherPage
            mode="web"
            scanners={scanners}
            liveAssessments={liveAssessments}
            crawlResults={crawlResults}
            onStarted={() => void loadAll()}
            onOpenResults={openTargetResults}
            onError={setError}
          />
        )}
        {section === "api" && (
          <ScanLauncherPage
            mode="api"
            scanners={scanners}
            liveAssessments={liveAssessments}
            crawlResults={crawlResults}
            onStarted={() => void loadAll()}
            onOpenResults={openTargetResults}
            onError={setError}
          />
        )}
        {section === "mobile" && (
          <ScanLauncherPage
            mode="mobile"
            scanners={scanners}
            liveAssessments={liveAssessments}
            crawlResults={[]}
            onStarted={() => void loadAll()}
            onOpenResults={openTargetResults}
            onError={setError}
          />
        )}
        {section === "thick_client" && (
          <ScanLauncherPage
            mode="thick_client"
            scanners={scanners}
            liveAssessments={liveAssessments}
            crawlResults={[]}
            onStarted={() => void loadAll()}
            onOpenResults={openTargetResults}
            onError={setError}
          />
        )}
        {section === "results" && (
          <ResultsByTargetPage
            targets={targets}
            selectedTargetId={selectedTargetId}
            onSelectTarget={setSelectedTargetId}
            onChanged={() => void loadAll()}
            onError={setError}
          />
        )}
        {section === "scanners" && (
          <ScannersPage scanners={scanners} onRefresh={() => void loadAll()} onError={setError} />
        )}
        {section === "evidence" && <EvidencePage evidence={evidence} />}
        {section === "reports" && (
          <ReportingPage
            targets={targets}
            reports={reports}
            onChanged={() => void loadAll()}
            onError={setError}
          />
        )}
      </main>

      <LiveScanWindow liveAssessments={liveAssessments} onSelectTarget={openTargetResults} />
    </div>
  );
}
