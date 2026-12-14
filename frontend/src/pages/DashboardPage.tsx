import { Activity, AlertTriangle, CheckCircle2, ShieldAlert } from "lucide-react";
import { DashboardSummary, SystemHealthResponse } from "../api/client";

export function DashboardPage({
  summary,
  health,
}: {
  summary: DashboardSummary | null;
  health: SystemHealthResponse | null;
}) {
  const sev = summary?.severity_breakdown ?? {};
  const confVsPot = summary?.confirmed_vs_potential ?? { confirmed: 0, potential: 0 };
  const dist = summary?.assessment_distribution ?? {};
  const rem = summary?.remediation_progress ?? {};

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard label="Total Projects" value={summary?.totals.projects ?? health?.metrics.projects ?? 0} />
        <MetricCard label="Total Assessments" value={summary?.totals.assessments ?? health?.metrics.assessments ?? 0} />
        <MetricCard label="Total Vulnerabilities" value={summary?.totals.findings ?? health?.metrics.findings ?? 0} />
        <MetricCard
          label="Confirmed vs Potential"
          value={`${confVsPot.confirmed} / ${confVsPot.potential}`}
        />
      </div>

      {/* Severity Breakdown */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5">
        <h3 className="text-sm font-semibold mb-3 flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-rose-500" />
          Severity Distribution
        </h3>
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3 text-center">
          {(["critical", "high", "medium", "low", "informational"] as const).map((level) => (
            <div key={level} className="p-3 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
              <div className="text-xs uppercase text-slate-500">{level}</div>
              <div className="text-xl font-bold mt-1">{sev[level] ?? 0}</div>
            </div>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Domain Distribution */}
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold mb-3">Assessment Domain Distribution</h3>
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 text-sm">
            {["web", "api", "android", "ios", "thick_client", "consolidated"].map((k) => (
              <div key={k} className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 flex justify-between">
                <span className="uppercase text-xs text-slate-500">{k.replace("_", " ")}</span>
                <span className="font-semibold">{dist[k] ?? 0}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Remediation Progress */}
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold mb-3 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-500" />
            Remediation & Retest Progress
          </h3>
          <div className="grid grid-cols-2 gap-3 text-sm">
            {Object.entries(rem).map(([k, v]) => (
              <div key={k} className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 flex justify-between">
                <span className="capitalize text-xs text-slate-500">{k.replace(/_/g, " ")}</span>
                <span className="font-semibold">{v}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Recent Scan Activities */}
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold mb-3">Recent Scan Activities</h3>
          {summary && summary.recent_scan_activities.length > 0 ? (
            <ul className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
              {summary.recent_scan_activities.map((a) => (
                <li key={a.id} className="py-2.5 flex items-center justify-between">
                  <div>
                    <div className="font-medium">{a.name}</div>
                    <div className="text-xs text-slate-500">
                      {a.assessment_type.toUpperCase()} • {a.profile}
                    </div>
                  </div>
                  <span className="text-xs px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800">
                    {a.status} ({a.progress_pct}%)
                  </span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-slate-500">No assessments executed yet.</p>
          )}
        </div>

        {/* Scanner Execution Failures & Trends */}
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
          <div>
            <h3 className="text-sm font-semibold mb-2 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-500" />
              Scanner Execution Failures
            </h3>
            {summary && summary.scanner_execution_failures.length > 0 ? (
              <ul className="space-y-2 text-xs">
                {summary.scanner_execution_failures.map((f) => (
                  <li key={f.id} className="p-2 rounded bg-rose-500/10 border border-rose-500/30">
                    <span className="font-semibold">{f.scanner_name}</span>: {f.error_message || `Exit ${f.exit_code}`}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-slate-500">No scanner failures recorded.</p>
            )}
          </div>

          <div>
            <h3 className="text-sm font-semibold mb-2">Vulnerability Detection Trends</h3>
            {summary && summary.vulnerability_trends.length > 0 ? (
              <div className="flex flex-wrap gap-2 text-xs">
                {summary.vulnerability_trends.map((pt) => (
                  <span key={pt.date} className="px-2 py-1 rounded bg-slate-100 dark:bg-slate-800">
                    {pt.date}: <strong>{pt.count}</strong>
                  </span>
                ))}
              </div>
            ) : (
              <p className="text-xs text-slate-500">No vulnerability trend points yet.</p>
            )}
          </div>
        </div>
      </div>

      {/* Infrastructure Health */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5">
        <div className="flex items-center gap-2 font-medium mb-4 text-sm">
          <Activity className="w-4 h-4 text-emerald-500" />
          <span>Live Infrastructure & Scanner Readiness</span>
        </div>
        {health ? (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-sm">
            <HealthBox name="Database" dep={health.dependencies.database} />
            <HealthBox name="Redis Broker" dep={health.dependencies.redis} />
            <HealthBox name="Docker Engine" dep={health.dependencies.docker} />
          </div>
        ) : (
          <p className="text-sm text-slate-500">Loading infrastructure health...</p>
        )}
      </div>
    </div>
  );
}

function MetricCard({ label, value }: { label: string; value: number | string }) {
  return (
    <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4">
      <div className="text-xs text-slate-500 dark:text-slate-400">{label}</div>
      <div className="text-2xl font-bold mt-1">{value}</div>
    </div>
  );
}

function HealthBox({ name, dep }: { name: string; dep: { healthy: boolean; detail: string } }) {
  return (
    <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800">
      <div className="flex items-center justify-between">
        <span className="font-medium">{name}</span>
        <span
          className={`text-xs px-2 py-0.5 rounded ${
            dep.healthy ? "bg-emerald-500/15 text-emerald-400" : "bg-rose-500/15 text-rose-400"
          }`}
        >
          {dep.healthy ? "Healthy" : "Unavailable"}
        </span>
      </div>
      <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 break-words">{dep.detail}</p>
    </div>
  );
}
