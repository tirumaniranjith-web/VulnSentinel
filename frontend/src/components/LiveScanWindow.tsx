import { useState } from "react";
import { Activity, CheckCircle2, ChevronDown, ChevronUp, Loader2, XCircle } from "lucide-react";
import { LiveAssessment } from "../api/client";

export function LiveScanWindow({
  liveAssessments,
  onSelectTarget,
}: {
  liveAssessments: LiveAssessment[];
  onSelectTarget: (targetId: string | null) => void;
}) {
  const [collapsed, setCollapsed] = useState(false);

  const activeCount = liveAssessments.filter(
    (a) => a.status === "queued" || a.status === "running"
  ).length;
  const recent = liveAssessments.slice(0, 5);

  if (recent.length === 0) return null;

  return (
    <div className="fixed bottom-4 right-4 z-40 w-96 max-w-[calc(100vw-2rem)] rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden">
      <button
        onClick={() => setCollapsed((c) => !c)}
        className="w-full px-4 py-2.5 bg-slate-900 dark:bg-slate-950 text-slate-100 flex items-center justify-between text-xs font-semibold"
      >
        <span className="flex items-center gap-2">
          {activeCount > 0 ? (
            <Loader2 className="w-3.5 h-3.5 text-emerald-400 animate-spin" />
          ) : (
            <Activity className="w-3.5 h-3.5 text-emerald-400" />
          )}
          Live Scan Status {activeCount > 0 ? `(${activeCount} Running)` : "(Idle)"}
        </span>
        {collapsed ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
      </button>

      {!collapsed && (
        <div className="max-h-72 overflow-y-auto divide-y divide-slate-200 dark:divide-slate-800 text-xs">
          {recent.map((item) => (
            <div key={item.id} className="p-3 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <button
                  onClick={() => onSelectTarget(item.target_id)}
                  className="font-semibold text-left hover:text-emerald-500 truncate"
                  title={item.target_identifier || item.name}
                >
                  {item.target_identifier || item.name}
                </button>
                <span
                  className={`px-2 py-0.5 rounded uppercase text-[10px] font-semibold shrink-0 ${
                    item.status === "completed"
                      ? "bg-emerald-500/15 text-emerald-400"
                      : item.status === "failed"
                        ? "bg-rose-500/15 text-rose-400"
                        : "bg-amber-500/15 text-amber-400"
                  }`}
                >
                  {item.status} ({item.progress_pct}%)
                </span>
              </div>

              <div className="w-full h-1.5 bg-slate-200 dark:bg-slate-800 rounded-full overflow-hidden">
                <div
                  className={`h-full transition-all ${
                    item.status === "failed" ? "bg-rose-500" : "bg-emerald-500"
                  }`}
                  style={{ width: `${item.progress_pct}%` }}
                />
              </div>

              {item.scan_jobs.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {item.scan_jobs.map((job) => (
                    <span
                      key={job.id}
                      title={job.error_message || `${job.scanner_name}: ${job.status}`}
                      className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-[11px]"
                    >
                      {job.status === "completed" && <CheckCircle2 className="w-3 h-3 text-emerald-400" />}
                      {job.status === "failed" && <XCircle className="w-3 h-3 text-rose-400" />}
                      {(job.status === "running" || job.status === "queued") && (
                        <Loader2 className="w-3 h-3 text-amber-400 animate-spin" />
                      )}
                      {job.scanner_name}
                      {typeof job.metrics?.findings === "number" ? ` (${job.metrics.findings})` : ""}
                    </span>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
