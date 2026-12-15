import { FormEvent, useState } from "react";
import { Play, Upload } from "lucide-react";
import { apiClient, AttackSurfaceItem, LiveAssessment, ScannerStatus } from "../api/client";

export function ScanLauncherPage({
  mode,
  scanners,
  liveAssessments,
  crawlResults,
  onStarted,
  onOpenResults,
  onError,
}: {
  mode: "web" | "api" | "mobile" | "thick_client";
  scanners: ScannerStatus[];
  liveAssessments: LiveAssessment[];
  crawlResults: AttackSurfaceItem[];
  onStarted: () => void;
  onOpenResults: (targetId: string) => void;
  onError: (msg: string) => void;
}) {
  const [targetUrl, setTargetUrl] = useState("");
  const [profile, setProfile] = useState("standard");
  const [proxyUrl, setProxyUrl] = useState("");
  const [authHeader, setAuthHeader] = useState("");
  const [specUrl, setSpecUrl] = useState("");
  const [mobilePlatform, setMobilePlatform] = useState<"android" | "ios">("android");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const readyTools = scanners.filter((s) => {
    if (!s.available) return false;
    if (mode === "web") return s.category === "web" || s.category === "network";
    if (mode === "api") return s.category === "api" || s.category === "web";
    if (mode === "mobile") return s.category === "mobile_android" || s.category === "mobile_ios";
    return s.category === "thick_client";
  });

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      let res: { target_id: string };
      if (mode === "web") {
        res = await apiClient.quickUrlScan({
          target_identifier: targetUrl,
          asset_type: "web",
          profile,
          proxy_url: proxyUrl || undefined,
          auth_header: authHeader || undefined,
        });
      } else if (mode === "api") {
        if (selectedFile) {
          res = await apiClient.uploadAndScan({
            asset_type: "api",
            file: selectedFile,
            base_url: targetUrl || undefined,
            profile,
          });
        } else {
          res = await apiClient.quickUrlScan({
            target_identifier: targetUrl,
            asset_type: "api",
            profile,
            proxy_url: proxyUrl || undefined,
            spec_location: specUrl || undefined,
            auth_header: authHeader || undefined,
          });
        }
      } else {
        if (!selectedFile) {
          onError(
            mode === "mobile"
              ? "Select an .apk, .aab, or .ipa file to upload."
              : "Select an .exe, .dll, .msi, or .zip binary to upload."
          );
          setSubmitting(false);
          return;
        }
        const detectedAssetType =
          mode === "mobile"
            ? selectedFile.name.toLowerCase().endsWith(".ipa")
              ? "ios"
              : mobilePlatform
            : "thick_client";
        res = await apiClient.uploadAndScan({
          asset_type: detectedAssetType,
          file: selectedFile,
          profile,
        });
      }
      setTargetUrl("");
      setSelectedFile(null);
      onStarted();
      onOpenResults(res.target_id);
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to start scan");
    } finally {
      setSubmitting(false);
    }
  };

  const domainRuns = liveAssessments.filter((a) =>
    mode === "mobile"
      ? a.assessment_type === "android" || a.assessment_type === "ios"
      : a.assessment_type === mode
  );

  return (
    <div className="space-y-6">
      <form
        onSubmit={(e) => void handleSubmit(e)}
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold">
              {mode === "web" && "Web Application Target URL Scan"}
              {mode === "api" && "API Target & OpenAPI / GraphQL Scan"}
              {mode === "mobile" && "Mobile App Upload (.apk / .aab / .ipa)"}
              {mode === "thick_client" && "Thick Client Binary Upload (.exe / .dll / .msi)"}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Runs all ready tools automatically without manual scope setup.
            </p>
          </div>
          <div className="text-xs text-emerald-500 font-medium">
            Auto-tools ready:{" "}
            {mode === "mobile"
              ? "Built-in Android/iOS Static"
              : mode === "thick_client"
                ? "Built-in PE/ELF/Electron Static"
                : ""}
            {readyTools.length > 0 ? ` ${readyTools.map((t) => t.display_name).join(", ")}` : ""}
          </div>
        </div>

        {(mode === "web" || mode === "api") && (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="md:col-span-2">
              <label className="block text-xs font-medium mb-1">
                {mode === "web" ? "Target Web URL" : "API Base URL"}
              </label>
              <input
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                placeholder={mode === "web" ? "https://example.com or http://demo.vulnsentinel.test:8080" : "https://api.example.com"}
                required={mode === "web" || !selectedFile}
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Scan Profile</label>
              <select
                value={profile}
                onChange={(e) => setProfile(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm"
              >
                <option value="quick">Quick (Fast Discovery & Safe Checks)</option>
                <option value="standard">Standard (Full Crawling + Audit)</option>
                <option value="deep">Deep (Exhaustive Checks)</option>
              </select>
            </div>
          </div>
        )}

        {mode === "web" && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div>
              <label className="block font-medium mb-1">Optional Proxy (ZAP / Burp)</label>
              <input
                value={proxyUrl}
                onChange={(e) => setProxyUrl(e.target.value)}
                placeholder="http://127.0.0.1:8080 or http://zap:8090"
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 font-mono"
              />
            </div>
            <div>
              <label className="block font-medium mb-1">Optional Authorization Header</label>
              <input
                value={authHeader}
                onChange={(e) => setAuthHeader(e.target.value)}
                placeholder="Bearer <token>"
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 font-mono"
              />
            </div>
          </div>
        )}

        {mode === "api" && (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            <div>
              <label className="block font-medium mb-1">Upload OpenAPI / Postman / GraphQL File</label>
              <input
                type="file"
                accept=".json,.yaml,.yml,.graphql"
                onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
                className="w-full text-xs"
              />
            </div>
            <div>
              <label className="block font-medium mb-1">Or Spec URL</label>
              <input
                value={specUrl}
                onChange={(e) => setSpecUrl(e.target.value)}
                placeholder="https://api.example.com/openapi.json"
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
              />
            </div>
            <div>
              <label className="block font-medium mb-1">Authorization Header</label>
              <input
                value={authHeader}
                onChange={(e) => setAuthHeader(e.target.value)}
                placeholder="Bearer <token>"
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
              />
            </div>
          </div>
        )}

        {(mode === "mobile" || mode === "thick_client") && (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 items-end">
            {mode === "mobile" && (
              <div>
                <label className="block text-xs font-medium mb-1">Platform</label>
                <select
                  value={mobilePlatform}
                  onChange={(e) => setMobilePlatform(e.target.value as "android" | "ios")}
                  className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm"
                >
                  <option value="android">Android (.apk / .aab)</option>
                  <option value="ios">iOS (.ipa)</option>
                </select>
              </div>
            )}
            <div className={mode === "mobile" ? "md:col-span-2" : "md:col-span-3"}>
              <label className="block text-xs font-medium mb-1">
                {mode === "mobile" ? "Select Mobile Package (.apk, .aab, .ipa)" : "Select Thick Client Binary (.exe, .dll, .msi, .zip)"}
              </label>
              <label className="flex items-center gap-3 px-4 py-3 rounded-lg border border-dashed border-slate-400 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 cursor-pointer text-sm">
                <Upload className="w-4 h-4 text-emerald-500" />
                <span>{selectedFile ? selectedFile.name : "Choose file to upload and analyze..."}</span>
                <input
                  type="file"
                  accept={mode === "mobile" ? ".apk,.aab,.ipa,.zip" : ".exe,.dll,.msi,.zip"}
                  onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
                  className="hidden"
                />
              </label>
            </div>
          </div>
        )}

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={submitting}
            className="flex items-center gap-2 px-5 py-2.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-medium"
          >
            <Play className="w-4 h-4" />
            {submitting ? "Starting Scan..." : "Start Automatic Scan"}
          </button>
        </div>
      </form>

      {/* Recent Runs for this Domain */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 text-sm font-semibold">
          Recent Scans
        </div>
        <table className="w-full text-sm text-left">
          <thead className="bg-slate-50 dark:bg-slate-800/50 text-xs uppercase text-slate-500">
            <tr>
              <th className="px-4 py-3">Target</th>
              <th className="px-4 py-3">Profile</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Tools</th>
              <th className="px-4 py-3">Results</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
            {domainRuns.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                  No scans started yet. Enter a target above to launch.
                </td>
              </tr>
            ) : (
              domainRuns.map((a) => (
                <tr key={a.id}>
                  <td className="px-4 py-3 font-medium">{a.target_identifier || a.name}</td>
                  <td className="px-4 py-3 text-xs">{a.profile}</td>
                  <td className="px-4 py-3 text-xs">{a.status} ({a.progress_pct}%)</td>
                  <td className="px-4 py-3 text-xs">
                    {a.scan_jobs.map((j) => `${j.scanner_name}:${j.status}`).join(", ") || "—"}
                  </td>
                  <td className="px-4 py-3 text-xs">
                    {a.target_id && (
                      <button
                        onClick={() => onOpenResults(a.target_id!)}
                        className="text-emerald-500 hover:underline font-medium"
                      >
                        View Findings
                      </button>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {(mode === "web" || mode === "api") && crawlResults.length > 0 && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold mb-3">
            Discovered Crawled Endpoints ({crawlResults.length})
          </h3>
          <ul className="divide-y divide-slate-200 dark:divide-slate-800 text-xs max-h-56 overflow-y-auto">
            {crawlResults.map((c) => (
              <li key={c.id} className="py-1.5 flex justify-between gap-4">
                <span className="font-mono break-all">{c.identifier}</span>
                <span className="text-slate-500">{String(c.metadata?.source ?? c.asset_kind)}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
