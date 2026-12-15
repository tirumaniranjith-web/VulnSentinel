const API_BASE =
  import.meta.env.VITE_API_BASE_URL ??
  (typeof window !== "undefined" && window.location.port === "5173"
    ? "http://localhost:8000"
    : typeof window !== "undefined"
      ? window.location.origin
      : "http://localhost:8000");

export interface DependencyHealth {
  healthy: boolean;
  detail: string;
}

export interface SystemHealthResponse {
  service: string;
  version: string;
  environment: string;
  status: string;
  dependencies: {
    database: DependencyHealth;
    redis: DependencyHealth;
    docker: DependencyHealth;
  };
  scanners: { total: number; ready: number; missing_or_unavailable: number };
  metrics: { projects: number; targets: number; assessments: number; scan_jobs: number; findings: number };
}

export interface DashboardSummary {
  totals: { projects: number; assessments: number; findings: number };
  severity_breakdown: Record<string, number>;
  validation_breakdown: Record<string, number>;
  confirmed_vs_potential: { confirmed: number; potential: number };
  assessment_distribution: Record<string, number>;
  remediation_progress: Record<string, number>;
  recent_scan_activities: Array<{
    id: string;
    name: string;
    assessment_type: string;
    profile: string;
    status: string;
    progress_pct: number;
    created_at: string;
  }>;
  scanner_execution_failures: Array<{
    id: string;
    assessment_id: string;
    scanner_name: string;
    exit_code: number | null;
    error_message: string | null;
    created_at: string;
  }>;
  vulnerability_trends: Array<{ date: string; count: number }>;
}

export interface ScannerStatus {
  name: string;
  display_name: string;
  category: string;
  execution_mode: string;
  binary_or_image: string;
  available: boolean;
  status: string;
  version: string | null;
  message: string;
  checked_at: string;
}

export interface ProjectItem {
  id: string;
  name: string;
  slug: string;
  client_name: string;
  status: string;
  created_at: string;
}

export interface TargetOverviewItem {
  id: string;
  project_id: string;
  name: string;
  asset_type: string;
  uri_or_identifier: string;
  finding_count: number;
  latest_assessment_id: string | null;
  latest_assessment_status: string;
  created_at: string;
}

export interface LiveScanJob {
  id: string;
  scanner_name: string;
  status: string;
  exit_code: number | null;
  error_message: string | null;
  metrics: Record<string, unknown>;
  started_at: string | null;
  completed_at: string | null;
}

export interface LiveAssessment {
  id: string;
  project_id: string;
  target_id: string | null;
  target_identifier: string | null;
  name: string;
  assessment_type: string;
  profile: string;
  status: string;
  progress_pct: number;
  started_at: string | null;
  completed_at: string | null;
  scan_jobs: LiveScanJob[];
}

export interface FindingItem {
  id: string;
  project_id: string;
  assessment_id: string;
  title: string;
  affected_asset: string;
  url_or_component: string | null;
  http_method: string | null;
  parameter: string | null;
  scanner_source: string;
  severity: string;
  confidence: number;
  validation_status: string;
  retest_status: string;
  cvss_v4_score: number | null;
  cvss_v3_score: number | null;
  cvss_vector: string | null;
  epss_score: number | null;
  cwe_id: string | null;
  cve_id: string | null;
  owasp_category: string | null;
  analysis_mode: string;
  corroborated_by: string[];
  detected_at: string;
}

export interface EvidenceItem {
  id: string;
  finding_id: string;
  artifact_type: string;
  storage_path: string;
  sha256_digest: string;
  mime_type: string | null;
  size_bytes: number;
  redacted: boolean;
  created_at: string;
}

export interface FindingDetail extends FindingItem {
  description: string;
  reproduction_steps: string | null;
  actual_result: string | null;
  expected_result: string | null;
  technical_impact: string | null;
  business_impact: string | null;
  remediation: string | null;
  references: string[];
  evidence_artifacts: EvidenceItem[];
  comments: Array<{ id: string; body: string; created_at: string }>;
  retests: Array<{ id: string; previous_status: string | null; new_status: string; notes: string | null; tested_at: string }>;
}

export interface ReportItem {
  id: string;
  project_id: string;
  template_type: string;
  format: string;
  title: string;
  status: string;
  sha256_digest: string | null;
  created_at: string;
}

export interface AttackSurfaceItem {
  id: string;
  project_id: string;
  asset_kind: string;
  identifier: string;
  technologies: string[];
  metadata: Record<string, unknown>;
}

async function apiFetch<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options.headers as Record<string, string> | undefined),
  };
  const resp = await fetch(`${API_BASE}${path}`, { ...options, headers });
  if (!resp.ok) {
    const errBody = await resp.json().catch(() => ({ message: resp.statusText }));
    throw new Error(errBody.message || errBody.detail || `HTTP ${resp.status}`);
  }
  return resp.json() as Promise<T>;
}

export const apiClient = {
  baseUrl: API_BASE,
  getHealth: () => apiFetch<SystemHealthResponse>("/api/v1/system/health"),
  getDashboardSummary: () => apiFetch<DashboardSummary>("/api/v1/dashboard/summary"),
  getScanners: () => apiFetch<ScannerStatus[]>("/api/v1/scanners/status"),
  syncScanners: () => apiFetch<ScannerStatus[]>("/api/v1/scanners/sync", { method: "POST" }),
  getProjects: () => apiFetch<ProjectItem[]>("/api/v1/projects"),
  getTargets: () => apiFetch<TargetOverviewItem[]>("/api/v1/targets"),
  quickUrlScan: (payload: {
    target_identifier: string;
    asset_type: "web" | "api";
    name?: string;
    profile: string;
    proxy_url?: string;
    spec_location?: string;
    auth_header?: string;
  }) =>
    apiFetch<{ project_id: string; target_id: string; assessment_id: string; status: string }>(
      "/api/v1/targets/quick-scan",
      { method: "POST", body: JSON.stringify(payload) }
    ),
  uploadAndScan: async (params: {
    asset_type: "api" | "android" | "ios" | "thick_client";
    file: File;
    base_url?: string;
    profile?: string;
  }) => {
    const fd = new FormData();
    fd.append("asset_type", params.asset_type);
    fd.append("file", params.file);
    if (params.base_url) fd.append("base_url", params.base_url);
    if (params.profile) fd.append("profile", params.profile);
    const resp = await fetch(`${API_BASE}/api/v1/targets/upload-scan`, {
      method: "POST",
      body: fd,
    });
    if (!resp.ok) {
      const errBody = await resp.json().catch(() => ({ message: resp.statusText }));
      throw new Error(errBody.message || errBody.detail || `HTTP ${resp.status}`);
    }
    return resp.json() as Promise<{ project_id: string; target_id: string; assessment_id: string; status: string }>;
  },
  getLiveAssessments: () => apiFetch<LiveAssessment[]>("/api/v1/assessments/live"),
  getFindings: (params?: { target_id?: string; project_id?: string; severity?: string }) => {
    const qs = new URLSearchParams();
    if (params?.target_id) qs.set("target_id", params.target_id);
    if (params?.project_id) qs.set("project_id", params.project_id);
    if (params?.severity) qs.set("severity", params.severity);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return apiFetch<FindingItem[]>(`/api/v1/findings${suffix}`);
  },
  getFindingDetail: (id: string) => apiFetch<FindingDetail>(`/api/v1/findings/${id}`),
  updateFindingStatus: (id: string, validation_status: string) =>
    apiFetch<FindingItem>(`/api/v1/findings/${id}/status`, {
      method: "PATCH",
      body: JSON.stringify({ validation_status }),
    }),
  retestFinding: (id: string, new_status: string, notes?: string) =>
    apiFetch(`/api/v1/findings/${id}/retest`, {
      method: "POST",
      body: JSON.stringify({ new_status, notes }),
    }),
  addFindingComment: (id: string, body: string) =>
    apiFetch(`/api/v1/findings/${id}/comments`, {
      method: "POST",
      body: JSON.stringify({ body }),
    }),
  uploadFindingScreenshot: async (findingId: string, file: File) => {
    const fd = new FormData();
    fd.append("file", file);
    const resp = await fetch(`${API_BASE}/api/v1/findings/${findingId}/screenshots`, {
      method: "POST",
      body: fd,
    });
    if (!resp.ok) {
      const errBody = await resp.json().catch(() => ({ message: resp.statusText }));
      throw new Error(errBody.message || errBody.detail || `HTTP ${resp.status}`);
    }
    return resp.json() as Promise<{ id: string; artifact_type: string; sha256_digest: string }>;
  },
  importBurpXml: async (projectId: string, assessmentId: string, file: File) => {
    const fd = new FormData();
    fd.append("project_id", projectId);
    fd.append("assessment_id", assessmentId);
    fd.append("file", file);
    const resp = await fetch(`${API_BASE}/api/v1/findings/import/burp-xml`, {
      method: "POST",
      body: fd,
    });
    if (!resp.ok) {
      const errBody = await resp.json().catch(() => ({ message: resp.statusText }));
      throw new Error(errBody.message || errBody.detail || `HTTP ${resp.status}`);
    }
    return resp.json() as Promise<{ imported_findings: number; scanner_source: string }>;
  },
  getEvidence: () => apiFetch<EvidenceItem[]>("/api/v1/evidence"),
  getReports: () => apiFetch<ReportItem[]>("/api/v1/reports"),
  generateReport: (p: Record<string, unknown>) =>
    apiFetch<ReportItem>("/api/v1/reports/generate", { method: "POST", body: JSON.stringify(p) }),
  getAttackSurface: (projectId?: string) =>
    apiFetch<AttackSurfaceItem[]>(`/api/v1/platform/attack-surface${projectId ? `?project_id=${projectId}` : ""}`),
};
