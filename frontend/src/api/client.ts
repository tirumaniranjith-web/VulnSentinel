const API_BASE = import.meta.env.VITE_API_BASE_URL ?? "http://localhost:8000";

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
  organization_name: string | null;
  description: string | null;
  status: string;
  created_at: string;
}

export interface TargetItem {
  id: string;
  project_id: string;
  name: string;
  asset_type: string;
  uri_or_identifier: string;
  is_active: boolean;
}

export interface ScopeRuleItem {
  id: string;
  project_id: string;
  rule_type: string;
  pattern_type: string;
  pattern: string;
}

export interface AssessmentItem {
  id: string;
  project_id: string;
  target_id: string | null;
  name: string;
  assessment_type: string;
  profile: string;
  status: string;
  progress_pct: number;
  created_at: string;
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

export interface AttackSurfaceItem {
  id: string;
  project_id: string;
  asset_kind: string;
  identifier: string;
  technologies: string[];
  metadata: Record<string, unknown>;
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

export interface UserPrincipal {
  user_id: string;
  username: string;
  email: string;
  is_superuser: boolean;
  roles: string[];
  permissions: string[];
}

export interface UserAccount {
  id: string;
  email: string;
  username: string;
  full_name: string | null;
  is_active: boolean;
  roles: string[];
}

async function apiFetch<T>(path: string, options: RequestInit = {}, token?: string | null): Promise<T> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options.headers as Record<string, string> | undefined),
  };
  if (token) headers["Authorization"] = `Bearer ${token}`;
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
  getDashboardSummary: (t: string) => apiFetch<DashboardSummary>("/api/v1/dashboard/summary", {}, t),
  login: (username: string, password: string) =>
    apiFetch<{ access_token: string; token_type: string }>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  getMe: (t: string) => apiFetch<UserPrincipal>("/api/v1/auth/me", {}, t),
  getUsers: (t: string) => apiFetch<UserAccount[]>("/api/v1/auth/users", {}, t),
  createUser: (t: string, p: { email: string; username: string; password: string; full_name?: string; roles: string[] }) =>
    apiFetch<UserAccount>("/api/v1/auth/users", { method: "POST", body: JSON.stringify(p) }, t),
  getScanners: (t: string) => apiFetch<ScannerStatus[]>("/api/v1/scanners/status", {}, t),
  syncScanners: (t: string) => apiFetch<ScannerStatus[]>("/api/v1/scanners/sync", { method: "POST" }, t),
  getProjects: (t: string) => apiFetch<ProjectItem[]>("/api/v1/projects", {}, t),
  createProject: (t: string, p: { name: string; client_name: string; organization_name?: string; description?: string }) =>
    apiFetch<ProjectItem>("/api/v1/projects", { method: "POST", body: JSON.stringify(p) }, t),
  getTargets: (t: string, projectId: string) => apiFetch<TargetItem[]>(`/api/v1/projects/${projectId}/targets`, {}, t),
  createTarget: (t: string, projectId: string, p: { name: string; asset_type: string; uri_or_identifier: string }) =>
    apiFetch<TargetItem>(`/api/v1/projects/${projectId}/targets`, { method: "POST", body: JSON.stringify(p) }, t),
  getScopeRules: (t: string, projectId: string) => apiFetch<ScopeRuleItem[]>(`/api/v1/projects/${projectId}/scope-rules`, {}, t),
  createScopeRule: (t: string, projectId: string, p: { rule_type: string; pattern_type: string; pattern: string }) =>
    apiFetch<ScopeRuleItem>(`/api/v1/projects/${projectId}/scope-rules`, { method: "POST", body: JSON.stringify(p) }, t),
  getAssessments: (t: string) => apiFetch<AssessmentItem[]>("/api/v1/assessments", {}, t),
  createAssessment: (
    t: string,
    p: {
      project_id: string;
      target_id: string;
      name: string;
      assessment_type: string;
      profile: string;
      high_impact_authorized?: boolean;
      authorization_reference?: string;
    }
  ) => apiFetch<AssessmentItem>("/api/v1/assessments", { method: "POST", body: JSON.stringify(p) }, t),
  executeAssessment: (
    t: string,
    assessmentId: string,
    scanners?: string[],
    options?: Record<string, unknown>,
    executeAsync = true
  ) =>
    apiFetch<Record<string, unknown>>(
      `/api/v1/assessments/${assessmentId}/execute`,
      {
        method: "POST",
        body: JSON.stringify({
          scanners: scanners?.length ? scanners : null,
          execute_async: executeAsync,
          options: options ?? {},
        }),
      },
      t
    ),
  getFindings: (t: string, query = "") => apiFetch<FindingItem[]>(`/api/v1/findings${query}`, {}, t),
  getFindingDetail: (t: string, id: string) => apiFetch<FindingDetail>(`/api/v1/findings/${id}`, {}, t),
  updateFindingStatus: (t: string, id: string, validation_status: string) =>
    apiFetch<FindingItem>(`/api/v1/findings/${id}/status`, { method: "PATCH", body: JSON.stringify({ validation_status }) }, t),
  retestFinding: (t: string, id: string, new_status: string, notes?: string) =>
    apiFetch(`/api/v1/findings/${id}/retest`, { method: "POST", body: JSON.stringify({ new_status, notes }) }, t),
  addFindingComment: (t: string, id: string, body: string) =>
    apiFetch(`/api/v1/findings/${id}/comments`, { method: "POST", body: JSON.stringify({ body }) }, t),
  getEvidence: (t: string) => apiFetch<EvidenceItem[]>("/api/v1/evidence", {}, t),
  getReports: (t: string) => apiFetch<ReportItem[]>("/api/v1/reports", {}, t),
  generateReport: (t: string, p: Record<string, unknown>) =>
    apiFetch<ReportItem>("/api/v1/reports/generate", { method: "POST", body: JSON.stringify(p) }, t),
  getAuditLogs: (t: string) => apiFetch<Array<{ id: string; action: string; resource_type: string; created_at: string; details: Record<string, unknown> }>>("/api/v1/platform/audit-logs", {}, t),
  getAttackSurface: (t: string, projectId?: string) =>
    apiFetch<AttackSurfaceItem[]>(`/api/v1/platform/attack-surface${projectId ? `?project_id=${projectId}` : ""}`, {}, t),
  importBurpXml: async (t: string, projectId: string, assessmentId: string, file: File) => {
    const fd = new FormData();
    fd.append("project_id", projectId);
    fd.append("assessment_id", assessmentId);
    fd.append("file", file);
    const resp = await fetch(`${API_BASE}/api/v1/findings/import/burp-xml`, {
      method: "POST",
      headers: { Authorization: `Bearer ${t}` },
      body: fd,
    });
    if (!resp.ok) {
      const errBody = await resp.json().catch(() => ({ message: resp.statusText }));
      throw new Error(errBody.message || errBody.detail || `HTTP ${resp.status}`);
    }
    return resp.json() as Promise<{ imported_findings: number; scanner_source: string }>;
  },
};
