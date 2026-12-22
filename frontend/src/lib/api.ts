/**
 * SentinelScope API Client
 * Securely communicates with the FastAPI backend with JWT Bearer Token integration.
 */
import {
  Target,
  Assessment,
  Finding,
  HealthStatus,
  AssessmentProfile,
  RemediationStatus,
  User,
  Project,
  Endpoint,
  RetestRecord,
  AuditLog,
  AuthResponse,
  UserRole,
  DashboardMetricsResponse,
} from '@/types';

const API_BASE = '/api/v1';

// Token Management
export const authStorage = {
  getToken(): string | null {
    if (typeof window === 'undefined') return null;
    return localStorage.getItem('sentinel_jwt_token');
  },
  setToken(token: string) {
    if (typeof window === 'undefined') return;
    localStorage.setItem('sentinel_jwt_token', token);
  },
  clearToken() {
    if (typeof window === 'undefined') return;
    localStorage.removeItem('sentinel_jwt_token');
    localStorage.removeItem('sentinel_user_profile');
  },
  getUser(): User | null {
    if (typeof window === 'undefined') return null;
    const raw = localStorage.getItem('sentinel_user_profile');
    if (!raw) return null;
    try {
      return JSON.parse(raw) as User;
    } catch {
      return null;
    }
  },
  setUser(user: User) {
    if (typeof window === 'undefined') return;
    localStorage.setItem('sentinel_user_profile', JSON.stringify(user));
  },
};

async function handleResponse<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let errorMsg = `HTTP Error ${res.status}: ${res.statusText}`;
    try {
      const errorJson = await res.json();
      if (errorJson.detail) {
        errorMsg = typeof errorJson.detail === 'string'
          ? errorJson.detail
          : JSON.stringify(errorJson.detail);
      }
    } catch {
      // ignore JSON parse failure
    }

    if (res.status === 401 && typeof window !== 'undefined' && !window.location.pathname.startsWith('/login')) {
      authStorage.clearToken();
      window.location.href = '/login?expired=1';
    }

    throw new Error(errorMsg);
  }

  if (res.status === 204) {
    return {} as T;
  }
  return res.json();
}

function getAuthHeaders(extraHeaders: Record<string, string> = {}): Record<string, string> {
  const headers: Record<string, string> = { ...extraHeaders };
  const token = authStorage.getToken();
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  return headers;
}

export const api = {
  // Health
  async getHealth(): Promise<HealthStatus> {
    const res = await fetch(`${API_BASE}/health`, { cache: 'no-store' });
    return handleResponse<HealthStatus>(res);
  },

  // Auth Endpoints
  async login(payload: { email: string; password: string }): Promise<AuthResponse> {
    const res = await fetch(`${API_BASE}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await handleResponse<AuthResponse>(res);
    authStorage.setToken(data.access_token);
    authStorage.setUser(data.user);
    return data;
  },

  async guestViewerLogin(): Promise<AuthResponse> {
    const res = await fetch(`${API_BASE}/auth/guest-viewer`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
    });
    const data = await handleResponse<AuthResponse>(res);
    authStorage.setToken(data.access_token);
    authStorage.setUser(data.user);
    return data;
  },

  async register(payload: { name: string; email: string; password: string; role?: UserRole }): Promise<User> {
    const res = await fetch(`${API_BASE}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return handleResponse<User>(res);
  },

  async logout(): Promise<void> {
    try {
      await fetch(`${API_BASE}/auth/logout`, {
        method: 'POST',
        headers: getAuthHeaders(),
      });
    } catch {
      // Ignore network errors on logout
    } finally {
      authStorage.clearToken();
    }
  },

  async getMe(): Promise<User> {
    const res = await fetch(`${API_BASE}/auth/me`, {
      headers: getAuthHeaders(),
      cache: 'no-store',
    });
    const user = await handleResponse<User>(res);
    authStorage.setUser(user);
    return user;
  },

  // Projects
  async getProjects(): Promise<Project[]> {
    const res = await fetch(`${API_BASE}/projects`, {
      headers: getAuthHeaders(),
      cache: 'no-store',
    });
    return handleResponse<Project[]>(res);
  },

  async getProject(id: string): Promise<Project> {
    const res = await fetch(`${API_BASE}/projects/${id}`, {
      headers: getAuthHeaders(),
      cache: 'no-store',
    });
    return handleResponse<Project>(res);
  },

  async createProject(payload: { name: string; description?: string }): Promise<Project> {
    const res = await fetch(`${API_BASE}/projects`, {
      method: 'POST',
      headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(payload),
    });
    return handleResponse<Project>(res);
  },

  async updateProject(id: string, payload: { name?: string; description?: string }): Promise<Project> {
    const res = await fetch(`${API_BASE}/projects/${id}`, {
      method: 'PATCH',
      headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(payload),
    });
    return handleResponse<Project>(res);
  },

  async deleteProject(id: string): Promise<void> {
    const res = await fetch(`${API_BASE}/projects/${id}`, {
      method: 'DELETE',
      headers: getAuthHeaders(),
    });
    return handleResponse<void>(res);
  },

  async getProjectTargets(projectId: string): Promise<Target[]> {
    const res = await fetch(`${API_BASE}/projects/${projectId}/targets`, {
      headers: getAuthHeaders(),
      cache: 'no-store',
    });
    return handleResponse<Target[]>(res);
  },

  async getProjectAssessments(projectId: string): Promise<Assessment[]> {
    const res = await fetch(`${API_BASE}/projects/${projectId}/assessments`, {
      headers: getAuthHeaders(),
      cache: 'no-store',
    });
    return handleResponse<Assessment[]>(res);
  },

  // Targets
  async getTargets(): Promise<Target[]> {
    const res = await fetch(`${API_BASE}/targets`, {
      headers: getAuthHeaders(),
      cache: 'no-store',
    });
    return handleResponse<Target[]>(res);
  },

  async getTarget(id: string): Promise<Target> {
    const res = await fetch(`${API_BASE}/targets/${id}`, {
      headers: getAuthHeaders(),
      cache: 'no-store',
    });
    return handleResponse<Target>(res);
  },

  async createTarget(data: {
    name: string;
    target_url: string;
    project_id?: string;
    environment?: string;
    allowed_domains: string[];
    url_prefixes?: string[];
    excluded_paths?: string[];
    authorization_contact: string;
    authorization_confirmed: boolean;
  }): Promise<Target> {
    const res = await fetch(`${API_BASE}/targets`, {
      method: 'POST',
      headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(data),
    });
    return handleResponse<Target>(res);
  },

  async deleteTarget(id: string): Promise<void> {
    const res = await fetch(`${API_BASE}/targets/${id}`, {
      method: 'DELETE',
      headers: getAuthHeaders(),
    });
    return handleResponse<void>(res);
  },

  async getTargetEndpoints(targetId: string): Promise<Endpoint[]> {
    const res = await fetch(`${API_BASE}/targets/${targetId}/endpoints`, {
      headers: getAuthHeaders(),
      cache: 'no-store',
    });
    return handleResponse<Endpoint[]>(res);
  },

  async getAllEndpoints(targetId?: string): Promise<Endpoint[]> {
    const url = targetId ? `${API_BASE}/endpoints?target_id=${targetId}` : `${API_BASE}/endpoints`;
    const res = await fetch(url, {
      headers: getAuthHeaders(),
      cache: 'no-store',
    });
    return handleResponse<Endpoint[]>(res);
  },

  // Assessments
  async getAssessments(targetId?: string): Promise<Assessment[]> {
    const url = targetId
      ? `${API_BASE}/assessments?target_id=${encodeURIComponent(targetId)}`
      : `${API_BASE}/assessments`;
    const res = await fetch(url, {
      headers: getAuthHeaders(),
      cache: 'no-store',
    });
    return handleResponse<Assessment[]>(res);
  },

  async getAssessment(id: string): Promise<Assessment> {
    const res = await fetch(`${API_BASE}/assessments/${id}`, {
      headers: getAuthHeaders(),
      cache: 'no-store',
    });
    return handleResponse<Assessment>(res);
  },

  async startAssessment(payload: {
    target_id: string;
    project_id?: string;
    profile?: AssessmentProfile;
    configuration?: Record<string, any>;
  }): Promise<Assessment> {
    const res = await fetch(`${API_BASE}/assessments`, {
      method: 'POST',
      headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        target_id: payload.target_id,
        project_id: payload.project_id,
        profile: payload.profile || 'FULL_AUDIT',
        configuration: payload.configuration || {},
      }),
    });
    return handleResponse<Assessment>(res);
  },

  async cancelAssessment(id: string): Promise<Assessment> {
    const res = await fetch(`${API_BASE}/assessments/${id}/cancel`, {
      method: 'POST',
      headers: getAuthHeaders(),
    });
    return handleResponse<Assessment>(res);
  },

  // Findings
  async getFindings(params?: {
    assessment_id?: string;
    severity?: string;
    status_filter?: string;
    remediation_status?: string;
    owasp_category?: string;
  }): Promise<Finding[]> {
    const query = new URLSearchParams();
    if (params?.assessment_id) query.append('assessment_id', params.assessment_id);
    if (params?.severity && params.severity !== 'ALL') query.append('severity', params.severity);
    if (params?.status_filter && params.status_filter !== 'ALL') query.append('status_filter', params.status_filter);
    if (params?.remediation_status && params.remediation_status !== 'ALL') query.append('remediation_status', params.remediation_status);
    if (params?.owasp_category && params.owasp_category !== 'ALL') query.append('owasp_category', params.owasp_category);

    const qs = query.toString();
    const url = qs ? `${API_BASE}/findings?${qs}` : `${API_BASE}/findings`;
    const res = await fetch(url, {
      headers: getAuthHeaders(),
      cache: 'no-store',
    });
    return handleResponse<Finding[]>(res);
  },

  async getTaxonomy(version?: string): Promise<any> {
    const url = version ? `${API_BASE}/taxonomy?version=${encodeURIComponent(version)}` : `${API_BASE}/taxonomy`;
    const res = await fetch(url, {
      headers: getAuthHeaders(),
      cache: 'no-store',
    });
    return handleResponse<any>(res);
  },

  async getFinding(id: string): Promise<Finding> {
    const res = await fetch(`${API_BASE}/findings/${id}`, {
      headers: getAuthHeaders(),
      cache: 'no-store',
    });
    return handleResponse<Finding>(res);
  },

  async updateRemediation(id: string, status: RemediationStatus, notes?: string): Promise<Finding> {
    const res = await fetch(`${API_BASE}/findings/${id}/remediation`, {
      method: 'PATCH',
      headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ remediation_status: status, notes }),
    });
    return handleResponse<Finding>(res);
  },

  async retestFinding(id: string): Promise<{
    finding_id: string;
    retest_status: string;
    is_remediated: boolean;
    details: string;
    timestamp: string;
  }> {
    const res = await fetch(`${API_BASE}/findings/${id}/retest`, {
      method: 'POST',
      headers: getAuthHeaders(),
    });
    return handleResponse(res);
  },

  async getFindingRetests(findingId: string): Promise<RetestRecord[]> {
    const res = await fetch(`${API_BASE}/findings/${findingId}/retests`, {
      headers: getAuthHeaders(),
      cache: 'no-store',
    });
    return handleResponse<RetestRecord[]>(res);
  },

  // Retests
  async getRetests(findingId?: string): Promise<RetestRecord[]> {
    const url = findingId ? `${API_BASE}/retests?finding_id=${findingId}` : `${API_BASE}/retests`;
    const res = await fetch(url, {
      headers: getAuthHeaders(),
      cache: 'no-store',
    });
    return handleResponse<RetestRecord[]>(res);
  },

  // Reports
  async getReport(assessmentId: string): Promise<any> {
    const res = await fetch(`${API_BASE}/reports/${assessmentId}`, {
      headers: getAuthHeaders(),
      cache: 'no-store',
    });
    return handleResponse(res);
  },

  async downloadMarkdownReport(assessmentId: string): Promise<void> {
    const res = await fetch(`${API_BASE}/reports/${assessmentId}/markdown`, {
      headers: getAuthHeaders(),
    });
    if (!res.ok) {
      throw new Error(`Failed to download report: ${res.statusText}`);
    }
    const blob = await res.blob();
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinelscope-report-${assessmentId.slice(0, 8)}.md`;
    document.body.appendChild(a);
    a.click();
    window.URL.revokeObjectURL(url);
    document.body.removeChild(a);
  },

  getReportMarkdownUrl(assessmentId: string): string {
    return `${API_BASE}/reports/${assessmentId}/markdown`;
  },

  // Audit Logs
  async getAuditLogs(params?: { limit?: number; action?: string; assessment_id?: string }): Promise<AuditLog[]> {
    const query = new URLSearchParams();
    if (params?.limit) query.append('limit', params.limit.toString());
    else query.append('limit', '50');
    if (params?.action) query.append('action', params.action);
    if (params?.assessment_id) query.append('assessment_id', params.assessment_id);

    const url = `${API_BASE}/audit-logs?${query.toString()}`;
    const res = await fetch(url, {
      headers: getAuthHeaders(),
      cache: 'no-store',
    });
    return handleResponse<AuditLog[]>(res);
  },

  // Users
  async getUsers(): Promise<User[]> {
    const res = await fetch(`${API_BASE}/users`, {
      headers: getAuthHeaders(),
      cache: 'no-store',
    });
    return handleResponse<User[]>(res);
  },

  async updateUserRole(userId: string, role: UserRole): Promise<User> {
    const res = await fetch(`${API_BASE}/users/${userId}`, {
      method: 'PATCH',
      headers: { ...getAuthHeaders(), 'Content-Type': 'application/json' },
      body: JSON.stringify({ role }),
    });
    return handleResponse<User>(res);
  },

  async deleteUser(userId: string): Promise<void> {
    const res = await fetch(`${API_BASE}/users/${userId}`, {
      method: 'DELETE',
      headers: getAuthHeaders(),
    });
    return handleResponse<void>(res);
  },

  // Dashboard
  async getDashboardMetrics(params?: {
    project_id?: string;
    target_id?: string;
    assessment_id?: string;
    severity?: string;
    category?: string;
    status?: string;
    days?: number;
  }): Promise<DashboardMetricsResponse> {
    const query = new URLSearchParams();
    if (params) {
      Object.entries(params).forEach(([key, value]) => {
        if (value !== undefined && value !== null && value !== '') {
          query.append(key, value.toString());
        }
      });
    }
    const url = `${API_BASE}/dashboard/metrics?${query.toString()}`;
    const res = await fetch(url, {
      headers: getAuthHeaders(),
      cache: 'no-store',
    });
    return handleResponse<DashboardMetricsResponse>(res);
  },
};
