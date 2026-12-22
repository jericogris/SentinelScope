/**
 * SentinelScope Frontend TypeScript Interfaces
 */

export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
export type FindingStatus = 'DETECTED' | 'VALIDATING' | 'CONFIRMED' | 'REJECTED' | 'NEEDS_REVIEW' | 'POTENTIAL_WEAKNESS' | 'CONFIRMED_FINDING' | 'FALSE_POSITIVE';
export type RemediationStatus = 'OPEN' | 'IN_REMEDIATION' | 'READY_FOR_RETEST' | 'RESOLVED' | 'REOPENED' | 'FALSE_POSITIVE';
export type AssessmentStatus =
  | 'READY_FOR_ASSESSMENT'
  | 'APPROVED'
  | 'RUNNING'
  | 'COMPLETED'
  | 'FAILED'
  | 'CANCELLED'
  | 'QUEUED'
  | 'INITIALIZING'
  | 'DISCOVERING'
  | 'SCANNING'
  | 'VALIDATING'
  | 'GENERATING_REPORT'
  | 'PENDING';
export type AssessmentProfile = 'FULL_AUDIT' | 'SURFACE_DISCOVERY' | 'HEADERS_AND_SSL' | 'CORS_AND_COOKIES';
export type UserRole = 'ADMIN' | 'SECURITY_ANALYST' | 'DEVELOPER' | 'VIEWER';

export interface User {
  id: string;
  name: string;
  email: string;
  role: UserRole;
  created_at: string;
  permissions?: string[];
}

export interface AuthResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: User;
}

export interface Project {
  id: string;
  name: string;
  description?: string | null;
  owner_id?: string | null;
  created_at: string;
  updated_at?: string;
  targets?: Target[];
}

export interface HttpEvidence {
  endpoint: string;
  method: string;
  request_headers: Record<string, string>;
  request_body?: string | null;
  response_status: number;
  response_headers: Record<string, string>;
  response_snippet?: string | null;
  extracted_token_or_proof?: string | null;
  timestamp: string;
}

export interface VerificationDetails {
  is_verified: boolean;
  confirmation_method: string;
  attempt_count: number;
  proof_details: string;
  reproducible_curl?: string | null;
}

export type ValidationStatus = 'DETECTED' | 'VALIDATING' | 'CONFIRMED' | 'REJECTED' | 'NEEDS_REVIEW';

export interface ValidationResult {
  result: ValidationStatus;
  confidence: string;
  evidence?: any;
  explanation: string;
  validator: string;
  timestamp: string;
  repeatability?: boolean;
  affected_endpoint?: string | null;
  expected_security_condition?: string | null;
  evidence_quality?: string;
  false_positive_indicators?: string[];
  attempt_count?: number;
  details?: Record<string, any>;
}

export interface Finding {
  id: string;
  assessment_id: string;
  title: string;
  description: string;
  owasp_category: string;
  category?: string;
  rule_id?: string | null;
  asvs_control?: string | null;
  cvss_score: number;
  cvss_vector: string;
  severity: SeverityLevel;
  confidence?: string;
  status: FindingStatus;
  remediation_status: RemediationStatus;
  affected_endpoint: string;
  evidence?: HttpEvidence | null;
  verification?: VerificationDetails | null;
  validation?: ValidationResult | null;
  validation_result?: ValidationResult | null;
  remediation_advice: string;
  remediation?: string;
  remediation_code_snippet?: string | null;
  created_at: string;
  updated_at: string;
}

export interface Target {
  id: string;
  name: string;
  target_url?: string;
  base_url?: string;
  project_id?: string | null;
  environment?: string;
  allowed_domains: string[];
  url_prefixes?: string[];
  excluded_paths?: string[];
  authorization_contact: string;
  authorization_confirmed: boolean;
  authorization_token?: string;
  created_at: string;
  updated_at?: string;
  endpoints?: Endpoint[];
}

export interface Endpoint {
  id: string;
  target_id: string;
  url: string;
  http_method: string;
  source: string;
  authentication_required: boolean;
  discovered_at: string;
}

export interface Assessment {
  id: string;
  target_id: string;
  project_id?: string | null;
  started_by?: string | null;
  profile: AssessmentProfile;
  status: AssessmentStatus;
  started_at?: string | null;
  completed_at?: string | null;
  findings_count: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
    total: number;
  };
  configuration?: Record<string, any>;
  scope?: Record<string, any>;
  authorization_state?: Record<string, any>;
  error_message?: string | null;
  created_at: string;
  updated_at?: string;
}

export type RetestResult = 'FIXED' | 'STILL_PRESENT' | 'REGRESSION' | 'INCONCLUSIVE';

export interface RetestRecord {
  id: string;
  finding_id: string;
  previous_status: string;
  current_status: string;
  tested_at: string;
  notes?: string | null;
  finding_title?: string;
  retest_result?: RetestResult;
  evidence?: any;
}

export interface AuditLog {
  id: string;
  user_id?: string | null;
  action: string;
  target?: string | null;
  timestamp: string;
  target_id?: string | null;
  assessment_id?: string | null;
  actor: string;
  details: Record<string, any>;
}

export interface HealthStatus {
  status: string;
  timestamp: string;
  version: string;
  environment: string;
  subsystems: {
    api: string;
    database: string;
    engine: string;
    scope_enforcement: string;
  };
}

export interface TimeSeriesData {
  date: string;
  count: number;
}

export interface DashboardMetricsResponse {
  risk_overview: Record<string, number>;
  severity_distribution: Record<string, number>;
  owasp_distribution: Record<string, number>;
  validation_distribution: Record<string, number>;
  remediation_distribution: Record<string, number>;
  retest_distribution: Record<string, number>;
  assessment_history: TimeSeriesData[];
}
