/**
 * SentinelScope Shared TypeScript Types
 */

export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';

export type FindingStatus = 'POTENTIAL_WEAKNESS' | 'CONFIRMED_FINDING' | 'FALSE_POSITIVE';

export type RemediationStatus = 'OPEN' | 'IN_PROGRESS' | 'RESOLVED' | 'ACCEPTED_RISK' | 'RE_TEST_PENDING';

export type AssessmentStatus = 'PENDING' | 'RUNNING' | 'COMPLETED' | 'FAILED' | 'CANCELLED';

export type AssessmentProfile = 'FULL_AUDIT' | 'SURFACE_DISCOVERY' | 'HEADERS_AND_SSL' | 'CORS_AND_COOKIES';

export type OWASPCategory =
  | 'A01:2021-Broken Access Control'
  | 'A02:2021-Cryptographic Failures'
  | 'A03:2021-Injection'
  | 'A04:2021-Insecure Design'
  | 'A05:2021-Security Misconfiguration'
  | 'A06:2021-Vulnerable and Outdated Components'
  | 'A07:2021-Identification and Authentication Failures'
  | 'A08:2021-Software and Data Integrity Failures'
  | 'A09:2021-Security Logging and Monitoring Failures'
  | 'A10:2021-Server-Side Request Forgery';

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

export interface Finding {
  id: string;
  assessment_id: string;
  title: string;
  description: string;
  owasp_category: OWASPCategory;
  cvss_score: number;
  cvss_vector: string;
  severity: SeverityLevel;
  status: FindingStatus;
  remediation_status: RemediationStatus;
  affected_endpoint: string;
  evidence?: HttpEvidence | null;
  verification?: VerificationDetails | null;
  remediation_advice: string;
  remediation_code_snippet?: string | null;
  created_at: string;
  updated_at: string;
}

export interface Target {
  id: string;
  name: string;
  target_url: string;
  allowed_domains: string[];
  url_prefixes: string[];
  excluded_paths: string[];
  authorization_contact: string;
  authorization_confirmed: boolean;
  authorization_token: string;
  created_at: string;
}

export interface Assessment {
  id: string;
  target_id: string;
  target_name?: string;
  target_url?: string;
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
  created_at: string;
}

export interface AssessmentReport {
  assessment: Assessment;
  target: Target;
  findings: Finding[];
  executive_summary: {
    risk_score: number;
    total_findings: number;
    confirmed_findings: number;
    potential_findings: number;
    owasp_distribution: Record<string, number>;
  };
  generated_at: string;
}
