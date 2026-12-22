"""
SentinelScope Domain Enums
"""
from enum import Enum


class SeverityLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


class ValidationStatus(str, Enum):
    """
    Evidence-First Validation Gate Lifecycle:
    DETECTED -> VALIDATING -> CONFIRMED / REJECTED / NEEDS_REVIEW
    """
    DETECTED = "DETECTED"
    VALIDATING = "VALIDATING"
    CONFIRMED = "CONFIRMED"
    REJECTED = "REJECTED"
    NEEDS_REVIEW = "NEEDS_REVIEW"


class EvidenceQuality(str, Enum):
    """Evidence quality assessment levels."""
    HIGH = "HIGH"
    ACCEPTABLE = "ACCEPTABLE"
    INSUFFICIENT = "INSUFFICIENT"
    MISSING = "MISSING"


class FindingStatus(str, Enum):
    # Validation Lifecycle States
    DETECTED = "DETECTED"
    VALIDATING = "VALIDATING"
    CONFIRMED = "CONFIRMED"
    REJECTED = "REJECTED"
    NEEDS_REVIEW = "NEEDS_REVIEW"

    # Backward-compatible aliases
    POTENTIAL_WEAKNESS = "POTENTIAL_WEAKNESS"
    CONFIRMED_FINDING = "CONFIRMED_FINDING"
    FALSE_POSITIVE = "FALSE_POSITIVE"

    @classmethod
    def _missing_(cls, value):
        if isinstance(value, str):
            val_u = value.strip().upper()
            if val_u in ("POTENTIAL_WEAKNESS", "DETECTED"):
                return cls.POTENTIAL_WEAKNESS
            if val_u in ("CONFIRMED_FINDING", "CONFIRMED"):
                return cls.CONFIRMED_FINDING
            if val_u in ("FALSE_POSITIVE", "REJECTED"):
                return cls.FALSE_POSITIVE
            if val_u == "NEEDS_REVIEW":
                return cls.NEEDS_REVIEW
            if val_u == "VALIDATING":
                return cls.VALIDATING
        return super()._missing_(value)


class RuleStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    ERROR = "ERROR"


class RemediationStatus(str, Enum):
    OPEN = "OPEN"
    IN_REMEDIATION = "IN_REMEDIATION"
    READY_FOR_RETEST = "READY_FOR_RETEST"
    RESOLVED = "RESOLVED"
    REOPENED = "REOPENED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class RetestResult(str, Enum):
    FIXED = "FIXED"
    STILL_PRESENT = "STILL_PRESENT"
    REGRESSION = "REGRESSION"
    INCONCLUSIVE = "INCONCLUSIVE"


class AssessmentStatus(str, Enum):
    READY_FOR_ASSESSMENT = "READY_FOR_ASSESSMENT"
    APPROVED = "APPROVED"
    RUNNING = "RUNNING"
    PENDING = "PENDING"
    
    # New Pipeline Statuses
    QUEUED = "QUEUED"
    INITIALIZING = "INITIALIZING"
    DISCOVERING = "DISCOVERING"
    SCANNING = "SCANNING"
    VALIDATING = "VALIDATING"
    GENERATING_REPORT = "GENERATING_REPORT"
    
    COMPLETED = "COMPLETED"
    CANCELLED = "CANCELLED"
    FAILED = "FAILED"

    @classmethod
    def _missing_(cls, value):
        if isinstance(value, str):
            for member in cls:
                if member.value.upper() == value.upper():
                    return member
        return super()._missing_(value)


class AssessmentProfile(str, Enum):
    FULL_AUDIT = "FULL_AUDIT"
    SURFACE_DISCOVERY = "SURFACE_DISCOVERY"
    HEADERS_AND_SSL = "HEADERS_AND_SSL"
    CORS_AND_COOKIES = "CORS_AND_COOKIES"


class OWASPCategory(str, Enum):
    A01_BROKEN_ACCESS_CONTROL = "A01:2021-Broken Access Control"
    A02_CRYPTOGRAPHIC_FAILURES = "A02:2021-Cryptographic Failures"
    A03_INJECTION = "A03:2021-Injection"
    A04_INSECURE_DESIGN = "A04:2021-Insecure Design"
    A05_SECURITY_MISCONFIGURATION = "A05:2021-Security Misconfiguration"
    A06_VULNERABLE_OUTDATED_COMPONENTS = "A06:2021-Vulnerable and Outdated Components"
    A07_IDENTIFICATION_AUTH_FAILURES = "A07:2021-Identification and Authentication Failures"
    A08_SOFTWARE_DATA_INTEGRITY_FAILURES = "A08:2021-Software and Data Integrity Failures"
    A09_LOGGING_MONITORING_FAILURES = "A09:2021-Security Logging and Monitoring Failures"
    A10_SSRF = "A10:2021-Server-Side Request Forgery"


class UserRole(str, Enum):
    ADMIN = "ADMIN"
    SECURITY_ANALYST = "SECURITY_ANALYST"
    DEVELOPER = "DEVELOPER"
    VIEWER = "VIEWER"
    AUDITOR = "AUDITOR"


class EnvironmentType(str, Enum):
    DEVELOPMENT = "development"
    STAGING = "staging"
    SANDBOX = "sandbox"
    PRODUCTION = "production"
    QA = "qa"

    @classmethod
    def _missing_(cls, value):
        if isinstance(value, str):
            for member in cls:
                if member.value.lower() == value.lower() or member.name.lower() == value.lower():
                    return member
        return super()._missing_(value)


class TargetAuthorizationStatus(str, Enum):
    APPROVED = "APPROVED"
    AUTHORIZED = "AUTHORIZED"
    PENDING = "PENDING"
    REVOKED = "REVOKED"
    REJECTED = "REJECTED"

    @classmethod
    def _missing_(cls, value):
        if isinstance(value, str):
            for member in cls:
                if member.value.upper() == value.upper():
                    return member
        return super()._missing_(value)


class EndpointSource(str, Enum):
    CRAWLER = "crawler"
    PLAYWRIGHT = "playwright"
    BROWSER = "browser"
    API_PROBE = "api_probe"
    FORM_ACTION = "form_action"
    OPENAPI = "openapi"
    PROXY = "proxy"
    MANUAL = "manual"

    @classmethod
    def _missing_(cls, value):
        if isinstance(value, str):
            for member in cls:
                if member.value.lower() == value.lower():
                    return member
        return super()._missing_(value)


class FindingConfidence(str, Enum):
    CONFIRMED = "CONFIRMED"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class EvidenceType(str, Enum):
    HTTP_TRAFFIC = "http_traffic"
    SCREENSHOT = "screenshot"
    HEADER_DIFF = "header_diff"
    CODE_SNIPPET = "code_snippet"
    LOG = "log"

