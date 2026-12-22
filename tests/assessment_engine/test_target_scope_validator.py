"""
Unit Tests for TargetScopeValidator: Pre-Assessment Security Gate
Validates all 7 pre-assessment security checks and proves that unauthorized
or out-of-scope targets are strictly rejected.
"""
import pytest
from shared.enums import (
    AssessmentProfile,
    EnvironmentType,
    TargetAuthorizationStatus,
    UserRole,
)
from assessment_engine.core.target_scope_validator import (
    TargetScopeValidator,
    TargetScopeValidationError,
)


class MockUser:
    def __init__(self, role: str = UserRole.ADMIN.value, email: str = "secops@sentinel.internal", user_id: str = "user-1"):
        self.id = user_id
        self.role = role
        self.email = email


class MockTarget:
    def __init__(
        self,
        project_id: str = "proj-100",
        name: str = "Staging API Gateway",
        base_url: str = "https://api.staging.sentinel.internal",
        environment: str = EnvironmentType.STAGING.value,
        authorization_status: str = TargetAuthorizationStatus.APPROVED.value,
        authorization_confirmed: bool = True,
        allowed_domains: list = None,
        url_prefixes: list = None,
        excluded_paths: list = None,
        assessment_scope: dict = None,
    ):
        self.id = "target-100"
        self.project_id = project_id
        self.name = name
        self.base_url = base_url
        self.target_url = base_url
        self.environment = environment
        self.authorization_status = authorization_status
        self.authorization_confirmed = authorization_confirmed
        self.allowed_domains = allowed_domains or [
            "api.staging.sentinel.internal",
            "*.staging.sentinel.internal",
        ]
        self.url_prefixes = url_prefixes or []
        self.excluded_paths = excluded_paths or [
            "/logout",
            "/signout",
            "/delete-account",
            "/admin/wipe",
        ]
        self.assessment_scope = assessment_scope or {
            "allowed_modes": ["FULL_AUDIT", "SURFACE_DISCOVERY", "HEADERS_AND_SSL", "CORS_AND_COOKIES"]
        }


# =========================================================================
# Check 1: Target belongs to a project
# =========================================================================

def test_check_1_target_must_belong_to_project():
    validator = TargetScopeValidator()
    user = MockUser(role=UserRole.ADMIN.value)

    # 1. Target with None project_id
    orphan_target = MockTarget(project_id=None)
    with pytest.raises(TargetScopeValidationError) as exc:
        validator.validate(target=orphan_target, user=user)
    assert exc.value.check_number == 1
    assert exc.value.rule == "TARGET_MUST_BELONG_TO_PROJECT"

    # 2. Target with empty string project_id
    empty_proj_target = MockTarget(project_id="")
    with pytest.raises(TargetScopeValidationError) as exc:
        validator.validate(target=empty_proj_target, user=user)
    assert exc.value.check_number == 1


# =========================================================================
# Check 2: User has permission
# =========================================================================

def test_check_2_user_must_be_authenticated_and_authorized():
    validator = TargetScopeValidator()
    target = MockTarget()

    # 1. None user
    with pytest.raises(TargetScopeValidationError) as exc1:
        validator.validate(target=target, user=None)
    assert exc1.value.check_number == 2
    assert exc1.value.rule == "USER_AUTHENTICATION_REQUIRED"

    # 2. DEVELOPER role cannot launch assessments
    dev_user = MockUser(role=UserRole.DEVELOPER.value, email="dev@sentinel.internal")
    with pytest.raises(TargetScopeValidationError) as exc2:
        validator.validate(target=target, user=dev_user)
    assert exc2.value.check_number == 2
    assert exc2.value.rule == "USER_PERMISSION_DENIED"

    # 3. VIEWER role cannot launch assessments
    viewer_user = MockUser(role=UserRole.VIEWER.value, email="viewer@sentinel.internal")
    with pytest.raises(TargetScopeValidationError) as exc3:
        validator.validate(target=target, user=viewer_user)
    assert exc3.value.check_number == 2
    assert exc3.value.rule == "USER_PERMISSION_DENIED"

    # 4. SECURITY_ANALYST is permitted
    analyst_user = MockUser(role=UserRole.SECURITY_ANALYST.value, email="analyst@sentinel.internal")
    receipt = validator.validate(target=target, user=analyst_user)
    assert receipt["authorized"] is True


# =========================================================================
# Check 3: Target has authorization_status = APPROVED
# =========================================================================

def test_check_3_target_must_be_approved():
    validator = TargetScopeValidator()
    user = MockUser()

    # 1. PENDING status
    pending_target = MockTarget(authorization_status=TargetAuthorizationStatus.PENDING.value)
    with pytest.raises(TargetScopeValidationError) as exc1:
        validator.validate(target=pending_target, user=user)
    assert exc1.value.check_number == 3
    assert exc1.value.rule == "TARGET_AUTHORIZATION_NOT_APPROVED"

    # 2. REVOKED status
    revoked_target = MockTarget(authorization_status=TargetAuthorizationStatus.REVOKED.value)
    with pytest.raises(TargetScopeValidationError) as exc2:
        validator.validate(target=revoked_target, user=user)
    assert exc2.value.check_number == 3

    # 3. REJECTED status
    rejected_target = MockTarget(authorization_status=TargetAuthorizationStatus.REJECTED.value)
    with pytest.raises(TargetScopeValidationError) as exc3:
        validator.validate(target=rejected_target, user=user)
    assert exc3.value.check_number == 3

    # 4. Unconfirmed authorization
    unconfirmed_target = MockTarget(
        authorization_status=TargetAuthorizationStatus.APPROVED.value,
        authorization_confirmed=False
    )
    with pytest.raises(TargetScopeValidationError) as exc4:
        validator.validate(target=unconfirmed_target, user=user)
    assert exc4.value.check_number == 3


# =========================================================================
# Check 4: URL belongs to the configured allowlist
# =========================================================================

def test_check_4_url_allowlist_and_safety():
    validator = TargetScopeValidator()
    user = MockUser()

    # 1. Malformed URL
    bad_url_target = MockTarget(base_url="not a valid url at all")
    with pytest.raises(TargetScopeValidationError) as exc1:
        validator.validate(target=bad_url_target, user=user)
    assert exc1.value.check_number == 4

    # 2. Scheme restricted (non-HTTP/HTTPS)
    ftp_target = MockTarget(base_url="ftp://api.staging.sentinel.internal/files")
    with pytest.raises(TargetScopeValidationError) as exc2:
        validator.validate(target=ftp_target, user=user)
    assert exc2.value.check_number == 4
    assert exc2.value.rule == "URL_SCHEME_RESTRICTED"

    file_target = MockTarget(base_url="file:///etc/passwd")
    with pytest.raises(TargetScopeValidationError) as exc3:
        validator.validate(target=file_target, user=user)
    assert exc3.value.check_number == 4
    assert exc3.value.rule == "URL_SCHEME_RESTRICTED"

    # 3. Path prefix violation
    scoped_prefix_target = MockTarget(
        base_url="https://api.staging.sentinel.internal/v1/auth",
        url_prefixes=["https://api.staging.sentinel.internal/v1/auth"]
    )
    # Attempting to scan /v1/billing when prefix is /v1/auth
    with pytest.raises(TargetScopeValidationError) as exc4:
        validator.validate(
            target=scoped_prefix_target,
            user=user,
            target_url="https://api.staging.sentinel.internal/v1/billing"
        )
    assert exc4.value.check_number == 4
    assert exc4.value.rule == "URL_PREFIX_RESTRICTED"

    # 4. Critical excluded paths
    with pytest.raises(TargetScopeValidationError) as exc5:
        validator.validate(
            target=MockTarget(),
            user=user,
            target_url="https://api.staging.sentinel.internal/admin/wipe"
        )
    assert exc5.value.check_number == 4
    assert exc5.value.rule == "PATH_EXCLUDED_FROM_ASSESSMENT"


# =========================================================================
# Check 5: Hostname matches approved domain (Arbitrary Target Rejection)
# =========================================================================

def test_check_5_hostname_matches_approved_domain():
    validator = TargetScopeValidator()
    user = MockUser()

    # 1. Arbitrary internet target (e.g. google.com or unapproved bank)
    rogue_target = MockTarget(
        base_url="https://arbitrary-bank.com",
        allowed_domains=["sentinel.internal"]
    )
    with pytest.raises(TargetScopeValidationError) as exc1:
        validator.validate(target=rogue_target, user=user)
    assert exc1.value.check_number == 5
    assert exc1.value.rule == "HOSTNAME_NOT_IN_APPROVED_DOMAINS"

    # 2. Subdomain Prefix collision bypass attempt:
    # Allowed: "sentinel.internal", Attacker: "evil-sentinel.internal"
    prefix_collision_target = MockTarget(
        base_url="https://evil-sentinel.internal",
        allowed_domains=["sentinel.internal"]
    )
    with pytest.raises(TargetScopeValidationError) as exc2:
        validator.validate(target=prefix_collision_target, user=user)
    assert exc2.value.check_number == 5

    # 3. Subdomain Suffix hijack bypass attempt:
    # Allowed: "*.sentinel.internal", Attacker: "sentinel.internal.attacker.com"
    suffix_hijack_target = MockTarget(
        base_url="https://sentinel.internal.attacker.com",
        allowed_domains=["*.sentinel.internal"]
    )
    with pytest.raises(TargetScopeValidationError) as exc3:
        validator.validate(target=suffix_hijack_target, user=user)
    assert exc3.value.check_number == 5

    # 4. AWS Metadata SSRF IP attempt
    metadata_ssrf_target = MockTarget(
        base_url="http://169.254.169.254/latest/meta-data",
        allowed_domains=["*.sentinel.internal"]
    )
    with pytest.raises(TargetScopeValidationError) as exc4:
        validator.validate(target=metadata_ssrf_target, user=user)
    assert exc4.value.check_number == 5

    # 5. Legitimate wildcard subdomain match succeeds
    wildcard_target = MockTarget(
        base_url="https://subapp.staging.sentinel.internal",
        allowed_domains=["*.staging.sentinel.internal"]
    )
    receipt = validator.validate(target=wildcard_target, user=user)
    assert receipt["authorized"] is True


# =========================================================================
# Check 6: Assessment mode is allowed
# =========================================================================

def test_check_6_assessment_mode_permitted():
    validator = TargetScopeValidator()
    user = MockUser()

    # 1. Completely unrecognized / bogus mode
    with pytest.raises(TargetScopeValidationError) as exc1:
        validator.validate(
            target=MockTarget(),
            user=user,
            assessment_mode="DESTRUCTIVE_EXPLOIT_DROP_TABLES"
        )
    assert exc1.value.check_number == 6
    assert exc1.value.rule == "INVALID_ASSESSMENT_MODE"

    # 2. Target scope only allows passive mode: HEADERS_AND_SSL
    passive_only_target = MockTarget(
        assessment_scope={"allowed_modes": ["HEADERS_AND_SSL"]}
    )
    with pytest.raises(TargetScopeValidationError) as exc2:
        validator.validate(
            target=passive_only_target,
            user=user,
            assessment_mode=AssessmentProfile.FULL_AUDIT.value
        )
    assert exc2.value.check_number == 6
    assert exc2.value.rule == "ASSESSMENT_MODE_DISALLOWED_FOR_TARGET"

    # Allowed mode succeeds
    receipt = validator.validate(
        target=passive_only_target,
        user=user,
        assessment_mode=AssessmentProfile.HEADERS_AND_SSL.value
    )
    assert receipt["authorized"] is True


# =========================================================================
# Check 7: Environment is permitted (Block PRODUCTION by default)
# =========================================================================

def test_check_7_environment_permitted_and_block_production():
    validator = TargetScopeValidator()
    user = MockUser()

    # 1. PRODUCTION is blocked by default
    prod_target = MockTarget(environment=EnvironmentType.PRODUCTION.value)
    with pytest.raises(TargetScopeValidationError) as exc1:
        validator.validate(target=prod_target, user=user)
    assert exc1.value.check_number == 7
    assert exc1.value.rule == "PRODUCTION_ENVIRONMENT_BLOCKED"

    # 2. Uppercase PRODUCTION string is also blocked
    prod_target_upper = MockTarget(environment="PRODUCTION")
    with pytest.raises(TargetScopeValidationError) as exc2:
        validator.validate(target=prod_target_upper, user=user)
    assert exc2.value.check_number == 7
    assert exc2.value.rule == "PRODUCTION_ENVIRONMENT_BLOCKED"

    # 3. Explicit production override permits when authorized
    override_validator = TargetScopeValidator(allow_production=True)
    receipt_prod = override_validator.validate(target=prod_target, user=user)
    assert receipt_prod["authorized"] is True

    # 4. Unknown/unpermitted environment rejected
    unmanaged_target = MockTarget(environment="ROGUE_UNMANAGED_CLOUD")
    with pytest.raises(TargetScopeValidationError) as exc3:
        validator.validate(target=unmanaged_target, user=user)
    assert exc3.value.check_number == 7
    assert exc3.value.rule == "ENVIRONMENT_NOT_PERMITTED"

    # 5. Permitted environments succeed
    for env in [EnvironmentType.DEVELOPMENT.value, EnvironmentType.STAGING.value, EnvironmentType.SANDBOX.value]:
        target = MockTarget(environment=env)
        receipt = validator.validate(target=target, user=user)
        assert receipt["authorized"] is True
        assert len(receipt["checks_verified"]) == 7


# =========================================================================
# Authorization Receipt Integrity
# =========================================================================

def test_authorization_receipt_audit_integrity():
    validator = TargetScopeValidator()
    user = MockUser(role=UserRole.ADMIN.value, email="auditor@secops.internal", user_id="user-999")
    target = MockTarget(
        project_id="proj-audit-01",
        base_url="https://api.staging.sentinel.internal",
        environment="SANDBOX"
    )

    receipt = validator.validate(
        target=target,
        user=user,
        assessment_mode=AssessmentProfile.SURFACE_DISCOVERY.value
    )

    assert receipt["authorized"] is True
    assert receipt["project_id"] == "proj-audit-01"
    assert receipt["target_id"] == "target-100"
    assert receipt["started_by"] == "user-999"
    assert receipt["user_email"] == "auditor@secops.internal"
    assert receipt["user_role"] == "ADMIN"
    assert receipt["environment"] == "SANDBOX"
    assert receipt["assessment_mode"] == "SURFACE_DISCOVERY"
    assert "validated_at" in receipt
    assert len(receipt["checks_verified"]) == 7
