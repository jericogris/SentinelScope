"""Initial SentinelScope PostgreSQL Schema Migration

Revision ID: 0001_initial_schema
Revises: 
Create Date: 2026-09-29 00:00:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '0001_initial_schema'
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. users
    op.create_table(
        'users',
        sa.Column('id', sa.String(length=36), primary_key=True, nullable=False),
        sa.Column('name', sa.String(length=255), nullable=False),
        sa.Column('email', sa.String(length=255), nullable=False),
        sa.Column('role', sa.String(length=50), nullable=False, server_default='DEVELOPER'),
        sa.Column('password_hash', sa.String(length=255), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index('ix_users_email', 'users', ['email'], unique=True)

    # 2. projects
    op.create_table(
        'projects',
        sa.Column('id', sa.String(length=36), primary_key=True, nullable=False),
        sa.Column('name', sa.String(length=255), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('owner_id', sa.String(length=36), sa.ForeignKey('users.id', ondelete='CASCADE'), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index('ix_projects_owner_id', 'projects', ['owner_id'], unique=False)

    # 3. targets
    op.create_table(
        'targets',
        sa.Column('id', sa.String(length=36), primary_key=True, nullable=False),
        sa.Column('project_id', sa.String(length=36), sa.ForeignKey('projects.id', ondelete='CASCADE'), nullable=True),
        sa.Column('name', sa.String(length=255), nullable=False),
        sa.Column('base_url', sa.String(length=1024), nullable=False),
        sa.Column('environment', sa.String(length=50), nullable=False, server_default='staging'),
        sa.Column('authorization_status', sa.String(length=50), nullable=False, server_default='AUTHORIZED'),
        sa.Column('allowed_domains', sa.JSON(), nullable=False),
        sa.Column('url_prefixes', sa.JSON(), nullable=True),
        sa.Column('excluded_paths', sa.JSON(), nullable=True),
        sa.Column('authorization_contact', sa.String(length=255), nullable=True),
        sa.Column('authorization_confirmed', sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column('authorization_token', sa.String(length=64), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index('ix_targets_project_id', 'targets', ['project_id'], unique=False)

    # 4. assessments
    op.create_table(
        'assessments',
        sa.Column('id', sa.String(length=36), primary_key=True, nullable=False),
        sa.Column('project_id', sa.String(length=36), sa.ForeignKey('projects.id', ondelete='CASCADE'), nullable=True),
        sa.Column('target_id', sa.String(length=36), sa.ForeignKey('targets.id', ondelete='CASCADE'), nullable=False),
        sa.Column('status', sa.String(length=50), nullable=False, server_default='PENDING'),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('configuration', sa.JSON(), nullable=False),
        sa.Column('profile', sa.String(length=50), nullable=False, server_default='FULL_AUDIT'),
        sa.Column('surface_data', sa.JSON(), nullable=True),
        sa.Column('findings_count', sa.JSON(), nullable=True),
        sa.Column('error_message', sa.String(length=1024), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index('ix_assessments_project_id', 'assessments', ['project_id'], unique=False)
    op.create_index('ix_assessments_target_id', 'assessments', ['target_id'], unique=False)

    # 5. endpoints
    op.create_table(
        'endpoints',
        sa.Column('id', sa.String(length=36), primary_key=True, nullable=False),
        sa.Column('target_id', sa.String(length=36), sa.ForeignKey('targets.id', ondelete='CASCADE'), nullable=False),
        sa.Column('url', sa.String(length=1024), nullable=False),
        sa.Column('http_method', sa.String(length=16), nullable=False, server_default='GET'),
        sa.Column('source', sa.String(length=50), nullable=False, server_default='crawler'),
        sa.Column('authentication_required', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('discovered_at', sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index('ix_endpoints_target_id', 'endpoints', ['target_id'], unique=False)

    # 6. findings
    op.create_table(
        'findings',
        sa.Column('id', sa.String(length=36), primary_key=True, nullable=False),
        sa.Column('assessment_id', sa.String(length=36), sa.ForeignKey('assessments.id', ondelete='CASCADE'), nullable=False),
        sa.Column('title', sa.String(length=255), nullable=False),
        sa.Column('description', sa.Text(), nullable=False),
        sa.Column('severity', sa.String(length=50), nullable=False, server_default='LOW'),
        sa.Column('confidence', sa.String(length=50), nullable=False, server_default='HIGH'),
        sa.Column('category', sa.String(length=100), nullable=False),
        sa.Column('cvss_score', sa.Float(), nullable=False, server_default='0.0'),
        sa.Column('status', sa.String(length=50), nullable=False, server_default='POTENTIAL_WEAKNESS'),
        sa.Column('remediation', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('cvss_vector', sa.String(length=100), nullable=True),
        sa.Column('remediation_status', sa.String(length=50), nullable=False, server_default='OPEN'),
        sa.Column('affected_endpoint', sa.String(length=1024), nullable=False),
        sa.Column('remediation_code_snippet', sa.Text(), nullable=True),
        sa.Column('evidence', sa.JSON(), nullable=True),
        sa.Column('verification', sa.JSON(), nullable=True),
    )
    op.create_index('ix_findings_assessment_id', 'findings', ['assessment_id'], unique=False)

    # 7. evidence
    op.create_table(
        'evidence',
        sa.Column('id', sa.String(length=36), primary_key=True, nullable=False),
        sa.Column('finding_id', sa.String(length=36), sa.ForeignKey('findings.id', ondelete='CASCADE'), nullable=False),
        sa.Column('type', sa.String(length=50), nullable=False, server_default='http_traffic'),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('sanitized_data', sa.JSON(), nullable=False),
        sa.Column('screenshot_path', sa.String(length=512), nullable=True),
        sa.Column('request_reference', sa.Text(), nullable=True),
        sa.Column('response_reference', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index('ix_evidence_finding_id', 'evidence', ['finding_id'], unique=False)

    # 8. retests
    op.create_table(
        'retests',
        sa.Column('id', sa.String(length=36), primary_key=True, nullable=False),
        sa.Column('finding_id', sa.String(length=36), sa.ForeignKey('findings.id', ondelete='CASCADE'), nullable=False),
        sa.Column('previous_status', sa.String(length=50), nullable=False),
        sa.Column('current_status', sa.String(length=50), nullable=False),
        sa.Column('tested_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('notes', sa.Text(), nullable=True),
    )
    op.create_index('ix_retests_finding_id', 'retests', ['finding_id'], unique=False)

    # 9. audit_logs
    op.create_table(
        'audit_logs',
        sa.Column('id', sa.String(length=36), primary_key=True, nullable=False),
        sa.Column('user_id', sa.String(length=36), sa.ForeignKey('users.id', ondelete='SET NULL'), nullable=True),
        sa.Column('action', sa.String(length=100), nullable=False),
        sa.Column('target', sa.String(length=255), nullable=True),
        sa.Column('timestamp', sa.DateTime(timezone=True), nullable=False),
        sa.Column('target_id', sa.String(length=36), nullable=True),
        sa.Column('assessment_id', sa.String(length=36), nullable=True),
        sa.Column('actor', sa.String(length=100), nullable=False, server_default='system'),
        sa.Column('details', sa.JSON(), nullable=False),
    )
    op.create_index('ix_audit_logs_user_id', 'audit_logs', ['user_id'], unique=False)
    op.create_index('ix_audit_logs_action', 'audit_logs', ['action'], unique=False)
    op.create_index('ix_audit_logs_timestamp', 'audit_logs', ['timestamp'], unique=False)
    op.create_index('ix_audit_logs_target_id', 'audit_logs', ['target_id'], unique=False)
    op.create_index('ix_audit_logs_assessment_id', 'audit_logs', ['assessment_id'], unique=False)


def downgrade() -> None:
    op.drop_table('audit_logs')
    op.drop_table('retests')
    op.drop_table('evidence')
    op.drop_table('findings')
    op.drop_table('endpoints')
    op.drop_table('assessments')
    op.drop_table('targets')
    op.drop_table('projects')
    op.drop_table('users')
