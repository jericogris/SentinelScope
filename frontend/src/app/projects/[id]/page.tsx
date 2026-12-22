'use client';

import React, { useState, useEffect, useCallback } from 'react';
import Link from 'next/link';
import { useParams, useRouter } from 'next/navigation';
import { api } from '@/lib/api';
import { Project, Target, Assessment } from '@/types';
import { DashboardLayout } from '@/components/DashboardLayout';
import { PipelineBar } from '@/components/PipelineBar';
import { AssessmentStatus } from '@/components/AssessmentStatus';
import { useAuth } from '@/lib/auth';

export default function ProjectDetailPage() {
  const params = useParams();
  const router = useRouter();
  const projectId = params?.id as string;

  const [project, setProject] = useState<Project | null>(null);
  const [targets, setTargets] = useState<Target[]>([]);
  const [assessments, setAssessments] = useState<Assessment[]>([]);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const { user } = useAuth();
  
  // Target Modal State
  const [showTargetModal, setShowTargetModal] = useState(false);
  const [targetName, setTargetName] = useState('');
  const [targetUrl, setTargetUrl] = useState('');
  const [environment, setEnvironment] = useState('DEVELOPMENT');
  const [allowedDomains, setAllowedDomains] = useState('');
  const [authContact, setAuthContact] = useState('');
  const [authConfirmed, setAuthConfirmed] = useState(false);
  const [submittingTarget, setSubmittingTarget] = useState(false);

  const handleTargetUrlChange = (url: string) => {
    setTargetUrl(url);
    try {
      if (url.startsWith('http://') || url.startsWith('https://')) {
        const parsed = new URL(url);
        if (!allowedDomains) {
          setAllowedDomains(parsed.hostname);
        }
      }
    } catch {
      // ignore
    }
  };

  const handleCreateTarget = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!authConfirmed) {
      setErrorMsg('Mandatory: You must explicitly confirm written authorization for security testing.');
      return;
    }
    setSubmittingTarget(true);
    setErrorMsg(null);
    try {
      const domains = allowedDomains.split(',').map((d) => d.trim()).filter(Boolean);
      await api.createTarget({
        name: targetName,
        target_url: targetUrl,
        project_id: projectId,
        environment,
        allowed_domains: domains.length > 0 ? domains : [new URL(targetUrl).hostname],
        authorization_contact: authContact || user?.email || 'security@sentinel.internal',
        authorization_confirmed: true,
      });

      setTargetName('');
      setTargetUrl('');
      setAllowedDomains('');
      setAuthConfirmed(false);
      setShowTargetModal(false);
      await loadData();
    } catch (err: any) {
      setErrorMsg(err.message || 'Failed to register target.');
    } finally {
      setSubmittingTarget(false);
    }
  };

  const handleStartAssessment = async (tId: string) => {
    try {
      const res = await api.startAssessment({ target_id: tId, profile: 'FULL_AUDIT' });
      router.push(`/assessments/${res.id}`);
    } catch (err: any) {
      setErrorMsg(err.message || 'Failed to start assessment.');
    }
  };

  const loadData = useCallback(async () => {
    if (!projectId) return;
    try {
      setLoading(true);
      const [proj, targetList, assessList] = await Promise.all([
        api.getProject(projectId),
        api.getProjectTargets(projectId).catch(() => []),
        api.getProjectAssessments(projectId).catch(() => []),
      ]);
      setProject(proj);
      setTargets(targetList);
      setAssessments(assessList);
    } catch (err: any) {
      setErrorMsg(err.message || 'Failed to load project details.');
    } finally {
      setLoading(false);
    }
  }, [projectId]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  return (
    <DashboardLayout
      pageTitle={project ? `Project: ${project.name}` : 'Project Details'}
      actionButton={
        <div style={{ display: 'flex', gap: '8px' }}>
          <Link href="/projects" className="btn btn-secondary btn-sm">
            ← All Projects
          </Link>
          <button onClick={() => setShowTargetModal(true)} className="btn btn-primary btn-sm">
            + Add Target to Project
          </button>
        </div>
      }
    >
      <PipelineBar currentStage="DISCOVER" />

      {errorMsg && (
        <div
          style={{
            padding: '12px 16px',
            borderRadius: 'var(--radius-md)',
            background: 'rgba(244, 63, 94, 0.15)',
            border: '1px solid rgba(244, 63, 94, 0.35)',
            color: '#fda4af',
            marginBottom: '20px',
            fontSize: '13px',
          }}
        >
          ⚠️ {errorMsg}
        </div>
      )}

      {loading ? (
        <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '60px 0' }}>
          Loading workspace details...
        </div>
      ) : !project ? (
        <div className="glass-panel" style={{ textAlign: 'center', padding: '40px' }}>
          <h3>Project Not Found</h3>
          <Link href="/projects" className="btn btn-primary btn-sm" style={{ marginTop: '16px' }}>
            Back to Projects
          </Link>
        </div>
      ) : (
        <div>
          {/* Project Summary Banner */}
          <div className="glass-panel" style={{ marginBottom: '28px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: '16px' }}>
              <div>
                <span
                  style={{
                    fontFamily: 'var(--font-mono)',
                    fontSize: '11px',
                    color: 'var(--accent-cyan)',
                    background: 'rgba(56, 189, 248, 0.1)',
                    padding: '3px 8px',
                    borderRadius: '4px',
                  }}
                >
                  PROJECT ID: {project.id}
                </span>
                <h2 style={{ fontSize: '22px', fontWeight: 800, color: 'var(--text-primary)', marginTop: '8px' }}>
                  {project.name}
                </h2>
                <p style={{ fontSize: '14px', color: 'var(--text-secondary)', marginTop: '6px', maxWidth: '800px', lineHeight: 1.6 }}>
                  {project.description || 'No description provided for this security workspace.'}
                </p>
              </div>

              <div style={{ textAlign: 'right', fontSize: '12px', color: 'var(--text-muted)' }}>
                <div>Created: <strong>{new Date(project.created_at).toLocaleDateString()}</strong></div>
                {project.owner_id && <div style={{ marginTop: '4px' }}>Owner ID: <code>{project.owner_id}</code></div>}
              </div>
            </div>
          </div>

          {/* Associated Targets */}
          <div className="glass-panel">
            <div className="panel-header">
              <h3 className="panel-title">
                <span>🎯 Scoped Targets ({targets.length})</span>
              </h3>
              <button onClick={() => setShowTargetModal(true)} className="btn btn-secondary btn-sm">
                Register Target →
              </button>
            </div>

            {targets.length === 0 ? (
              <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '24px' }}>
                No targets registered in this project yet.{' '}
                <Link href="/targets" style={{ color: 'var(--accent-cyan)' }}>
                  Add an authorized target.
                </Link>
              </div>
            ) : (
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(320px, 1fr))', gap: '16px' }}>
                {targets.map((t) => (
                  <div
                    key={t.id}
                    style={{
                      background: 'rgba(0, 0, 0, 0.25)',
                      border: '1px solid var(--border-card)',
                      borderRadius: 'var(--radius-md)',
                      padding: '16px',
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <h4 style={{ fontSize: '14px', fontWeight: 700, color: 'var(--text-primary)' }}>
                        {t.name}
                      </h4>
                      <span
                        style={{
                          fontSize: '10px',
                          fontWeight: 700,
                          padding: '2px 6px',
                          borderRadius: '4px',
                          background: t.authorization_confirmed ? 'rgba(16, 185, 129, 0.15)' : 'rgba(244, 63, 94, 0.15)',
                          color: t.authorization_confirmed ? '#34d399' : '#fb7185',
                        }}
                      >
                        {t.authorization_confirmed ? 'AUTHORIZED' : 'PENDING AUTH'}
                      </span>
                    </div>

                    <div
                      style={{
                        fontFamily: 'var(--font-mono)',
                        fontSize: '12px',
                        color: 'var(--accent-cyan)',
                        marginTop: '8px',
                        wordBreak: 'break-all',
                      }}
                    >
                      {t.target_url || t.base_url}
                    </div>

                    <div style={{ marginTop: '14px', display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
                      <Link href={`/targets/${t.id}`} className="btn btn-secondary btn-sm" style={{ fontSize: '11px' }}>
                        Inspect Target →
                      </Link>
                      {t.authorization_confirmed && (
                        <button onClick={() => handleStartAssessment(t.id)} className="btn btn-primary btn-sm" style={{ fontSize: '11px' }}>
                          Start Assessment
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Project Assessments */}
          <div className="glass-panel">
            <div className="panel-header">
              <h3 className="panel-title">
                <span>⚡ Assessments History ({assessments.length})</span>
              </h3>
              <Link href="/assessments" className="btn btn-secondary btn-sm">
                Launch Scan →
              </Link>
            </div>

            {assessments.length === 0 ? (
              <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '24px' }}>
                No security assessments run for this project yet.
              </div>
            ) : (
              <div className="table-responsive">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Profile</th>
                      <th>Status</th>
                      <th>Findings</th>
                      <th>Started</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {assessments.map((a) => (
                      <tr key={a.id}>
                        <td style={{ fontWeight: 600 }}>{a.profile.replace(/_/g, ' ')}</td>
                        <td>
                          <AssessmentStatus status={a.status} />
                        </td>
                        <td>
                          <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--accent-cyan)' }}>
                            {a.findings_count ? a.findings_count.total : 0} detected
                          </span>
                        </td>
                        <td style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                          {a.started_at ? new Date(a.started_at).toLocaleString() : 'Queued'}
                        </td>
                        <td>
                          <Link href={`/assessments/${a.id}`} className="btn btn-secondary btn-sm" style={{ fontSize: '11px' }}>
                            Inspect
                          </Link>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Target Registration Modal */}
      {showTargetModal && (
        <div className="modal-overlay" onClick={() => setShowTargetModal(false)}>
          <div className="modal-content" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header">
              <h3 className="panel-title">🎯 Register Target for {project?.name}</h3>
              <button onClick={() => setShowTargetModal(false)} className="btn btn-secondary btn-sm" style={{ padding: '4px 8px' }}>
                ✕
              </button>
            </div>

            <form onSubmit={handleCreateTarget}>
              <div className="form-group">
                <label className="form-label">Target Name *</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Staging Auth Portal"
                  className="form-input"
                  value={targetName}
                  onChange={(e) => setTargetName(e.target.value)}
                />
              </div>

              <div className="form-group">
                <label className="form-label">Target Base URL *</label>
                <input
                  type="url"
                  required
                  placeholder="https://staging.app.internal"
                  className="form-input"
                  value={targetUrl}
                  onChange={(e) => handleTargetUrlChange(e.target.value)}
                />
              </div>

              <div className="form-group">
                <label className="form-label">Scope Environment</label>
                <select
                  className="form-select"
                  value={environment}
                  onChange={(e) => setEnvironment(e.target.value)}
                >
                  <option value="DEVELOPMENT">Development</option>
                  <option value="STAGING">Staging</option>
                  <option value="PRODUCTION">Production (Authorized Only)</option>
                </select>
              </div>

              <div className="form-group">
                <label className="form-label">Allowed Hostname / Domains (comma-separated) *</label>
                <input
                  type="text"
                  required
                  placeholder="staging.app.internal, *.app.internal"
                  className="form-input"
                  value={allowedDomains}
                  onChange={(e) => setAllowedDomains(e.target.value)}
                />
              </div>

              <div className="form-group">
                <label className="form-label">Authorization Contact Email *</label>
                <input
                  type="email"
                  required
                  placeholder="security-lead@company.internal"
                  className="form-input"
                  value={authContact}
                  onChange={(e) => setAuthContact(e.target.value)}
                />
              </div>

              <div
                style={{
                  background: 'rgba(244, 63, 94, 0.1)',
                  border: '1px solid rgba(244, 63, 94, 0.3)',
                  padding: '14px',
                  borderRadius: 'var(--radius-md)',
                  marginBottom: '20px',
                }}
              >
                <label className="checkbox-label" style={{ color: '#fda4af', fontWeight: 600 }}>
                  <input
                    type="checkbox"
                    checked={authConfirmed}
                    onChange={(e) => setAuthConfirmed(e.target.checked)}
                  />
                  <span>
                    I confirm that written authorization has been obtained for security assessment on this target.
                  </span>
                </label>
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px' }}>
                <button type="button" onClick={() => setShowTargetModal(false)} className="btn btn-secondary">
                  Cancel
                </button>
                <button type="submit" disabled={submittingTarget} className="btn btn-primary">
                  {submittingTarget ? 'Registering...' : 'Authorize Target Scope'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </DashboardLayout>
  );
}
