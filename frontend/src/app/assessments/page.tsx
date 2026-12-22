'use client';

import React, { useState, useEffect, useCallback, Suspense } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { api } from '@/lib/api';
import { Assessment, Target, AssessmentProfile } from '@/types';
import { DashboardLayout } from '@/components/DashboardLayout';
import { PipelineBar } from '@/components/PipelineBar';
import { AssessmentStatus } from '@/components/AssessmentStatus';
import { useAuth } from '@/lib/auth';

function AssessmentsContent() {
  const { user } = useAuth();
  const searchParams = useSearchParams();
  const preselectedTargetId = searchParams.get('target_id');

  const [assessments, setAssessments] = useState<Assessment[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [loading, setLoading] = useState(true);
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [showModal, setShowModal] = useState(false);

  // Launch Scan Form
  const [targetId, setTargetId] = useState(preselectedTargetId || '');
  const [profile, setProfile] = useState<AssessmentProfile>('FULL_AUDIT');
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    try {
      setLoading(true);
      const [aList, tList] = await Promise.all([
        api.getAssessments().catch(() => []),
        api.getTargets().catch(() => []),
      ]);
      setAssessments(aList);
      setTargets(tList);
      if (!targetId && tList.length > 0) {
        setTargetId(preselectedTargetId || tList[0].id);
      }
    } catch (err: any) {
      setErrorMsg(err.message || 'Failed to load assessments.');
    } finally {
      setLoading(false);
    }
  }, [preselectedTargetId, targetId]);

  useEffect(() => {
    loadData();
    const interval = setInterval(loadData, 8000); // Polling for running scans
    return () => clearInterval(interval);
  }, [loadData]);

  const handleLaunch = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetId) {
      setErrorMsg('Please select an authorized target.');
      return;
    }
    setSubmitting(true);
    setErrorMsg(null);
    try {
      await api.startAssessment({ target_id: targetId, profile });
      setShowModal(false);
      await loadData();
    } catch (err: any) {
      setErrorMsg(err.message || 'Failed to start assessment.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleCancel = async (assessmentId: string) => {
    if (!confirm('Are you sure you want to abort this running security assessment?')) return;
    try {
      await api.cancelAssessment(assessmentId);
      await loadData();
    } catch (err: any) {
      alert(`Error cancelling assessment: ${err.message}`);
    }
  };

  const filtered = assessments.filter(
    (a) => statusFilter === 'ALL' || a.status.toUpperCase() === statusFilter
  );

  const canStart = user?.role === 'ADMIN' || user?.role === 'SECURITY_ANALYST';

  return (
    <DashboardLayout
      pageTitle="Security Assessments & Active Scanners"
      actionButton={
        canStart && (
          <button onClick={() => setShowModal(true)} className="btn btn-primary btn-sm">
            ⚡ Launch Assessment
          </button>
        )
      }
    >
      <PipelineBar currentStage="DETECT" />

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

      {/* Filter Bar */}
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          marginBottom: '24px',
          gap: '16px',
          flexWrap: 'wrap',
        }}
      >
        <div style={{ display: 'flex', gap: '8px' }}>
          {['ALL', 'RUNNING', 'COMPLETED', 'PENDING', 'FAILED', 'CANCELLED'].map((st) => (
            <button
              key={st}
              onClick={() => setStatusFilter(st)}
              className={`btn ${statusFilter === st ? 'btn-primary' : 'btn-secondary'} btn-sm`}
              style={{ fontSize: '11px', padding: '5px 12px' }}
            >
              {st}
            </button>
          ))}
        </div>
        <div style={{ fontSize: '13px', color: 'var(--text-muted)' }}>
          Showing {filtered.length} assessment(s)
        </div>
      </div>

      {/* Assessments List */}
      {loading && assessments.length === 0 ? (
        <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '60px 0' }}>
          Polling assessment queue...
        </div>
      ) : filtered.length === 0 ? (
        <div className="glass-panel" style={{ textAlign: 'center', padding: '48px 24px' }}>
          <div style={{ fontSize: '32px', marginBottom: '12px' }}>⚡</div>
          <h3 style={{ fontSize: '16px', fontWeight: 700, color: 'var(--text-primary)' }}>
            No Assessments Found
          </h3>
          <p style={{ fontSize: '13px', color: 'var(--text-muted)', marginTop: '4px', marginBottom: '20px' }}>
            Run an automated assessment to discover attack surface endpoints and detect vulnerabilities.
          </p>
          {canStart && (
            <button onClick={() => setShowModal(true)} className="btn btn-primary btn-sm">
              Launch Assessment
            </button>
          )}
        </div>
      ) : (
        <div className="table-responsive" style={{ border: '1px solid var(--border-card)', borderRadius: 'var(--radius-lg)' }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Profile</th>
                <th>Target</th>
                <th>Status</th>
                <th>Findings Discovered</th>
                <th>Timeline</th>
                <th style={{ textAlign: 'right' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((a) => {
                const target = targets.find((t) => t.id === a.target_id);
                const findingsCount = a.findings_count || { critical: 0, high: 0, total: 0 };
                return (
                  <tr key={a.id}>
                    <td>
                      <div style={{ fontWeight: 700, color: 'var(--text-primary)' }}>
                        {a.profile.replace(/_/g, ' ')}
                      </div>
                      <div style={{ fontSize: '11px', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>
                        ID: {a.id.slice(0, 8)}...
                      </div>
                    </td>
                    <td>
                      <div style={{ fontWeight: 600 }}>{target?.name || 'Authorized Target'}</div>
                      <div style={{ fontSize: '12px', fontFamily: 'var(--font-mono)', color: 'var(--accent-cyan)' }}>
                        {target?.target_url || target?.base_url || 'Target Endpoint'}
                      </div>
                    </td>
                    <td>
                      <AssessmentStatus status={a.status} />
                    </td>
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                        <span style={{ fontWeight: 700, fontFamily: 'var(--font-mono)', color: 'var(--text-primary)' }}>
                          {findingsCount.total} total
                        </span>
                        {findingsCount.critical > 0 && (
                          <span className="badge badge-critical" style={{ fontSize: '9px', padding: '2px 5px' }}>
                            {findingsCount.critical} Crit
                          </span>
                        )}
                        {findingsCount.high > 0 && (
                          <span className="badge badge-high" style={{ fontSize: '9px', padding: '2px 5px' }}>
                            {findingsCount.high} High
                          </span>
                        )}
                      </div>
                    </td>
                    <td style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                      <div>Started: {a.started_at ? new Date(a.started_at).toLocaleTimeString() : 'Queued'}</div>
                      {a.completed_at && <div>Ended: {new Date(a.completed_at).toLocaleTimeString()}</div>}
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <div style={{ display: 'inline-flex', gap: '8px' }}>
                        {a.status === 'RUNNING' && (
                          <button
                            onClick={() => handleCancel(a.id)}
                            className="btn btn-danger btn-sm"
                            style={{ fontSize: '11px', padding: '4px 8px' }}
                          >
                            Cancel
                          </button>
                        )}
                        <Link href={`/assessments/${a.id}`} className="btn btn-secondary btn-sm" style={{ fontSize: '11px' }}>
                          Live Telemetry →
                        </Link>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* Launch Assessment Modal */}
      {showModal && (
        <div className="modal-overlay" onClick={() => setShowModal(false)}>
          <div className="modal-content" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header">
              <h3 className="panel-title">⚡ Launch Automated Security Assessment</h3>
              <button onClick={() => setShowModal(false)} className="btn btn-secondary btn-sm" style={{ padding: '4px 8px' }}>
                ✕
              </button>
            </div>

            <form onSubmit={handleLaunch}>
              <div className="form-group">
                <label className="form-label">Select Authorized Target Scope *</label>
                <select
                  required
                  className="form-select"
                  value={targetId}
                  onChange={(e) => setTargetId(e.target.value)}
                >
                  <option value="">-- Choose Target --</option>
                  {targets.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name} ({t.target_url || t.base_url})
                    </option>
                  ))}
                </select>
              </div>

              <div className="form-group">
                <label className="form-label">Assessment Profile *</label>
                <select
                  className="form-select"
                  value={profile}
                  onChange={(e) => setProfile(e.target.value as AssessmentProfile)}
                >
                  <option value="FULL_AUDIT">Full Audit (Surface Crawl + Headers + CORS + Cookies + Two-Phase Verification)</option>
                  <option value="SURFACE_DISCOVERY">Surface Discovery (Attack Surface Crawling Only)</option>
                  <option value="HEADERS_AND_SSL">Headers & SSL Policy Audit</option>
                  <option value="CORS_AND_COOKIES">CORS Reflection & Cookie Flags Audit</option>
                </select>
              </div>

              <div
                style={{
                  background: 'rgba(56, 189, 248, 0.08)',
                  border: '1px solid rgba(56, 189, 248, 0.25)',
                  padding: '12px 16px',
                  borderRadius: 'var(--radius-md)',
                  marginBottom: '20px',
                  fontSize: '12px',
                  color: 'var(--text-secondary)',
                  lineHeight: 1.5,
                }}
              >
                🔒 <strong>Zero-Trust Scope Verification:</strong> The engine validates target hostname against allowed domain bounds before dispatching analyzers. Dual-probe active validation will verify potential vulnerabilities to eliminate false positives.
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px' }}>
                <button type="button" onClick={() => setShowModal(false)} className="btn btn-secondary">
                  Cancel
                </button>
                <button type="submit" disabled={submitting} className="btn btn-primary">
                  {submitting ? 'Dispatching...' : 'Dispatch Assessment'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </DashboardLayout>
  );
}

export default function AssessmentsPage() {
  return (
    <Suspense
      fallback={
        <DashboardLayout pageTitle="Security Assessments">
          <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '60px 0' }}>
            Initializing assessment telemetry...
          </div>
        </DashboardLayout>
      }
    >
      <AssessmentsContent />
    </Suspense>
  );
}
