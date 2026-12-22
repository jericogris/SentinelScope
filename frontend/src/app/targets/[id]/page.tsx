'use client';

import React, { useState, useEffect, useCallback } from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { api } from '@/lib/api';
import { Target, Endpoint, Assessment } from '@/types';
import { DashboardLayout } from '@/components/DashboardLayout';
import { PipelineBar } from '@/components/PipelineBar';
import { EndpointTable } from '@/components/EndpointTable';
import { AssessmentStatus } from '@/components/AssessmentStatus';

export default function TargetDetailPage() {
  const params = useParams();
  const targetId = params?.id as string;

  const [target, setTarget] = useState<Target | null>(null);
  const [endpoints, setEndpoints] = useState<Endpoint[]>([]);
  const [assessments, setAssessments] = useState<Assessment[]>([]);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    if (!targetId) return;
    try {
      setLoading(true);
      const [t, epList, aList] = await Promise.all([
        api.getTarget(targetId),
        api.getTargetEndpoints(targetId).catch(() => []),
        api.getAssessments(targetId).catch(() => []),
      ]);
      setTarget(t);
      setEndpoints(epList);
      setAssessments(aList);
    } catch (err: any) {
      setErrorMsg(err.message || 'Failed to load target details.');
    } finally {
      setLoading(false);
    }
  }, [targetId]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  return (
    <DashboardLayout
      pageTitle={target ? `Target: ${target.name}` : 'Target Scope Details'}
      actionButton={
        <div style={{ display: 'flex', gap: '8px' }}>
          <Link href="/targets" className="btn btn-secondary btn-sm">
            ← All Targets
          </Link>
          <Link href={`/assessments?target_id=${targetId}`} className="btn btn-primary btn-sm">
            ⚡ Launch Scan
          </Link>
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
          Querying attack surface perimeter...
        </div>
      ) : !target ? (
        <div className="glass-panel" style={{ textAlign: 'center', padding: '40px' }}>
          <h3>Target Not Found</h3>
          <Link href="/targets" className="btn btn-primary btn-sm" style={{ marginTop: '16px' }}>
            Back to Targets
          </Link>
        </div>
      ) : (
        <div>
          {/* Target Metadata Banner */}
          <div className="glass-panel" style={{ marginBottom: '24px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: '16px' }}>
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <span
                    style={{
                      fontSize: '11px',
                      fontWeight: 700,
                      padding: '3px 8px',
                      borderRadius: '4px',
                      background: target.authorization_confirmed ? 'rgba(16, 185, 129, 0.15)' : 'rgba(244, 63, 94, 0.15)',
                      color: target.authorization_confirmed ? '#34d399' : '#fb7185',
                      border: `1px solid ${target.authorization_confirmed ? 'rgba(16, 185, 129, 0.3)' : 'rgba(244, 63, 94, 0.3)'}`,
                    }}
                  >
                    {target.authorization_confirmed ? '✓ SCOPE AUTHORIZED' : 'UNCONFIRMED'}
                  </span>
                  <span className="code-pill">{target.environment || 'DEVELOPMENT'}</span>
                </div>

                <h2 style={{ fontSize: '22px', fontWeight: 800, color: 'var(--text-primary)', marginTop: '8px' }}>
                  {target.name}
                </h2>
                <div
                  style={{
                    fontFamily: 'var(--font-mono)',
                    fontSize: '13px',
                    color: 'var(--accent-cyan)',
                    marginTop: '6px',
                  }}
                >
                  {target.target_url || target.base_url}
                </div>
              </div>

              <div style={{ fontSize: '12px', color: 'var(--text-muted)', textAlign: 'right' }}>
                <div>Contact: <strong>{target.authorization_contact || 'N/A'}</strong></div>
                <div style={{ marginTop: '4px' }}>Registered: {new Date(target.created_at).toLocaleDateString()}</div>
              </div>
            </div>

            <div style={{ marginTop: '16px', paddingTop: '14px', borderTop: '1px solid var(--border-subtle)' }}>
              <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '6px' }}>
                Allowed Hostnames & Domain Boundaries:
              </div>
              <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                {(target.allowed_domains || []).map((d) => (
                  <span key={d} className="code-pill">
                    {d}
                  </span>
                ))}
              </div>
            </div>
          </div>

          {/* Attack Surface Endpoints */}
          <div className="glass-panel" style={{ marginBottom: '24px' }}>
            <div className="panel-header">
              <h3 className="panel-title">
                <span>🌐 Discovered Attack Surface Endpoints ({endpoints.length})</span>
              </h3>
              <span style={{ fontSize: '12px', color: 'var(--text-muted)' }}>Surface Crawler Inventory</span>
            </div>

            <EndpointTable
              endpoints={endpoints}
              emptyMessage="No attack surface endpoints discovered yet. Run an automated assessment to trigger surface crawler discovery."
            />
          </div>

          {/* Assessment History for this target */}
          <div className="glass-panel">
            <div className="panel-header">
              <h3 className="panel-title">
                <span>⚡ Assessment Run History ({assessments.length})</span>
              </h3>
            </div>

            {assessments.length === 0 ? (
              <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '24px' }}>
                No assessments executed against this target yet.
              </div>
            ) : (
              <div className="table-responsive">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Profile</th>
                      <th>Status</th>
                      <th>Findings Discovered</th>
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
                            {a.findings_count ? a.findings_count.total : 0} findings
                          </span>
                        </td>
                        <td style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                          {a.started_at ? new Date(a.started_at).toLocaleString() : 'Queued'}
                        </td>
                        <td>
                          <Link href={`/assessments/${a.id}`} className="btn btn-secondary btn-sm" style={{ fontSize: '11px' }}>
                            Inspect Findings →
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
    </DashboardLayout>
  );
}
