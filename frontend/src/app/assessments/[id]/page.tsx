'use client';

import React, { useState, useEffect, useCallback } from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { api } from '@/lib/api';
import { Assessment, Target, Finding, AuditLog } from '@/types';
import { DashboardLayout } from '@/components/DashboardLayout';
import { AssessmentStatus } from '@/components/AssessmentStatus';
import { FindingCard } from '@/components/FindingCard';

const PIPELINE_STEPS = [
  { id: 'DISCOVER', label: 'DISCOVER', match: ['QUEUED', 'INITIALIZING', 'DISCOVERING'] },
  { id: 'DETECT', label: 'DETECT', match: ['SCANNING'] },
  { id: 'VALIDATE', label: 'VALIDATE', match: ['VALIDATING'] },
  { id: 'EVIDENCE', label: 'EVIDENCE', match: ['GENERATING_REPORT'] },
  { id: 'REPORT', label: 'REPORT', match: ['COMPLETED'] },
  { id: 'RE_TEST', label: 'RE-TEST', match: ['COMPLETED_RETEST'] }, // Conceptual final step
];

export default function AssessmentDetailPage() {
  const params = useParams();
  const assessmentId = params?.id as string;

  const [assessment, setAssessment] = useState<Assessment | null>(null);
  const [target, setTarget] = useState<Target | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [now, setNow] = useState<Date>(new Date());

  const loadData = useCallback(async () => {
    if (!assessmentId) return;
    try {
      const assess = await api.getAssessment(assessmentId);
      setAssessment(assess);

      const [tgt, fList, logs] = await Promise.all([
        api.getTarget(assess.target_id).catch(() => null),
        api.getFindings({ assessment_id: assessmentId }).catch(() => []),
        api.getAuditLogs({ assessment_id: assessmentId }).catch(() => []),
      ]);
      setTarget(tgt);
      setFindings(fList);
      setAuditLogs(logs);
    } catch (err: any) {
      setErrorMsg(err.message || 'Failed to load assessment telemetry.');
    } finally {
      setLoading(false);
    }
  }, [assessmentId]);

  useEffect(() => {
    loadData();
    const interval = setInterval(() => {
      setNow(new Date());
    }, 1000);
    return () => clearInterval(interval);
  }, [loadData]);

  useEffect(() => {
    const isRunning = assessment && !['COMPLETED', 'FAILED', 'CANCELLED'].includes(assessment.status);
    if (!isRunning) return;
    const poller = setInterval(loadData, 3000);
    return () => clearInterval(poller);
  }, [assessment?.status, loadData]);

  if (loading && !assessment) {
    return (
      <DashboardLayout pageTitle="Assessment Telemetry">
        <div style={{ textAlign: 'center', padding: '60px', color: 'var(--text-muted)' }}>
          Streaming scan telemetry...
        </div>
      </DashboardLayout>
    );
  }

  if (!assessment) {
    return (
      <DashboardLayout pageTitle="Assessment Telemetry">
        <div className="glass-panel" style={{ textAlign: 'center', padding: '40px' }}>
          <h3>Assessment Not Found</h3>
          <Link href="/assessments" className="btn btn-primary btn-sm" style={{ marginTop: '16px' }}>
            Back to Assessments
          </Link>
        </div>
      </DashboardLayout>
    );
  }

  const isCompleted = assessment.status === 'COMPLETED';
  const isFailed = assessment.status === 'FAILED' || assessment.status === 'CANCELLED';

  // Determine current pipeline index
  let currentIndex = -1;
  if (isCompleted) {
    currentIndex = PIPELINE_STEPS.length - 2; // Stops at REPORT
  } else if (!isFailed) {
    currentIndex = PIPELINE_STEPS.findIndex((s) => s.match.includes(assessment.status));
    if (currentIndex === -1) currentIndex = 0;
  }

  // Calculate elapsed time
  let elapsedStr = '00:00';
  if (assessment.started_at) {
    const start = new Date(assessment.started_at).getTime();
    const end = assessment.completed_at ? new Date(assessment.completed_at).getTime() : now.getTime();
    const diff = Math.max(0, Math.floor((end - start) / 1000));
    const m = Math.floor(diff / 60).toString().padStart(2, '0');
    const s = (diff % 60).toString().padStart(2, '0');
    elapsedStr = `${m}:${s}`;
  }

  // Stats
  const confirmed = findings.filter(f => f.status === 'CONFIRMED' || f.status === 'CONFIRMED_FINDING').length;
  const rejected = findings.filter(f => f.status === 'REJECTED' || f.status === 'FALSE_POSITIVE').length;
  const needsReview = findings.filter(f => f.status === 'NEEDS_REVIEW').length;
  const detected = findings.length;
  
  // surface data might only be present if completed
  const surface = (assessment as any).surface_data || {};
  const endpointsDiscovered = surface?.discovered_urls?.length ?? (isCompleted ? 0 : 'Scanning...');

  return (
    <DashboardLayout
      pageTitle={`Assessment: ${assessment.profile.replace(/_/g, ' ')}`}
      actionButton={
        <div style={{ display: 'flex', gap: '8px' }}>
          <Link href="/assessments" className="btn btn-secondary btn-sm">
            ← Back
          </Link>
          <a
            href={api.getReportMarkdownUrl(assessmentId)}
            target="_blank"
            rel="noopener noreferrer"
            className="btn btn-primary btn-sm"
          >
            📄 Markdown Report
          </a>
        </div>
      }
    >
      {errorMsg && (
        <div className="alert-error" style={{ marginBottom: '20px' }}>
          ⚠️ {errorMsg}
        </div>
      )}

      {/* Visual Pipeline */}
      <div className="glass-panel" style={{ marginBottom: '24px', padding: '24px' }}>
        <h4 style={{ marginBottom: '16px', color: 'var(--text-secondary)' }}>Assessment Execution Pipeline</h4>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px', position: 'relative' }}>
          {PIPELINE_STEPS.map((step, idx) => {
            const isPast = !isFailed && idx < currentIndex;
            const isActive = !isFailed && idx === currentIndex;
            const color = isPast ? 'var(--accent-cyan)' : isActive ? '#fff' : 'var(--text-muted)';
            const border = isActive ? '2px solid var(--accent-cyan)' : '2px solid transparent';
            const bg = isPast ? 'rgba(56, 189, 248, 0.1)' : isActive ? 'rgba(56, 189, 248, 0.2)' : 'rgba(255,255,255,0.02)';

            return (
              <React.Fragment key={step.id}>
                <div style={{ 
                  display: 'flex', 
                  flexDirection: 'column', 
                  alignItems: 'center', 
                  gap: '8px', 
                  flex: 1 
                }}>
                  <div style={{
                    padding: '8px 16px',
                    borderRadius: 'var(--radius-sm)',
                    background: bg,
                    border: border,
                    color: color,
                    fontSize: '12px',
                    fontWeight: isActive ? 700 : 500,
                    letterSpacing: '1px',
                    boxShadow: isActive ? '0 0 10px rgba(56,189,248,0.2)' : 'none',
                    transition: 'all 0.3s ease'
                  }}>
                    {step.label}
                  </div>
                </div>
                {idx < PIPELINE_STEPS.length - 1 && (
                  <div style={{ color: isPast ? 'var(--accent-cyan)' : 'var(--border)', fontSize: '18px' }}>
                    ↓
                  </div>
                )}
              </React.Fragment>
            );
          })}
        </div>
        
        {isFailed && (
          <div style={{ textAlign: 'center', marginTop: '16px', color: '#f43f5e', fontWeight: 700 }}>
            PIPELINE HALTED: {assessment.status}
          </div>
        )}
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: '24px', marginBottom: '24px' }}>
        
        {/* Real-time Stats */}
        <div className="glass-panel">
          <h3 className="panel-title">Real-Time Statistics</h3>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px', marginTop: '16px' }}>
            <div className="stat-box">
              <div className="stat-label">Assessment Status</div>
              <div className="stat-value"><AssessmentStatus status={assessment.status} /></div>
            </div>
            <div className="stat-box">
              <div className="stat-label">Elapsed Time</div>
              <div className="stat-value" style={{ fontFamily: 'var(--font-mono)' }}>{elapsedStr}</div>
            </div>
            <div className="stat-box">
              <div className="stat-label">Endpoints Discovered</div>
              <div className="stat-value">{endpointsDiscovered}</div>
            </div>
            <div className="stat-box">
              <div className="stat-label">Rules Executed</div>
              <div className="stat-value">{isCompleted ? 'Complete' : 'N/A'}</div>
            </div>
            <div className="stat-box">
              <div className="stat-label">Total Detections</div>
              <div className="stat-value">{detected}</div>
            </div>
            <div className="stat-box">
              <div className="stat-label" style={{ color: '#f43f5e' }}>Confirmed Findings</div>
              <div className="stat-value">{confirmed}</div>
            </div>
            <div className="stat-box">
              <div className="stat-label" style={{ color: '#10b981' }}>Rejected Detections</div>
              <div className="stat-value">{rejected}</div>
            </div>
            <div className="stat-box">
              <div className="stat-label" style={{ color: '#f59e0b' }}>Findings Requiring Review</div>
              <div className="stat-value">{needsReview}</div>
            </div>
          </div>
        </div>

        {/* Activity Timeline */}
        <div className="glass-panel">
          <h3 className="panel-title">Activity Timeline</h3>
          <div style={{ marginTop: '16px', display: 'flex', flexDirection: 'column', gap: '12px', maxHeight: '350px', overflowY: 'auto' }}>
            {auditLogs.length === 0 ? (
              <div style={{ color: 'var(--text-muted)', fontSize: '13px' }}>No timeline events yet.</div>
            ) : (
              auditLogs.map((log) => (
                <div key={log.id} style={{ display: 'flex', gap: '12px', fontSize: '13px' }}>
                  <div style={{ color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', minWidth: '70px' }}>
                    {new Date(log.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                  </div>
                  <div style={{ color: 'var(--text-primary)' }}>
                    {log.action.replace(/_/g, ' ')}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

      </div>

      {/* Findings Generated */}
      <div className="glass-panel">
        <div className="panel-header">
          <h3 className="panel-title">🛡️ Vulnerabilities Detected ({findings.length})</h3>
          <span style={{ fontSize: '12px', color: 'var(--text-muted)' }}>Two-Phase Active Verification Output</span>
        </div>
        {findings.length === 0 ? (
          <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '36px' }}>
            {assessment.status === 'RUNNING' || assessment.status === 'SCANNING' || assessment.status === 'VALIDATING'
              ? 'Active analyzers are probing target endpoints. Findings will appear here in real time...'
              : 'No vulnerabilities or weaknesses detected during this assessment.'}
          </div>
        ) : (
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(360px, 1fr))', gap: '16px' }}>
            {findings.map((f) => (
              <FindingCard key={f.id} finding={f} />
            ))}
          </div>
        )}
      </div>

    </DashboardLayout>
  );
}
