'use client';

import React, { useState, useEffect, useCallback } from 'react';
import Link from 'next/link';
import { api } from '@/lib/api';
import { Assessment, Target } from '@/types';
import { DashboardLayout } from '@/components/DashboardLayout';
import { PipelineBar } from '@/components/PipelineBar';

export default function ReportsPage() {
  const [assessments, setAssessments] = useState<Assessment[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Selected Report Modal
  const [selectedReport, setSelectedReport] = useState<any | null>(null);
  const [loadingReport, setLoadingReport] = useState(false);

  const loadData = useCallback(async () => {
    try {
      setLoading(true);
      const [aList, tList] = await Promise.all([
        api.getAssessments().catch(() => []),
        api.getTargets().catch(() => []),
      ]);
      setAssessments(aList.filter((a) => a.status === 'COMPLETED' || (a.findings_count && a.findings_count.total > 0)));
      setTargets(tList);
    } catch (err: any) {
      setErrorMsg(err.message || 'Failed to load executive reports.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const viewReport = async (assessmentId: string) => {
    try {
      setLoadingReport(true);
      const rep = await api.getReport(assessmentId);
      setSelectedReport(rep);
    } catch (err: any) {
      alert(`Error loading report: ${err.message}`);
    } finally {
      setLoadingReport(false);
    }
  };

  return (
    <DashboardLayout pageTitle="Executive Security Reports Hub">
      <PipelineBar currentStage="REPORT" />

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

      <div style={{ marginBottom: '20px' }}>
        <h2 style={{ fontSize: '18px', fontWeight: 800, color: 'var(--text-primary)' }}>
          Assessment Audits & Compliance Documentation
        </h2>
        <p style={{ fontSize: '13px', color: 'var(--text-secondary)', marginTop: '4px' }}>
          Generate cryptographic executive security reports with CVSS v3.1 scoring, OWASP Top 10 breakdown, and verified evidence chains.
        </p>
      </div>

      {loading ? (
        <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '60px 0' }}>
          Compiling security assessment records...
        </div>
      ) : assessments.length === 0 ? (
        <div className="glass-panel" style={{ textAlign: 'center', padding: '48px 24px' }}>
          <div style={{ fontSize: '32px', marginBottom: '12px' }}>📄</div>
          <h3 style={{ fontSize: '16px', fontWeight: 700, color: 'var(--text-primary)' }}>
            No Reports Ready
          </h3>
          <p style={{ fontSize: '13px', color: 'var(--text-muted)', marginTop: '4px', marginBottom: '20px' }}>
            Run an assessment to completion to generate structured vulnerability reports.
          </p>
          <Link href="/assessments" className="btn btn-primary btn-sm">
            Go to Assessments →
          </Link>
        </div>
      ) : (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(360px, 1fr))', gap: '20px' }}>
          {assessments.map((a) => {
            const target = targets.find((t) => t.id === a.target_id);
            const counts = a.findings_count || { critical: 0, high: 0, medium: 0, low: 0, total: 0 };
            const riskRating =
              counts.critical > 0
                ? { label: 'CRITICAL RISK', color: '#f43f5e', bg: 'rgba(244, 63, 94, 0.15)' }
                : counts.high > 0
                ? { label: 'HIGH RISK', color: '#f97316', bg: 'rgba(249, 115, 22, 0.15)' }
                : counts.medium > 0
                ? { label: 'MEDIUM RISK', color: '#eab308', bg: 'rgba(234, 179, 8, 0.15)' }
                : { label: 'LOW RISK', color: '#38bdf8', bg: 'rgba(56, 189, 248, 0.15)' };

            return (
              <div
                key={a.id}
                className="glass-panel"
                style={{
                  margin: 0,
                  display: 'flex',
                  flexDirection: 'column',
                  justifyContent: 'space-between',
                }}
              >
                <div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span
                      style={{
                        fontSize: '10px',
                        fontWeight: 700,
                        padding: '3px 8px',
                        borderRadius: '4px',
                        backgroundColor: riskRating.bg,
                        color: riskRating.color,
                        border: `1px solid ${riskRating.color}`,
                      }}
                    >
                      {riskRating.label}
                    </span>
                    <span style={{ fontSize: '11px', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>
                      {a.completed_at ? new Date(a.completed_at).toLocaleDateString() : 'Active'}
                    </span>
                  </div>

                  <h3 style={{ fontSize: '16px', fontWeight: 700, color: 'var(--text-primary)', marginTop: '10px' }}>
                    {a.profile.replace(/_/g, ' ')}
                  </h3>

                  <div style={{ fontSize: '13px', color: 'var(--text-secondary)', marginTop: '4px' }}>
                    Target: <strong style={{ color: 'var(--accent-cyan)' }}>{target?.name || 'Authorized Target'}</strong>
                  </div>

                  {/* Findings breakdown counts */}
                  <div
                    style={{
                      display: 'flex',
                      gap: '8px',
                      marginTop: '16px',
                      background: 'rgba(0, 0, 0, 0.25)',
                      padding: '10px 12px',
                      borderRadius: 'var(--radius-md)',
                      fontSize: '12px',
                    }}
                  >
                    <div>
                      <span style={{ color: 'var(--text-muted)' }}>Total: </span>
                      <strong style={{ color: 'var(--text-primary)' }}>{counts.total}</strong>
                    </div>
                    <div>•</div>
                    <div>
                      <span style={{ color: '#f43f5e' }}>Crit: </span>
                      <strong>{counts.critical}</strong>
                    </div>
                    <div>•</div>
                    <div>
                      <span style={{ color: '#f97316' }}>High: </span>
                      <strong>{counts.high}</strong>
                    </div>
                    <div>•</div>
                    <div>
                      <span style={{ color: '#eab308' }}>Med: </span>
                      <strong>{counts.medium}</strong>
                    </div>
                  </div>
                </div>

                <div
                  style={{
                    display: 'flex',
                    gap: '8px',
                    marginTop: '20px',
                    paddingTop: '14px',
                    borderTop: '1px solid var(--border-subtle)',
                  }}
                >
                  <button
                    onClick={() => viewReport(a.id)}
                    disabled={loadingReport}
                    className="btn btn-secondary btn-sm"
                    style={{ flex: 1, justifyContent: 'center', fontSize: '11px' }}
                  >
                    👁️ Inspect Report
                  </button>
                  <button
                    onClick={() => api.downloadMarkdownReport(a.id)}
                    className="btn btn-primary btn-sm"
                    style={{ flex: 1, justifyContent: 'center', fontSize: '11px' }}
                  >
                    📥 Download Markdown
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Interactive Report View Modal */}
      {selectedReport && (
        <div className="modal-overlay" onClick={() => setSelectedReport(null)}>
          <div className="modal-content" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header">
              <h3 className="panel-title">📄 Executive Assessment Report</h3>
              <button onClick={() => setSelectedReport(null)} className="btn btn-secondary btn-sm" style={{ padding: '4px 8px' }}>
                ✕
              </button>
            </div>

            <div>
              <div style={{ marginBottom: '16px' }}>
                <h4 style={{ fontSize: '18px', fontWeight: 800, color: 'var(--text-primary)' }}>
                  {selectedReport.target?.name || 'Security Assessment Target'}
                </h4>
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: '12px', color: 'var(--accent-cyan)' }}>
                  {selectedReport.target?.target_url}
                </div>
              </div>

              {selectedReport.executive_summary && (
                <div
                  style={{
                    background: 'rgba(56, 189, 248, 0.08)',
                    border: '1px solid rgba(56, 189, 248, 0.25)',
                    padding: '16px',
                    borderRadius: 'var(--radius-md)',
                    marginBottom: '20px',
                  }}
                >
                  <h5 style={{ fontSize: '13px', fontWeight: 700, color: 'var(--accent-cyan)', marginBottom: '6px' }}>
                    Executive Risk Summary
                  </h5>
                  <div style={{ fontSize: '13px', color: 'var(--text-primary)', lineHeight: 1.5 }}>
                    Aggregate Risk Rating:{' '}
                    <strong>{selectedReport.executive_summary.aggregate_risk_score}</strong>
                  </div>
                </div>
              )}

              <div style={{ fontSize: '13px', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '8px' }}>
                Full Markdown Specification:
              </div>
              <pre className="code-block" style={{ maxHeight: '350px' }}>
                {JSON.stringify(selectedReport, null, 2)}
              </pre>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px', marginTop: '20px' }}>
                <button
                  onClick={() => api.downloadMarkdownReport(selectedReport.assessment_id)}
                  className="btn btn-primary"
                >
                  Download Raw Markdown (.md)
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </DashboardLayout>
  );
}
