'use client';

import React, { useState, useEffect, useCallback } from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { api } from '@/lib/api';
import { Finding, RetestRecord, RemediationStatus } from '@/types';
import { DashboardLayout } from '@/components/DashboardLayout';
import { SeverityBadge } from '@/components/SeverityBadge';
import { EvidencePanel } from '@/components/EvidencePanel';
import { useAuth } from '@/lib/auth';

export default function FindingDetailPage() {
  const params = useParams();
  const findingId = params?.id as string;
  const { user } = useAuth();

  const [finding, setFinding] = useState<Finding | null>(null);
  const [retests, setRetests] = useState<RetestRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Remediation update form
  const [remStatus, setRemStatus] = useState<RemediationStatus>('OPEN');
  const [remNotes, setRemNotes] = useState('');
  const [updatingRem, setUpdatingRem] = useState(false);
  const [retesting, setRetesting] = useState(false);
  const [retestOutcome, setRetestOutcome] = useState<{ is_remediated: boolean; details: string } | null>(null);

  const loadData = useCallback(async () => {
    if (!findingId) return;
    try {
      setLoading(true);
      const [f, rList] = await Promise.all([
        api.getFinding(findingId),
        api.getFindingRetests(findingId).catch(() => []),
      ]);
      setFinding(f);
      setRetests(rList);
      setRemStatus(f.remediation_status);
    } catch (err: any) {
      setErrorMsg(err.message || 'Failed to load finding details.');
    } finally {
      setLoading(false);
    }
  }, [findingId]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleUpdateRemediation = async (e: React.FormEvent) => {
    e.preventDefault();
    setUpdatingRem(true);
    setErrorMsg(null);
    try {
      const updated = await api.updateRemediation(findingId, remStatus, remNotes);
      setFinding(updated);
      alert('Finding status workflow updated successfully.');
      await loadData();
    } catch (err: any) {
      setErrorMsg(err.message || 'Failed to update finding status.');
    } finally {
      setUpdatingRem(false);
    }
  };

  const handleExecuteRetest = async () => {
    setRetesting(true);
    setRetestOutcome(null);
    setErrorMsg(null);
    try {
      const res = await api.retestFinding(findingId);
      setRetestOutcome({ is_remediated: res.is_remediated, details: res.details });
      await loadData();
    } catch (err: any) {
      setErrorMsg(err.message || 'Failed to execute re-test.');
    } finally {
      setRetesting(false);
    }
  };

  const canRemediate =
    user?.role === 'ADMIN' || user?.role === 'SECURITY_ANALYST' || user?.role === 'DEVELOPER';

  return (
    <DashboardLayout
      pageTitle={finding ? `Vulnerability: ${finding.title}` : 'Finding Details'}
      actionButton={
        <div style={{ display: 'flex', gap: '8px' }}>
          <Link href="/findings" className="btn btn-secondary btn-sm">
            ← Registry
          </Link>
          {canRemediate && (
            <button
              onClick={handleExecuteRetest}
              disabled={retesting}
              className="btn btn-primary btn-sm"
            >
              {retesting ? 'Running Re-Test...' : '↻ Automated Re-Test'}
            </button>
          )}
        </div>
      }
    >
      {errorMsg && (
        <div className="alert-error" style={{ marginBottom: '20px' }}>
          ⚠️ {errorMsg}
        </div>
      )}

      {retestOutcome && (
        <div className={retestOutcome.is_remediated ? 'alert-success' : 'alert-error'} style={{ marginBottom: '24px' }}>
          <span style={{ fontSize: '24px' }}>{retestOutcome.is_remediated ? '✓' : '⚠️'}</span>
          <div>
            <div style={{ fontWeight: 700, fontSize: '14px' }}>
              {retestOutcome.is_remediated
                ? 'Automated Verification Passed: Vulnerability Remediated'
                : 'Automated Verification Failed: Weakness Still Active'}
            </div>
            <div style={{ fontSize: '13px', marginTop: '2px', opacity: 0.9 }}>
              {retestOutcome.details}
            </div>
          </div>
        </div>
      )}

      {loading && !finding ? (
        <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '60px 0' }}>
          Loading evidence chain...
        </div>
      ) : !finding ? (
        <div className="glass-panel" style={{ textAlign: 'center', padding: '40px' }}>
          <h3>Finding Not Found</h3>
        </div>
      ) : (
        <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: '24px' }}>
          
          {/* Main Finding Content */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
            
            {/* Finding Header Block */}
            <div className="glass-panel">
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '10px', alignItems: 'center' }}>
                <SeverityBadge severity={finding.severity} size="lg" />
                <span className="code-pill">CVSS v3.1: {finding.cvss_score.toFixed(1)}</span>
                <span className="code-pill">{finding.owasp_category || finding.category}</span>
                {finding.rule_id && (
                  <span className="code-pill" style={{ color: 'var(--accent-cyan)' }}>Rule: {finding.rule_id}</span>
                )}
                {finding.confidence && (
                  <span className="code-pill">Confidence: {finding.confidence}</span>
                )}
              </div>
              <h1 style={{ fontSize: '24px', fontWeight: 800, color: 'var(--text-primary)', marginTop: '16px' }}>
                {finding.title}
              </h1>
              
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px', marginTop: '20px', padding: '16px', background: 'rgba(0,0,0,0.2)', borderRadius: 'var(--radius-md)' }}>
                <div>
                  <div style={{ fontSize: '12px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Affected Endpoint</div>
                  <div style={{ fontFamily: 'var(--font-mono)', color: 'var(--accent-cyan)', fontSize: '13px', marginTop: '4px', wordBreak: 'break-all' }}>
                    {finding.affected_endpoint || 'Target Host'}
                  </div>
                </div>
                <div>
                  <div style={{ fontSize: '12px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>CVSS Vector</div>
                  <div style={{ fontFamily: 'var(--font-mono)', fontSize: '13px', marginTop: '4px' }}>
                    {finding.cvss_vector || 'N/A'}
                  </div>
                </div>
                <div>
                  <div style={{ fontSize: '12px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Validation Result</div>
                  <div style={{ fontSize: '13px', marginTop: '4px', color: finding.validation?.result === 'CONFIRMED' ? '#34d399' : 'var(--text-primary)' }}>
                    {finding.validation?.result || finding.status}
                  </div>
                </div>
                <div>
                  <div style={{ fontSize: '12px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Assessment Context</div>
                  <div style={{ fontSize: '13px', marginTop: '4px' }}>
                    <Link href={`/assessments/${finding.assessment_id}`} style={{ color: 'var(--accent-cyan)' }}>
                      View Assessment Execution ↗
                    </Link>
                  </div>
                </div>
              </div>
            </div>

            {/* Structured Remediation Section */}
            <div className="glass-panel">
              <h3 className="panel-title">Remediation Blueprint</h3>
              
              <div style={{ marginTop: '16px' }}>
                <h4 style={{ fontSize: '14px', color: 'var(--text-secondary)', marginBottom: '8px' }}>What was detected:</h4>
                <p style={{ fontSize: '14px', lineHeight: 1.6, color: 'var(--text-primary)' }}>
                  {finding.description}
                </p>
              </div>

              <div style={{ marginTop: '20px' }}>
                <h4 style={{ fontSize: '14px', color: 'var(--text-secondary)', marginBottom: '8px' }}>Why it matters (Impact):</h4>
                <p style={{ fontSize: '14px', lineHeight: 1.6, color: 'var(--text-primary)' }}>
                  {/* Since the backend schema doesn't specifically have a separate impact field yet (it returns it as part of cvss_calculator explanation or description), we display the impact context or description if not explicitly provided */}
                  The presence of this vulnerability can be leveraged by an attacker to impact the confidentiality, integrity, or availability of the target application. CVSS Score: {finding.cvss_score}.
                </p>
              </div>

              <div style={{ marginTop: '20px' }}>
                <h4 style={{ fontSize: '14px', color: 'var(--text-secondary)', marginBottom: '8px' }}>Sanitized Evidence:</h4>
                <div style={{ border: '1px solid var(--border)', borderRadius: 'var(--radius-md)' }}>
                  <EvidencePanel
                    evidence={finding.evidence}
                    verification={finding.verification}
                    remediationAdvice={finding.remediation_advice}
                    remediationSnippet={finding.remediation_code_snippet}
                  />
                </div>
              </div>

              <div style={{ marginTop: '20px' }}>
                <h4 style={{ fontSize: '14px', color: 'var(--text-secondary)', marginBottom: '8px' }}>Recommended remediation:</h4>
                <div style={{ background: 'rgba(0,0,0,0.2)', padding: '16px', borderRadius: 'var(--radius-md)' }}>
                  <div style={{ fontSize: '14px', lineHeight: 1.6 }}>{finding.remediation || finding.remediation_advice}</div>
                  {finding.remediation_code_snippet && (
                    <pre className="code-block" style={{ marginTop: '12px' }}>
                      {finding.remediation_code_snippet}
                    </pre>
                  )}
                </div>
              </div>

              <div style={{ marginTop: '20px' }}>
                <h4 style={{ fontSize: '14px', color: 'var(--text-secondary)', marginBottom: '8px' }}>Re-test instructions:</h4>
                <div style={{ fontSize: '14px', color: 'var(--text-primary)', lineHeight: 1.6, background: 'rgba(56, 189, 248, 0.05)', padding: '16px', borderRadius: 'var(--radius-md)', border: '1px solid rgba(56, 189, 248, 0.2)' }}>
                  To verify the vulnerability has been patched, you can execute the reproducible cURL command provided in the evidence panel from an authorized machine, or click the &quot;Automated Re-Test&quot; button at the top of this page to run the engine&apos;s validation probe against the endpoint.
                </div>
              </div>
            </div>

            {/* Re-Test Verification Chain */}
            {retests.length > 0 && (
              <div className="glass-panel" style={{ marginTop: '24px' }}>
                <h3 className="panel-title">Re-Test Verification Chain</h3>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '24px', marginTop: '16px' }}>
                  {retests.map((r, i) => (
                    <div key={r.id} style={{ padding: '16px', background: 'rgba(0,0,0,0.2)', borderRadius: 'var(--radius-md)', borderLeft: r.retest_result === 'FIXED' ? '4px solid #10b981' : (r.retest_result === 'REGRESSION' ? '4px solid #f97316' : '4px solid #f43f5e') }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '16px' }}>
                        <div>
                          <span style={{ fontSize: '12px', color: 'var(--text-muted)' }}>Verification Run #{retests.length - i}</span>
                          <div style={{ fontSize: '15px', fontWeight: 600, color: 'var(--text-primary)', marginTop: '4px' }}>
                            Result: {r.retest_result || (r.current_status === 'RESOLVED' ? 'FIXED' : 'STILL_PRESENT')}
                          </div>
                        </div>
                        <div style={{ fontSize: '12px', color: 'var(--text-muted)', textAlign: 'right' }}>
                          <div>{new Date(r.tested_at).toLocaleString()}</div>
                          <div style={{ marginTop: '4px' }}>Transition: {r.previous_status} → {r.current_status}</div>
                        </div>
                      </div>
                      
                      {r.notes && (
                        <div style={{ marginBottom: '16px', fontSize: '14px', lineHeight: 1.5, color: 'var(--text-secondary)' }}>
                          {r.notes}
                        </div>
                      )}

                      {r.evidence && (
                        <div style={{ marginTop: '16px' }}>
                          <div style={{ fontSize: '13px', color: 'var(--text-secondary)', marginBottom: '8px', textTransform: 'uppercase' }}>After-Fix Evidence Proof</div>
                          <div style={{ background: '#1e1e1e', padding: '12px', borderRadius: '4px', overflowX: 'auto' }}>
                            <pre style={{ margin: 0, fontSize: '12px', color: '#d4d4d4', fontFamily: 'monospace' }}>
                              {JSON.stringify(r.evidence, null, 2)}
                            </pre>
                          </div>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Sidebar */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
            
            {/* Status Workflow */}
            <div className="glass-panel">
              <h3 className="panel-title">Finding Status Workflow</h3>
              
              <div style={{ marginBottom: '16px', fontSize: '13px', color: 'var(--text-secondary)' }}>
                Created: {new Date(finding.created_at).toLocaleString()}
                <br/>
                Current Status: <strong style={{ color: 'var(--text-primary)' }}>{finding.remediation_status}</strong>
              </div>

              {canRemediate ? (
                <form onSubmit={handleUpdateRemediation}>
                  <div className="form-group">
                    <select
                      className="form-select"
                      value={remStatus}
                      onChange={(e) => setRemStatus(e.target.value as RemediationStatus)}
                    >
                      <option value="OPEN">Open</option>
                      <option value="IN_REMEDIATION">In Remediation</option>
                      <option value="READY_FOR_RETEST">Ready for Retest</option>
                      <option value="RESOLVED">Resolved</option>
                      <option value="REOPENED">Reopened</option>
                      <option value="FALSE_POSITIVE">False Positive</option>
                    </select>
                  </div>
                  <div className="form-group">
                    <textarea
                      rows={3}
                      placeholder="Notes / Jira Ticket / PR Link..."
                      className="form-textarea"
                      value={remNotes}
                      onChange={(e) => setRemNotes(e.target.value)}
                    />
                  </div>
                  <button type="submit" disabled={updatingRem} className="btn btn-primary btn-sm" style={{ width: '100%' }}>
                    {updatingRem ? 'Updating...' : 'Update Status'}
                  </button>
                </form>
              ) : (
                <div style={{ fontSize: '13px', color: 'var(--text-muted)' }}>
                  Read-only access. Only assigned engineers can update this finding&apos;s workflow state.
                </div>
              )}
            </div>

            {/* Re-test History */}
            <div className="glass-panel">
              <h3 className="panel-title">Re-Test Log ({retests.length})</h3>
              {retests.length === 0 ? (
                <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '16px 0', fontSize: '13px' }}>
                  No re-tests performed.
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '12px', maxHeight: '300px', overflowY: 'auto', paddingRight: '8px' }}>
                  {retests.map((r) => (
                    <div key={r.id} style={{ background: 'rgba(0,0,0,0.2)', padding: '12px', borderRadius: '6px', fontSize: '12px', borderLeft: r.current_status === 'RESOLVED' ? '3px solid #10b981' : '3px solid #f43f5e' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '4px' }}>
                        <span style={{ fontWeight: 700, color: r.retest_result === 'FIXED' ? '#34d399' : (r.retest_result === 'REGRESSION' ? '#fb923c' : '#fb7185') }}>
                          {r.retest_result === 'FIXED' ? '✓ Fixed' : (r.retest_result === 'REGRESSION' ? '⚠️ Regression' : '⚠️ Reproducible')}
                        </span>
                        <span style={{ color: 'var(--text-muted)' }}>{new Date(r.tested_at).toLocaleDateString()}</span>
                      </div>
                      {r.notes && <div style={{ color: 'var(--text-secondary)' }}>{r.notes}</div>}
                    </div>
                  ))}
                </div>
              )}
            </div>

          </div>
        </div>
      )}
    </DashboardLayout>
  );
}
