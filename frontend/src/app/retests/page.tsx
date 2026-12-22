'use client';

import React, { useState, useEffect, useCallback } from 'react';
import Link from 'next/link';
import { api } from '@/lib/api';
import { RetestRecord, Finding } from '@/types';
import { DashboardLayout } from '@/components/DashboardLayout';
import { PipelineBar } from '@/components/PipelineBar';

export default function RetestsPage() {
  const [retests, setRetests] = useState<RetestRecord[]>([]);
  const [openFindings, setOpenFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(true);
  const [retestingId, setRetestingId] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    try {
      setLoading(true);
      const [rList, fList] = await Promise.all([
        api.getRetests().catch(() => []),
        api.getFindings().catch(() => []),
      ]);
      setRetests(rList);
      // Filter out RESOLVED findings so the queue only shows unresolved ones
      setOpenFindings(fList.filter(f => f.remediation_status !== 'RESOLVED'));
    } catch (err: any) {
      setErrorMsg(err.message || 'Failed to load re-test verification history.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleRetest = async (id: string) => {
    try {
      setRetestingId(id);
      const res = await api.retestFinding(id);
      alert(
        res.is_remediated
          ? '✓ Verification PASSED: The security weakness is fixed and confirmed resolved!'
          : '⚠️ Verification FAILED: The vulnerability is still actively present on the target endpoint.'
      );
      await loadData();
    } catch (err: any) {
      alert(`Re-test verification error: ${err.message}`);
    } finally {
      setRetestingId(null);
    }
  };

  const passedCount = retests.filter((r) => r.current_status === 'RESOLVED').length;
  const failedCount = retests.length - passedCount;

  return (
    <DashboardLayout pageTitle="Automated Re-Testing & Verification">
      <PipelineBar currentStage="RE-TEST" />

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

      {/* Metrics Row */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
          gap: '16px',
          marginBottom: '28px',
        }}
      >
        <div className="glass-panel" style={{ margin: 0, padding: '18px' }}>
          <div style={{ fontSize: '11px', textTransform: 'uppercase', color: 'var(--text-muted)', fontWeight: 700 }}>
            Total Re-Tests Executed
          </div>
          <div style={{ fontSize: '28px', fontWeight: 800, color: 'var(--text-primary)', marginTop: '4px' }}>
            {retests.length}
          </div>
        </div>

        <div className="glass-panel" style={{ margin: 0, padding: '18px', borderLeft: '3px solid #10b981' }}>
          <div style={{ fontSize: '11px', textTransform: 'uppercase', color: '#34d399', fontWeight: 700 }}>
            Confirmed Remediated
          </div>
          <div style={{ fontSize: '28px', fontWeight: 800, color: '#34d399', marginTop: '4px' }}>
            {passedCount}
          </div>
        </div>

        <div className="glass-panel" style={{ margin: 0, padding: '18px', borderLeft: '3px solid #f43f5e' }}>
          <div style={{ fontSize: '11px', textTransform: 'uppercase', color: '#fb7185', fontWeight: 700 }}>
            Still Vulnerable / Failed
          </div>
          <div style={{ fontSize: '28px', fontWeight: 800, color: '#fb7185', marginTop: '4px' }}>
            {failedCount}
          </div>
        </div>

        <div className="glass-panel" style={{ margin: 0, padding: '18px', borderLeft: '3px solid #38bdf8' }}>
          <div style={{ fontSize: '11px', textTransform: 'uppercase', color: 'var(--accent-cyan)', fontWeight: 700 }}>
            Pending Re-Verification
          </div>
          <div style={{ fontSize: '28px', fontWeight: 800, color: 'var(--accent-cyan)', marginTop: '4px' }}>
            {openFindings.length}
          </div>
        </div>
      </div>

      {/* Pending Re-Verification Queue */}
      {openFindings.length > 0 && (
        <div className="glass-panel" style={{ marginBottom: '28px' }}>
          <div className="panel-header">
            <h3 className="panel-title">
              <span>⏳ Findings In Progress / Awaiting Re-Test ({openFindings.length})</span>
            </h3>
            <span style={{ fontSize: '12px', color: 'var(--text-muted)' }}>Developer Patches Ready</span>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            {openFindings.map((f) => (
              <div
                key={f.id}
                style={{
                  background: 'rgba(0, 0, 0, 0.25)',
                  border: '1px solid var(--border-card)',
                  borderRadius: 'var(--radius-md)',
                  padding: '12px 16px',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  flexWrap: 'wrap',
                  gap: '10px',
                }}
              >
                <div>
                  <div style={{ fontWeight: 700, fontSize: '14px', color: 'var(--text-primary)' }}>{f.title}</div>
                  <div style={{ fontSize: '12px', fontFamily: 'var(--font-mono)', color: 'var(--accent-cyan)', marginTop: '2px' }}>
                    {f.affected_endpoint || 'Target Host'}
                  </div>
                </div>

                <div style={{ display: 'flex', gap: '8px' }}>
                  <Link href={`/findings/${f.id}`} className="btn btn-secondary btn-sm" style={{ fontSize: '11px' }}>
                    View Evidence
                  </Link>
                  <button
                    onClick={() => handleRetest(f.id)}
                    disabled={retestingId === f.id}
                    className="btn btn-primary btn-sm"
                    style={{ fontSize: '11px' }}
                  >
                    {retestingId === f.id ? 'Verifying...' : '⚡ Trigger Re-Test'}
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Historical Verification Records Table */}
      <div className="glass-panel">
        <div className="panel-header">
          <h3 className="panel-title">
            <span>🔄 Verification Re-Test History Records</span>
          </h3>
          <span style={{ fontSize: '12px', color: 'var(--text-muted)' }}>Two-Phase Verification Engine</span>
        </div>

        {loading ? (
          <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '40px 0' }}>
            Loading verification records...
          </div>
        ) : retests.length === 0 ? (
          <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '36px' }}>
            No re-tests recorded in the audit database yet.
          </div>
        ) : (
          <div className="table-responsive">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Finding Reference</th>
                  <th>Previous Status</th>
                  <th>Re-Test Outcome</th>
                  <th>Verification Notes</th>
                  <th>Timestamp</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {retests.map((r) => {
                  const isRemediated = r.current_status === 'RESOLVED';
                  return (
                    <tr key={r.id}>
                      <td>
                        <Link
                          href={`/findings/${r.finding_id}`}
                          style={{
                            fontFamily: 'var(--font-mono)',
                            fontSize: '12px',
                            color: 'var(--accent-cyan)',
                            textDecoration: 'none',
                          }}
                        >
                          {r.finding_id.slice(0, 8)}...
                        </Link>
                      </td>
                      <td>
                        <span style={{ fontSize: '12px', color: 'var(--text-muted)' }}>{r.previous_status}</span>
                      </td>
                      <td>
                        <span
                          style={{
                            fontSize: '11px',
                            fontWeight: 700,
                            padding: '3px 8px',
                            borderRadius: '4px',
                            background: isRemediated ? 'rgba(16, 185, 129, 0.15)' : 'rgba(244, 63, 94, 0.15)',
                            color: isRemediated ? '#34d399' : '#fb7185',
                            border: `1px solid ${isRemediated ? 'rgba(16, 185, 129, 0.3)' : 'rgba(244, 63, 94, 0.3)'}`,
                          }}
                        >
                          {isRemediated ? '✓ RESOLVED' : '⚠️ STILL VULNERABLE'}
                        </span>
                      </td>
                      <td>
                        <span style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
                          {r.notes || 'Automated verification execution.'}
                        </span>
                      </td>
                      <td style={{ fontSize: '12px', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>
                        {new Date(r.tested_at).toLocaleString()}
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <Link href={`/findings/${r.finding_id}`} className="btn btn-secondary btn-sm" style={{ fontSize: '11px' }}>
                          Inspect →
                        </Link>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </DashboardLayout>
  );
}
