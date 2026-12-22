'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { api } from '@/lib/api';
import { Finding, SeverityLevel, RemediationStatus } from '@/types';
import { DashboardLayout } from '@/components/DashboardLayout';
import { PipelineBar } from '@/components/PipelineBar';
import { FindingCard } from '@/components/FindingCard';

const OWASP_CATEGORIES = [
  { code: 'ALL', label: 'All', title: 'All OWASP Categories' },
  { code: 'A01', label: 'A01', title: 'A01: Broken Access Control' },
  { code: 'A02', label: 'A02', title: 'A02: Cryptographic Failures' },
  { code: 'A03', label: 'A03', title: 'A03: Injection' },
  { code: 'A04', label: 'A04', title: 'A04: Insecure Design' },
  { code: 'A05', label: 'A05', title: 'A05: Security Misconfiguration' },
  { code: 'A06', label: 'A06', title: 'A06: Vulnerable and Outdated Components' },
  { code: 'A07', label: 'A07', title: 'A07: Identification and Authentication Failures' },
  { code: 'A08', label: 'A08', title: 'A08: Software and Data Integrity Failures' },
  { code: 'A09', label: 'A09', title: 'A09: Security Logging and Monitoring Failures' },
  { code: 'A10', label: 'A10', title: 'A10: Server-Side Request Forgery (SSRF)' },
];

export default function FindingsPage() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Filters
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [remediationFilter, setRemediationFilter] = useState<string>('ALL');
  const [owaspFilter, setOwaspFilter] = useState<string>('ALL');
  const [retestingId, setRetestingId] = useState<string | null>(null);

  const loadFindings = useCallback(async () => {
    try {
      setLoading(true);
      const data = await api.getFindings({
        severity: severityFilter,
        remediation_status: remediationFilter,
        owasp_category: owaspFilter,
      });
      setFindings(data);
    } catch (err: any) {
      setErrorMsg(err.message || 'Failed to query vulnerabilities.');
    } finally {
      setLoading(false);
    }
  }, [remediationFilter, severityFilter, owaspFilter]);

  useEffect(() => {
    loadFindings();
  }, [loadFindings]);

  const handleRetest = async (id: string) => {
    try {
      setRetestingId(id);
      const res = await api.retestFinding(id);
      alert(
        res.is_remediated
          ? '✓ Verification PASSED: Vulnerability is remediated and marked RESOLVED!'
          : '⚠️ Verification FAILED: Vulnerability is still reproducible on the target.'
      );
      await loadFindings();
    } catch (err: any) {
      alert(`Re-test verification error: ${err.message}`);
    } finally {
      setRetestingId(null);
    }
  };

  const filtered = findings.filter((f) => {
    const s = search.toLowerCase();
    const matchesSearch =
      f.title.toLowerCase().includes(s) ||
      (f.affected_endpoint && f.affected_endpoint.toLowerCase().includes(s)) ||
      (f.owasp_category && f.owasp_category.toLowerCase().includes(s)) ||
      (f.rule_id && f.rule_id.toLowerCase().includes(s)) ||
      (f.asvs_control && f.asvs_control.toLowerCase().includes(s));

    const matchesOwasp =
      owaspFilter === 'ALL' ||
      (f.owasp_category && f.owasp_category.toUpperCase().includes(owaspFilter.toUpperCase())) ||
      (f.category && f.category.toUpperCase().includes(owaspFilter.toUpperCase()));

    return matchesSearch && matchesOwasp;
  });

  return (
    <DashboardLayout pageTitle="Vulnerabilities & Findings Registry">
      <PipelineBar currentStage="VALIDATE" />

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

      {/* OWASP Category Taxonomy Filter */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: '10px',
          marginBottom: '16px',
          padding: '12px 16px',
          borderRadius: 'var(--radius-lg)',
          background: 'rgba(15, 23, 42, 0.75)',
          border: '1px solid var(--border-card)',
          overflowX: 'auto',
          scrollbarWidth: 'thin',
        }}
      >
        <span
          style={{
            fontSize: '11px',
            fontWeight: 700,
            textTransform: 'uppercase',
            letterSpacing: '0.6px',
            color: 'var(--text-muted)',
            whiteSpace: 'nowrap',
            display: 'flex',
            alignItems: 'center',
            gap: '6px',
          }}
        >
          <span>🎯</span> OWASP Filter:
        </span>
        <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
          {OWASP_CATEGORIES.map((cat) => {
            const isActive = owaspFilter === cat.code;
            return (
              <button
                key={cat.code}
                onClick={() => setOwaspFilter(cat.code)}
                title={cat.title}
                style={{
                  padding: '5px 12px',
                  borderRadius: '6px',
                  fontSize: '12px',
                  fontWeight: isActive ? 700 : 500,
                  fontFamily: 'var(--font-mono)',
                  cursor: 'pointer',
                  transition: 'all 0.15s ease',
                  border: isActive
                    ? '1px solid var(--accent-cyan)'
                    : '1px solid var(--border-subtle)',
                  background: isActive
                    ? 'rgba(6, 182, 212, 0.22)'
                    : 'rgba(255, 255, 255, 0.03)',
                  color: isActive ? '#38bdf8' : 'var(--text-secondary)',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '4px',
                }}
              >
                <span>{cat.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Multi-facet Filter Toolbar */}
      <div
        style={{
          display: 'flex',
          gap: '12px',
          marginBottom: '24px',
          alignItems: 'center',
          flexWrap: 'wrap',
          background: 'rgba(15, 23, 42, 0.6)',
          padding: '16px',
          borderRadius: 'var(--radius-lg)',
          border: '1px solid var(--border-card)',
        }}
      >
        <div style={{ flex: 1, minWidth: '240px' }}>
          <input
            type="text"
            placeholder="🔍 Search vulnerabilities by title, endpoint, or OWASP..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="form-input"
            style={{ padding: '8px 12px', fontSize: '13px' }}
          />
        </div>

        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="form-select"
          style={{ width: '150px', padding: '8px 12px', fontSize: '13px' }}
        >
          <option value="ALL">All Severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
          <option value="INFORMATIONAL">Informational</option>
        </select>

        <select
          value={remediationFilter}
          onChange={(e) => setRemediationFilter(e.target.value)}
          className="form-select"
          style={{ width: '160px', padding: '8px 12px', fontSize: '13px' }}
        >
          <option value="ALL">All Remediation</option>
          <option value="OPEN">Open</option>
          <option value="IN_PROGRESS">In Progress</option>
          <option value="RESOLVED">Resolved</option>
          <option value="ACCEPTED_RISK">Accepted Risk</option>
          <option value="RE_TEST_PENDING">Re-Test Pending</option>
        </select>

        <div style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
          {filtered.length} finding(s)
        </div>
      </div>

      {/* Findings Grid */}
      {loading ? (
        <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '60px 0' }}>
          Querying verified findings database...
        </div>
      ) : filtered.length === 0 ? (
        <div className="glass-panel" style={{ textAlign: 'center', padding: '48px 24px' }}>
          <div style={{ fontSize: '32px', marginBottom: '12px' }}>🛡️</div>
          <h3 style={{ fontSize: '16px', fontWeight: 700, color: 'var(--text-primary)' }}>
            No Vulnerabilities Match Filter
          </h3>
          <p style={{ fontSize: '13px', color: 'var(--text-muted)', marginTop: '4px' }}>
            Adjust your severity or search criteria.
          </p>
        </div>
      ) : (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(360px, 1fr))', gap: '16px' }}>
          {filtered.map((finding) => (
            <FindingCard
              key={finding.id}
              finding={finding}
              onRetestClick={handleRetest}
              retesting={retestingId === finding.id}
            />
          ))}
        </div>
      )}
    </DashboardLayout>
  );
}
