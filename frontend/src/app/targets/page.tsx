'use client';

import React, { useState, useEffect, useCallback } from 'react';
import Link from 'next/link';
import { api } from '@/lib/api';
import { Target, Project } from '@/types';
import { DashboardLayout } from '@/components/DashboardLayout';
import { PipelineBar } from '@/components/PipelineBar';
import { useAuth } from '@/lib/auth';

export default function TargetsPage() {
  const { user } = useAuth();
  const [targets, setTargets] = useState<Target[]>([]);
  const [projects, setProjects] = useState<Project[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [showModal, setShowModal] = useState(false);

  // Form states
  const [name, setName] = useState('');
  const [targetUrl, setTargetUrl] = useState('');
  const [projectId, setProjectId] = useState('');
  const [environment, setEnvironment] = useState('DEVELOPMENT');
  const [allowedDomains, setAllowedDomains] = useState('');
  const [authContact, setAuthContact] = useState('');
  const [authConfirmed, setAuthConfirmed] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    try {
      setLoading(true);
      const [tList, pList] = await Promise.all([
        api.getTargets().catch(() => []),
        api.getProjects().catch(() => []),
      ]);
      setTargets(tList);
      setProjects(pList);
      if (pList.length > 0 && !projectId) {
        setProjectId(pList[0].id);
      }
    } catch (err: any) {
      setErrorMsg(err.message || 'Failed to load targets.');
    } finally {
      setLoading(false);
    }
  }, [projectId]);

  useEffect(() => {
    loadData();
  }, [loadData]);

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
      // ignore parse error during typing
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!authConfirmed) {
      setErrorMsg('Mandatory: You must explicitly confirm written authorization for security testing.');
      return;
    }
    setSubmitting(true);
    setErrorMsg(null);
    try {
      const domains = allowedDomains.split(',').map((d) => d.trim()).filter(Boolean);
      await api.createTarget({
        name,
        target_url: targetUrl,
        project_id: projectId || undefined,
        environment,
        allowed_domains: domains.length > 0 ? domains : [new URL(targetUrl).hostname],
        authorization_contact: authContact || user?.email || 'security@sentinel.internal',
        authorization_confirmed: true,
      });

      setName('');
      setTargetUrl('');
      setAllowedDomains('');
      setAuthConfirmed(false);
      setShowModal(false);
      await loadData();
    } catch (err: any) {
      setErrorMsg(err.message || 'Failed to register target.');
    } finally {
      setSubmitting(false);
    }
  };

  const filtered = targets.filter(
    (t) =>
      t.name.toLowerCase().includes(search.toLowerCase()) ||
      (t.target_url && t.target_url.toLowerCase().includes(search.toLowerCase())) ||
      (t.base_url && t.base_url.toLowerCase().includes(search.toLowerCase()))
  );

  const canConfigure = user?.role === 'ADMIN' || user?.role === 'SECURITY_ANALYST';

  return (
    <DashboardLayout
      pageTitle="Authorized Security Scope Targets"
      actionButton={
        canConfigure && (
          <button onClick={() => setShowModal(true)} className="btn btn-primary btn-sm">
            + Register Target Scope
          </button>
        )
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

      {/* Search & Meta */}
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
        <div style={{ flex: 1, minWidth: '260px' }}>
          <input
            type="text"
            placeholder="🔍 Search targets by name, domain, or base URL..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="form-input"
            style={{ padding: '10px 14px' }}
          />
        </div>
        <div style={{ fontSize: '13px', color: 'var(--text-muted)' }}>
          {filtered.length} target(s) registered
        </div>
      </div>

      {/* Targets Table / Cards */}
      {loading ? (
        <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '60px 0' }}>
          Validating scope boundary rules...
        </div>
      ) : filtered.length === 0 ? (
        <div className="glass-panel" style={{ textAlign: 'center', padding: '48px 24px' }}>
          <div style={{ fontSize: '32px', marginBottom: '12px' }}>🎯</div>
          <h3 style={{ fontSize: '16px', fontWeight: 700, color: 'var(--text-primary)' }}>
            No Authorized Targets Registered
          </h3>
          <p style={{ fontSize: '13px', color: 'var(--text-muted)', marginTop: '4px', marginBottom: '20px' }}>
            SentinelScope strictly forbids scanning arbitrary Internet hosts. Targets require explicit authorization confirmation.
          </p>
          {canConfigure && (
            <button onClick={() => setShowModal(true)} className="btn btn-primary btn-sm">
              Register First Target
            </button>
          )}
        </div>
      ) : (
        <div className="table-responsive" style={{ border: '1px solid var(--border-card)', borderRadius: 'var(--radius-lg)' }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Target Name</th>
                <th>Base URL</th>
                <th>Allowed Domains</th>
                <th>Environment</th>
                <th>Authorization</th>
                <th style={{ textAlign: 'right' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((target) => (
                <tr key={target.id}>
                  <td>
                    <div style={{ fontWeight: 700, color: 'var(--text-primary)' }}>{target.name}</div>
                    <div style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                      Contact: {target.authorization_contact || 'N/A'}
                    </div>
                  </td>
                  <td>
                    <span
                      style={{
                        fontFamily: 'var(--font-mono)',
                        fontSize: '12px',
                        color: 'var(--accent-cyan)',
                      }}
                    >
                      {target.target_url || target.base_url}
                    </span>
                  </td>
                  <td>
                    <div style={{ display: 'flex', gap: '4px', flexWrap: 'wrap' }}>
                      {(target.allowed_domains || []).map((d) => (
                        <span key={d} className="code-pill">
                          {d}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td>
                    <span
                      style={{
                        fontSize: '11px',
                        fontWeight: 700,
                        padding: '2px 8px',
                        borderRadius: '4px',
                        background: 'rgba(255, 255, 255, 0.05)',
                        border: '1px solid var(--border-subtle)',
                        color: 'var(--text-secondary)',
                      }}
                    >
                      {target.environment || 'DEV'}
                    </span>
                  </td>
                  <td>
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
                      {target.authorization_confirmed ? '✓ AUTHORIZED' : 'UNAUTHORIZED'}
                    </span>
                  </td>
                  <td style={{ textAlign: 'right' }}>
                    <div style={{ display: 'inline-flex', gap: '8px' }}>
                      <Link href={`/targets/${target.id}`} className="btn btn-secondary btn-sm" style={{ fontSize: '11px' }}>
                        Inspect Endpoints
                      </Link>
                      <Link href={`/assessments?target_id=${target.id}`} className="btn btn-primary btn-sm" style={{ fontSize: '11px' }}>
                        Launch Scan
                      </Link>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Target Registration Modal */}
      {showModal && (
        <div className="modal-overlay" onClick={() => setShowModal(false)}>
          <div className="modal-content" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header">
              <h3 className="panel-title">🎯 Register Authorized Target Scope</h3>
              <button onClick={() => setShowModal(false)} className="btn btn-secondary btn-sm" style={{ padding: '4px 8px' }}>
                ✕
              </button>
            </div>

            <form onSubmit={handleCreate}>
              <div className="form-group">
                <label className="form-label">Target Name *</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Staging Auth Portal"
                  className="form-input"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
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
                <label className="form-label">Associated Project</label>
                <select
                  className="form-select"
                  value={projectId}
                  onChange={(e) => setProjectId(e.target.value)}
                >
                  <option value="">(No specific project)</option>
                  {projects.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))}
                </select>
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
                <span style={{ fontSize: '11px', color: 'var(--text-muted)', marginTop: '4px', display: 'block' }}>
                  Target host must match allowed domains or testing will be rejected by ScopeGuard.
                </span>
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

              {/* Mandatory Scope Confirmation Checkbox */}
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
                    I confirm that written authorization has been obtained for security assessment on this target, and I acknowledge that testing unauthorized targets is illegal.
                  </span>
                </label>
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px' }}>
                <button type="button" onClick={() => setShowModal(false)} className="btn btn-secondary">
                  Cancel
                </button>
                <button type="submit" disabled={submitting} className="btn btn-primary">
                  {submitting ? 'Registering...' : 'Authorize Target Scope'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </DashboardLayout>
  );
}
