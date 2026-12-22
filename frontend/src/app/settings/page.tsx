'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { api, authStorage } from '@/lib/api';
import { HealthStatus, User } from '@/types';
import { DashboardLayout } from '@/components/DashboardLayout';
import { useAuth } from '@/lib/auth';
import { ThemeCustomizerPanel } from '@/components/ThemeSwitcher';

export default function SettingsPage() {
  const { user, logout } = useAuth();
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [users, setUsers] = useState<User[]>([]);
  const [loading, setLoading] = useState(true);
  const [copied, setCopied] = useState(false);
  const [token, setToken] = useState<string | null>(null);
  const [deleteConfirmId, setDeleteConfirmId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [actionMessage, setActionMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  useEffect(() => {
    setToken(authStorage.getToken());
  }, []);

  const loadSettingsData = useCallback(async () => {
    try {
      setLoading(true);
      const h = await api.getHealth().catch(() => null);
      setHealth(h);

      if (user?.role === 'ADMIN') {
        const uList = await api.getUsers().catch(() => []);
        setUsers(uList);
      }
    } finally {
      setLoading(false);
    }
  }, [user?.role]);

  useEffect(() => {
    loadSettingsData();
  }, [loadSettingsData]);

  const copyToken = () => {
    if (token) {
      navigator.clipboard.writeText(token);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  const handleDeleteUser = async (userId: string, userName: string) => {
    try {
      setDeletingId(userId);
      setActionMessage(null);
      await api.deleteUser(userId);
      setUsers((prev) => prev.filter((u) => u.id !== userId));
      setDeleteConfirmId(null);
      setActionMessage({
        type: 'success',
        text: `Operator "${userName}" has been successfully deleted from the platform.`,
      });
    } catch (err: any) {
      setActionMessage({
        type: 'error',
        text: err.message || 'Failed to delete user account.',
      });
    } finally {
      setDeletingId(null);
    }
  };

  return (
    <DashboardLayout pageTitle="Platform Settings & RBAC Intelligence">
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '24px' }}>
        {/* User Identity & Role */}
        <div className="glass-panel" style={{ margin: 0 }}>
          <div className="panel-header">
            <h3 className="panel-title">👤 Authenticated Identity</h3>
            <span
              className={`badge-role ${
                user?.role === 'ADMIN'
                  ? 'badge-role-admin'
                  : user?.role === 'SECURITY_ANALYST'
                  ? 'badge-role-analyst'
                  : user?.role === 'DEVELOPER'
                  ? 'badge-role-dev'
                  : 'badge-role-viewer'
              }`}
            >
              {user?.role || 'GUEST'}
            </span>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
            <div>
              <div style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Operator Name</div>
              <div style={{ fontSize: '16px', fontWeight: 700, color: 'var(--text-primary)', marginTop: '2px' }}>
                {user?.name || 'Authorized Operator'}
              </div>
            </div>

            <div>
              <div style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Security Email</div>
              <div style={{ fontSize: '14px', fontFamily: 'var(--font-mono)', color: 'var(--accent-cyan)', marginTop: '2px' }}>
                {user?.email || 'N/A'}
              </div>
            </div>

            <div>
              <div style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Operator ID</div>
              <div style={{ fontSize: '12px', fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)', marginTop: '2px' }}>
                {user?.id || 'N/A'}
              </div>
            </div>

            <div style={{ marginTop: '12px' }}>
              <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '8px' }}>
                Assigned RBAC Permissions:
              </div>
              <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                {(user?.permissions || ['read:findings', 'view:telemetry']).map((perm) => (
                  <span key={perm} className="code-pill">
                    {perm}
                  </span>
                ))}
              </div>
            </div>

            <div style={{ marginTop: '16px', paddingTop: '12px', borderTop: '1px solid var(--border-subtle)' }}>
              <button onClick={logout} className="btn btn-danger btn-sm" style={{ width: '100%', justifyContent: 'center' }}>
                Revoke Session & Sign Out
              </button>
            </div>
          </div>
        </div>

        {/* Subsystem Health Status */}
        <div className="glass-panel" style={{ margin: 0 }}>
          <div className="panel-header">
            <h3 className="panel-title">🛡️ SecOps Subsystems Telemetry</h3>
            <span className="nav-status-badge">
              <span className="pulse-dot" />
              <span>ONLINE</span>
            </span>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 12px', background: 'rgba(0,0,0,0.2)', borderRadius: '6px' }}>
              <span style={{ fontSize: '13px', fontWeight: 600 }}>API Engine</span>
              <span style={{ color: '#34d399', fontSize: '12px', fontWeight: 700 }}>
                {health?.subsystems?.api?.toUpperCase() || 'OK'}
              </span>
            </div>

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 12px', background: 'rgba(0,0,0,0.2)', borderRadius: '6px' }}>
              <span style={{ fontSize: '13px', fontWeight: 600 }}>PostgreSQL / SQLite Database</span>
              <span style={{ color: '#34d399', fontSize: '12px', fontWeight: 700 }}>
                {health?.subsystems?.database?.toUpperCase() || 'CONNECTED'}
              </span>
            </div>

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 12px', background: 'rgba(0,0,0,0.2)', borderRadius: '6px' }}>
              <span style={{ fontSize: '13px', fontWeight: 600 }}>Assessment Dispatcher</span>
              <span style={{ color: '#34d399', fontSize: '12px', fontWeight: 700 }}>
                {health?.subsystems?.engine?.toUpperCase() || 'READY'}
              </span>
            </div>

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 12px', background: 'rgba(0,0,0,0.2)', borderRadius: '6px' }}>
              <span style={{ fontSize: '13px', fontWeight: 600 }}>ScopeGuard Strict Enforcement</span>
              <span style={{ color: '#38bdf8', fontSize: '12px', fontWeight: 700 }}>
                {health?.subsystems?.scope_enforcement?.toUpperCase() || 'ACTIVE'}
              </span>
            </div>

            <div style={{ fontSize: '11px', color: 'var(--text-muted)', marginTop: '8px' }}>
              Platform Version: <strong>{health?.version || '1.0.0'}</strong> • Environment: <strong>{health?.environment || 'development'}</strong>
            </div>
          </div>
        </div>
      </div>

      {/* Dynamic Theme Customization System */}
      <div className="glass-panel" style={{ marginTop: '24px' }}>
        <div className="panel-header">
          <h3 className="panel-title">🎨 Theme Customization Engine</h3>
        </div>
        <ThemeCustomizerPanel />
      </div>

      {/* Cryptographic Session Token Inspector */}
      <div className="glass-panel" style={{ marginTop: '24px' }}>
        <div className="panel-header">
          <h3 className="panel-title">🔑 Cryptographic JWT Session Token</h3>
          <button onClick={copyToken} className="btn btn-secondary btn-sm">
            {copied ? '✓ Token Copied' : '📋 Copy Bearer Token'}
          </button>
        </div>

        <div style={{ fontSize: '12px', color: 'var(--text-secondary)', marginBottom: '8px' }}>
          This signed JWT token is attached to all outbound requests to authenticate against the FastAPI RBAC boundary:
        </div>

        <pre
          className="code-block"
          style={{
            wordBreak: 'break-all',
            whiteSpace: 'pre-wrap',
            fontFamily: 'var(--font-mono)',
            fontSize: '11px',
            color: 'var(--accent-cyan)',
          }}
        >
          {token || 'No active session token present in browser storage.'}
        </pre>
      </div>

      {/* Admin User Management (Visible only to ADMIN role) */}
      {user?.role === 'ADMIN' && (
        <div className="glass-panel" style={{ marginTop: '24px' }}>
          <div className="panel-header">
            <h3 className="panel-title">👥 Operator Directory (Admin Clearance)</h3>
            <span style={{ fontSize: '12px', color: 'var(--text-muted)' }}>{users.length} user(s)</span>
          </div>

          {actionMessage && (
            <div
              style={{
                padding: '10px 14px',
                borderRadius: 'var(--radius-md)',
                marginBottom: '16px',
                fontSize: '13px',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                background:
                  actionMessage.type === 'error'
                    ? 'rgba(244, 63, 94, 0.15)'
                    : 'rgba(16, 185, 129, 0.15)',
                border: `1px solid ${
                  actionMessage.type === 'error'
                    ? 'rgba(244, 63, 94, 0.4)'
                    : 'rgba(16, 185, 129, 0.4)'
                }`,
                color: actionMessage.type === 'error' ? '#fda4af' : '#6ee7b7',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <span>{actionMessage.type === 'error' ? '⚠️' : '✓'}</span>
                <span>{actionMessage.text}</span>
              </div>
              <button
                onClick={() => setActionMessage(null)}
                style={{
                  background: 'transparent',
                  border: 'none',
                  color: 'inherit',
                  cursor: 'pointer',
                  fontSize: '14px',
                }}
              >
                ✕
              </button>
            </div>
          )}

          <div className="table-responsive">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Email</th>
                  <th>Role</th>
                  <th>Created</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id}>
                    <td style={{ fontWeight: 600 }}>{u.name}</td>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '12px', color: 'var(--accent-cyan)' }}>
                      {u.email}
                    </td>
                    <td>
                      <span className={`badge-role ${
                        u.role === 'ADMIN' ? 'badge-role-admin' : u.role === 'SECURITY_ANALYST' ? 'badge-role-analyst' : 'badge-role-dev'
                      }`}>
                        {u.role}
                      </span>
                    </td>
                    <td style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                      {new Date(u.created_at).toLocaleDateString()}
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      {u.id === user?.id ? (
                        <span
                          style={{
                            fontSize: '11px',
                            color: 'var(--text-muted)',
                            fontStyle: 'italic',
                            padding: '4px 8px',
                            background: 'rgba(255, 255, 255, 0.04)',
                            borderRadius: 'var(--radius-sm)',
                            border: '1px solid var(--border-subtle)',
                          }}
                        >
                          Active Operator
                        </span>
                      ) : deleteConfirmId === u.id ? (
                        <div style={{ display: 'inline-flex', alignItems: 'center', gap: '8px' }}>
                          <span style={{ fontSize: '11px', color: 'var(--accent-crimson)', fontWeight: 600 }}>
                            Confirm delete?
                          </span>
                          <button
                            onClick={() => handleDeleteUser(u.id, u.name)}
                            disabled={deletingId === u.id}
                            className="btn btn-danger btn-sm"
                            style={{ padding: '4px 10px', fontSize: '11px' }}
                            title="Confirm permanent deletion"
                          >
                            {deletingId === u.id ? 'Deleting...' : 'Confirm'}
                          </button>
                          <button
                            onClick={() => setDeleteConfirmId(null)}
                            disabled={deletingId === u.id}
                            className="btn btn-secondary btn-sm"
                            style={{ padding: '4px 8px', fontSize: '11px' }}
                          >
                            Cancel
                          </button>
                        </div>
                      ) : (
                        <button
                          onClick={() => {
                            setActionMessage(null);
                            setDeleteConfirmId(u.id);
                          }}
                          className="btn btn-danger btn-sm"
                          style={{
                            padding: '4px 10px',
                            fontSize: '12px',
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '6px',
                          }}
                          title={`Delete operator ${u.name}`}
                        >
                          <svg
                            width="13"
                            height="13"
                            viewBox="0 0 24 24"
                            fill="none"
                            stroke="currentColor"
                            strokeWidth="2"
                            strokeLinecap="round"
                            strokeLinejoin="round"
                          >
                            <polyline points="3 6 5 6 21 6"></polyline>
                            <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path>
                            <line x1="10" y1="11" x2="10" y2="17"></line>
                            <line x1="14" y1="11" x2="14" y2="17"></line>
                          </svg>
                          <span>Delete</span>
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </DashboardLayout>
  );
}
