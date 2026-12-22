'use client';

import React, { useState, Suspense } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { api, authStorage } from '@/lib/api';
import { UserRole } from '@/types';

function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const isExpired = searchParams.get('expired') === '1';
  const [mode, setMode] = useState<'login' | 'register'>('login');

  // Form states
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [name, setName] = useState('');
  const [role, setRole] = useState<UserRole>('DEVELOPER');

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    setLoading(true);

    try {
      if (mode === 'login') {
        const resp = await api.login({ email, password });
        authStorage.setToken(resp.access_token);
        authStorage.setUser(resp.user);
        router.push('/dashboard');
      } else {
        await api.register({ name, email, password, role });
        setSuccess('Account registered successfully. Signing in...');
        const resp = await api.login({ email, password });
        authStorage.setToken(resp.access_token);
        authStorage.setUser(resp.user);
        setTimeout(() => router.push('/dashboard'), 800);
      }
    } catch (err: any) {
      setError(err.message || 'Authentication failed. Please verify credentials.');
    } finally {
      setLoading(false);
    }
  };

  const handleQuickLogin = async (userEmail: string, pass: string) => {
    setEmail(userEmail);
    setPassword(pass);
    setError(null);
    setLoading(true);
    try {
      const resp = await api.login({ email: userEmail, password: pass });
      authStorage.setToken(resp.access_token);
      authStorage.setUser(resp.user);
      router.push('/dashboard');
    } catch (err: any) {
      setError(err.message || 'Login failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleViewerLogin = async () => {
    setError(null);
    setLoading(true);
    try {
      const resp = await api.guestViewerLogin();
      authStorage.setToken(resp.access_token);
      authStorage.setUser(resp.user);
      router.push('/dashboard');
    } catch (err: any) {
      try {
        const resp = await api.login({ email: 'viewer@sentinel.internal', password: 'ViewerAccess*2026' });
        authStorage.setToken(resp.access_token);
        authStorage.setUser(resp.user);
        router.push('/dashboard');
      } catch (fallbackErr: any) {
        setError(fallbackErr.message || 'Viewer guest login failed.');
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="auth-wrapper">
      <div className="auth-card">
        {/* Brand Header */}
        <div style={{ textAlign: 'center', marginBottom: '28px' }}>
          <div
            className="brand-icon"
            style={{ width: '54px', height: '54px', margin: '0 auto 16px auto', fontSize: '26px' }}
          >
            🛡️
          </div>
          <h1 style={{ fontSize: '24px', fontWeight: 800, color: 'var(--text-primary)', letterSpacing: '-0.5px' }}>
            SentinelScope
          </h1>
          <p style={{ fontSize: '13px', color: 'var(--text-secondary)', marginTop: '4px' }}>
            Automated Security Assessment & Vulnerability Intelligence Platform
          </p>
        </div>

        {/* Mode Switcher */}
        <div
          style={{
            display: 'flex',
            background: 'rgba(0, 0, 0, 0.4)',
            borderRadius: 'var(--radius-md)',
            padding: '4px',
            marginBottom: '24px',
            border: '1px solid var(--border-subtle)',
          }}
        >
          <button
            type="button"
            onClick={() => { setMode('login'); setError(null); }}
            style={{
              flex: 1,
              padding: '8px',
              border: 'none',
              borderRadius: 'var(--radius-sm)',
              fontSize: '13px',
              fontWeight: 700,
              cursor: 'pointer',
              background: mode === 'login' ? 'rgba(56, 189, 248, 0.2)' : 'transparent',
              color: mode === 'login' ? '#38bdf8' : 'var(--text-secondary)',
              transition: 'all 0.2s ease',
            }}
          >
            Sign In
          </button>
          <button
            type="button"
            onClick={() => { setMode('register'); setError(null); }}
            style={{
              flex: 1,
              padding: '8px',
              border: 'none',
              borderRadius: 'var(--radius-sm)',
              fontSize: '13px',
              fontWeight: 700,
              cursor: 'pointer',
              background: mode === 'register' ? 'rgba(56, 189, 248, 0.2)' : 'transparent',
              color: mode === 'register' ? '#38bdf8' : 'var(--text-secondary)',
              transition: 'all 0.2s ease',
            }}
          >
            Create Account
          </button>
        </div>

        {/* Error / Success Banners */}
        {isExpired && (
          <div
            style={{
              padding: '12px 14px',
              borderRadius: 'var(--radius-md)',
              background: 'rgba(234, 179, 8, 0.15)',
              border: '1px solid rgba(234, 179, 8, 0.35)',
              color: '#fde047',
              fontSize: '13px',
              marginBottom: '20px',
              display: 'flex',
              alignItems: 'center',
              gap: '8px',
            }}
          >
            <span>⏱️</span>
            <span>Your session has expired. Please sign in to continue using our application.</span>
          </div>
        )}
        {error && (
          <div
            style={{
              padding: '12px 14px',
              borderRadius: 'var(--radius-md)',
              background: 'rgba(244, 63, 94, 0.15)',
              border: '1px solid rgba(244, 63, 94, 0.35)',
              color: '#fda4af',
              fontSize: '13px',
              marginBottom: '20px',
              display: 'flex',
              alignItems: 'center',
              gap: '8px',
            }}
          >
            <span>⚠️</span>
            <span>{error}</span>
          </div>
        )}

        {success && (
          <div
            style={{
              padding: '12px 14px',
              borderRadius: 'var(--radius-md)',
              background: 'rgba(16, 185, 129, 0.15)',
              border: '1px solid rgba(16, 185, 129, 0.35)',
              color: '#34d399',
              fontSize: '13px',
              marginBottom: '20px',
              display: 'flex',
              alignItems: 'center',
              gap: '8px',
            }}
          >
            <span>✓</span>
            <span>{success}</span>
          </div>
        )}

        {/* Enter as Viewer Button */}
        <div style={{ marginBottom: '20px' }}>
          <button
            type="button"
            id="instant-viewer-access-btn"
            disabled={loading}
            onClick={handleViewerLogin}
            className="btn btn-secondary"
            style={{
              width: '100%',
              justifyContent: 'center',
              padding: '12px 16px',
              fontSize: '13px',
              fontWeight: 700,
              background: 'rgba(56, 189, 248, 0.1)',
              borderColor: 'rgba(56, 189, 248, 0.35)',
              color: '#38bdf8',
            }}
          >
            {loading ? 'Entering...' : 'Enter as Viewer'}
          </button>
        </div>

        {/* Main Form */}
        <form onSubmit={handleSubmit}>
          {mode === 'register' && (
            <div className="form-group">
              <label className="form-label">Full Name</label>
              <input
                type="text"
                required
                className="form-input"
                placeholder="Jane Doe"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
          )}

          <div className="form-group">
            <label className="form-label">Security Email Address</label>
            <input
              type="email"
              required
              className="form-input"
              placeholder="operator@sentinel.internal"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>

          <div className="form-group">
            <label className="form-label">Password</label>
            <input
              type="password"
              required
              className="form-input"
              placeholder="••••••••••••"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
            {mode === 'register' && (
              <span style={{ fontSize: '11px', color: 'var(--text-muted)', marginTop: '4px', display: 'block' }}>
                Must be at least 10 characters with uppercase, lowercase, digit, and symbol.
              </span>
            )}
          </div>

          {mode === 'register' && (
            <div className="form-group">
              <label className="form-label">Requested Operational Role</label>
              <select
                className="form-select"
                value={role}
                onChange={(e) => setRole(e.target.value as UserRole)}
              >
                <option value="DEVELOPER">Developer (Remediation & Re-test)</option>
                <option value="SECURITY_ANALYST">Security Analyst (Full Assessments & Targets)</option>
                <option value="VIEWER">Viewer (Read-Only Access)</option>
              </select>
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="btn btn-primary"
            style={{ width: '100%', justifyContent: 'center', marginTop: '12px', padding: '12px' }}
          >
            {loading ? 'Processing...' : mode === 'login' ? 'Authenticate' : 'Register Operator'}
          </button>
        </form>

        {/* Quick Demo Access Bar */}
        <div style={{ marginTop: '32px', paddingTop: '20px', borderTop: '1px solid var(--border-subtle)' }}>
          <div
            style={{
              fontSize: '11px',
              fontWeight: 700,
              textTransform: 'uppercase',
              color: 'var(--text-muted)',
              marginBottom: '12px',
              textAlign: 'center',
              letterSpacing: '0.8px',
            }}
          >
            ⚡ Quick-Test Role Identities
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '8px' }}>
            <button
              type="button"
              onClick={() => handleQuickLogin('admin@sentinel.internal', 'SentinelAdmin!2026')}
              className="btn btn-secondary btn-sm"
              style={{ fontSize: '11px', justifyContent: 'center' }}
            >
              👑 Admin
            </button>
            <button
              type="button"
              onClick={() => handleQuickLogin('analyst@sentinel.internal', 'AnalystSecurity!2026')}
              className="btn btn-secondary btn-sm"
              style={{ fontSize: '11px', justifyContent: 'center' }}
            >
              🕵️ Analyst
            </button>
            <button
              type="button"
              onClick={() => handleQuickLogin('dev@sentinel.internal', 'DeveloperPass#2026')}
              className="btn btn-secondary btn-sm"
              style={{ fontSize: '11px', justifyContent: 'center' }}
            >
              💻 Developer
            </button>
            <button
              type="button"
              onClick={handleViewerLogin}
              className="btn btn-secondary btn-sm"
              style={{ fontSize: '11px', justifyContent: 'center', borderColor: 'rgba(56, 189, 248, 0.4)', color: '#38bdf8' }}
              title="Instant 30-min guest access without email or password"
            >
              👁️ Viewer (30m Instant)
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

export default function LoginPage() {
  return (
    <Suspense fallback={<div style={{ minHeight: '100vh', background: 'var(--bg-primary)' }} />}>
      <LoginForm />
    </Suspense>
  );
}
