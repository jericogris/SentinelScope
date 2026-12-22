'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { useAuth } from '@/lib/auth';
import { api } from '@/lib/api';
import { HealthStatus } from '@/types';

import { ThemeNavButton } from './ThemeSwitcher';

interface TopNavProps {
  onToggleSidebar?: () => void;
  pageTitle?: string;
  actionButton?: React.ReactNode;
}

export const TopNav: React.FC<TopNavProps> = ({ onToggleSidebar, pageTitle = 'Command Center', actionButton }) => {
  const { user } = useAuth();
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
    api.getHealth()
      .then(setHealth)
      .catch(() => setHealth(null));
  }, []);

  return (
    <header className="top-nav">
      <div style={{ display: 'flex', alignItems: 'center', gap: '16px' }}>
        {onToggleSidebar && (
          <button
            onClick={onToggleSidebar}
            className="btn btn-secondary btn-sm"
            style={{ padding: '6px 10px', display: 'flex', alignItems: 'center' }}
            aria-label="Toggle Navigation"
          >
            ☰
          </button>
        )}
        <h1 style={{ fontSize: '18px', fontWeight: 800, color: 'var(--text-primary)', letterSpacing: '-0.3px' }}>
          {pageTitle}
        </h1>
      </div>

      <div style={{ display: 'flex', alignItems: 'center', gap: '16px' }}>
        {/* System Heartbeat Pill */}
        <div className="nav-status-badge">
          <span className="pulse-dot" />
          <span style={{ fontSize: '11px', textTransform: 'uppercase', letterSpacing: '0.5px' }}>
            {health?.status === 'ok' || health?.status === 'healthy' ? 'DEFENSE ACTIVE' : 'SYSTEM CONNECTED'}
          </span>
        </div>

        {/* Action Button slot */}
        {actionButton}

        {/* Dynamic Theme Customizer Switcher Button */}
        <ThemeNavButton />

        {/* 30-minute Viewer Session Badge */}
        {mounted && user?.role === 'VIEWER' && (
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '6px',
              padding: '4px 10px',
              borderRadius: 'var(--radius-full)',
              background: 'rgba(234, 179, 8, 0.15)',
              border: '1px solid rgba(234, 179, 8, 0.35)',
              color: '#fde047',
              fontSize: '11px',
              fontWeight: 700,
            }}
          >
            <span>⏱️</span>
            <span>Guest Viewer (30m Session)</span>
          </div>
        )}

        {/* User Pill */}
        {mounted && user ? (
          <Link
            href="/settings"
            style={{
              textDecoration: 'none',
              display: 'flex',
              alignItems: 'center',
              gap: '8px',
              background: 'rgba(255, 255, 255, 0.04)',
              border: '1px solid var(--border-card)',
              padding: '5px 12px',
              borderRadius: 'var(--radius-full)',
              color: 'var(--text-primary)',
              fontSize: '12px',
              fontWeight: 600,
            }}
          >
            <span
              style={{
                width: 22,
                height: 22,
                borderRadius: '50%',
                background: 'var(--accent-cyan)',
                color: 'var(--bg-primary)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                fontSize: '11px',
                fontWeight: 800,
              }}
            >
              {user.name ? user.name.charAt(0).toUpperCase() : 'U'}
            </span>
            <span>{user.name.split(' ')[0]}</span>
          </Link>
        ) : (
          <Link href="/login" className="btn btn-primary btn-sm">
            Login
          </Link>
        )}
      </div>
    </header>
  );
};

