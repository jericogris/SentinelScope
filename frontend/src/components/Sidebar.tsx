'use client';

import React, { useState, useEffect } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useAuth } from '@/lib/auth';
import { authStorage } from '@/lib/api';

interface SidebarProps {
  isOpen?: boolean;
  onClose?: () => void;
}

export const Sidebar: React.FC<SidebarProps> = ({ isOpen, onClose }) => {
  const pathname = usePathname();
  const { user, logout } = useAuth();
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
  }, []);

  const navItems = [
    { label: 'Command Center', icon: '📊', href: '/dashboard' },
    { label: 'Projects', icon: '📁', href: '/projects' },
    { label: 'Authorized Targets', icon: '🎯', href: '/targets' },
    { label: 'Assessments', icon: '⚡', href: '/assessments' },
    { label: 'Findings & Vulnerabilities', icon: '🛡️', href: '/findings' },
    { label: 'Executive Reports', icon: '📄', href: '/reports' },
    { label: 'Re-Tests & Verification', icon: '🔄', href: '/retests' },
    { label: 'Settings & Audit', icon: '⚙️', href: '/settings' },
  ];

  const getRoleBadgeClass = (role?: string) => {
    switch (role) {
      case 'ADMIN':
        return 'badge-role-admin';
      case 'SECURITY_ANALYST':
        return 'badge-role-analyst';
      case 'DEVELOPER':
        return 'badge-role-dev';
      default:
        return 'badge-role-viewer';
    }
  };

  const activeRole = user?.role || (mounted ? authStorage.getUser()?.role : null);
  const canCreateProject = mounted && (activeRole === 'ADMIN' || activeRole === 'SECURITY_ANALYST');

  return (
    <aside className={`sidebar ${isOpen ? 'open' : ''}`}>
      <div className="sidebar-header">
        <Link href="/dashboard" style={{ textDecoration: 'none', display: 'flex', alignItems: 'center', gap: '12px' }}>
          <div className="brand-icon">
            <span style={{ fontSize: '20px' }}>🛡️</span>
          </div>
          <div>
            <div className="brand-title" style={{ fontSize: '18px' }}>
              SentinelScope
            </div>
            <div className="brand-subtitle" style={{ fontSize: '10px' }}>
              SecOps Assessment
            </div>
          </div>
        </Link>
      </div>

      <nav className="sidebar-nav">
        {navItems.map((item) => {
          const isActive =
            pathname === item.href ||
            (item.href !== '/dashboard' && pathname?.startsWith(item.href));

          return (
            <Link
              key={item.href}
              href={item.href}
              onClick={onClose}
              className={`nav-link ${isActive ? 'active' : ''}`}
            >
              <span style={{ fontSize: '16px' }}>{item.icon}</span>
              <span>{item.label}</span>
            </Link>
          );
        })}
      </nav>

      <div className="sidebar-footer">
        {user ? (
          <div className="user-badge-card">
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px', minWidth: 0 }}>
              <div className="user-avatar">
                {user.name ? user.name.charAt(0).toUpperCase() : 'U'}
              </div>
              <div style={{ minWidth: 0 }}>
                <div
                  style={{
                    fontSize: '12px',
                    fontWeight: 700,
                    color: 'var(--text-primary)',
                    whiteSpace: 'nowrap',
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                  }}
                >
                  {user.name}
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', marginTop: '2px' }}>
                  <span className={`badge-role ${getRoleBadgeClass(user.role)}`}>
                    {user.role}
                  </span>
                </div>
              </div>
            </div>
          </div>
        ) : (
          <div style={{ padding: '8px 0', textAlign: 'center' }}>
            <Link href="/login" className="btn btn-primary btn-sm" style={{ width: '100%', justifyContent: 'center' }}>
              Sign In
            </Link>
          </div>
        )}

        {user && (
          <button
            onClick={logout}
            className="btn btn-secondary btn-sm"
            style={{ width: '100%', justifyContent: 'center', fontSize: '12px' }}
          >
            Sign Out
          </button>
        )}
      </div>
    </aside>
  );
};
