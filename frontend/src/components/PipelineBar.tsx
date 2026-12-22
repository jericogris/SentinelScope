'use client';

import React from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';

interface PipelineBarProps {
  currentStage?: 'DISCOVER' | 'DETECT' | 'VALIDATE' | 'EVIDENCE' | 'REPORT' | 'RE-TEST';
}

export const PipelineBar: React.FC<PipelineBarProps> = ({ currentStage }) => {
  const pathname = usePathname();

  const stages = [
    { key: 'DISCOVER', label: '1. Discover', icon: '🌐', href: '/targets', pathPrefix: '/targets' },
    { key: 'DETECT', label: '2. Detect', icon: '⚡', href: '/assessments', pathPrefix: '/assessments' },
    { key: 'VALIDATE', label: '3. Validate', icon: '🔬', href: '/findings', pathPrefix: '/findings' },
    { key: 'EVIDENCE', label: '4. Evidence', icon: '🛡️', href: '/findings', pathPrefix: '/findings/' },
    { key: 'REPORT', label: '5. Report', icon: '📄', href: '/reports', pathPrefix: '/reports' },
    { key: 'RE-TEST', label: '6. Re-Test', icon: '🔄', href: '/retests', pathPrefix: '/retests' },
  ];

  const isStageActive = (stage: typeof stages[0]) => {
    if (currentStage) return currentStage === stage.key;
    if (stage.key === 'EVIDENCE') return pathname?.includes('/findings/') && pathname !== '/findings';
    if (stage.key === 'VALIDATE') return pathname === '/findings';
    return pathname?.startsWith(stage.pathPrefix);
  };

  return (
    <div className="pipeline-ribbon">
      <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
        <span style={{ fontSize: '11px', fontWeight: 800, color: 'var(--accent-cyan)', letterSpacing: '1px' }}>
          CYBER PIPELINE
        </span>
        <span style={{ color: 'var(--text-muted)', fontSize: '12px' }}>|</span>
      </div>

      <div style={{ display: 'flex', alignItems: 'center', gap: '6px', flex: 1, justifyContent: 'space-between' }}>
        {stages.map((stage, idx) => {
          const active = isStageActive(stage);
          return (
            <React.Fragment key={stage.key}>
              <Link
                href={stage.href}
                className={`pipeline-step ${active ? 'active' : ''}`}
                style={{ textDecoration: 'none' }}
              >
                <span>{stage.icon}</span>
                <span>{stage.label}</span>
              </Link>
              {idx < stages.length - 1 && <span className="pipeline-arrow">→</span>}
            </React.Fragment>
          );
        })}
      </div>
    </div>
  );
};
