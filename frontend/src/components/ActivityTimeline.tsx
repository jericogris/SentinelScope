import React from 'react';
import { AuditLog } from '@/types';

interface ActivityTimelineProps {
  logs: AuditLog[];
  emptyMessage?: string;
}

export const ActivityTimeline: React.FC<ActivityTimelineProps> = ({
  logs,
  emptyMessage = 'No security activity recorded yet.',
}) => {
  const getActionConfig = (action: string) => {
    const act = (action || '').toUpperCase();
    if (act.includes('ASSESSMENT')) {
      return { icon: '⚡', color: 'var(--accent-cyan)', label: 'Assessment' };
    }
    if (act.includes('TARGET')) {
      return { icon: '🎯', color: 'var(--accent-emerald)', label: 'Target Scope' };
    }
    if (act.includes('RETEST')) {
      return { icon: '🔄', color: 'var(--accent-purple)', label: 'Verification Re-Test' };
    }
    if (act.includes('REMEDIATION')) {
      return { icon: '🛡️', color: 'var(--accent-amber)', label: 'Remediation' };
    }
    if (act.includes('AUTH') || act.includes('LOGIN')) {
      return { icon: '🔑', color: 'var(--accent-blue)', label: 'Authentication' };
    }
    return { icon: '📝', color: 'var(--sev-info)', label: 'Audit Event' };
  };

  if (logs.length === 0) {
    return (
      <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '32px 0', fontSize: '13px' }}>
        {emptyMessage}
      </div>
    );
  }

  return (
    <div className="timeline-list">
      {logs.map((log) => {
        const config = getActionConfig(log.action);
        const dateStr = new Date(log.timestamp).toLocaleTimeString([], {
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
        });
        const fullDate = new Date(log.timestamp).toLocaleDateString();

        return (
          <div key={log.id} className="timeline-item">
            <div className="timeline-icon-dot" style={{ borderColor: config.color }}>
              <span>{config.icon}</span>
            </div>

            <div className="timeline-content">
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginBottom: '4px',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <span
                    style={{
                      fontSize: '11px',
                      fontWeight: 700,
                      color: config.color,
                      textTransform: 'uppercase',
                      letterSpacing: '0.5px',
                    }}
                  >
                    {config.label}
                  </span>
                  <span style={{ fontSize: '13px', fontWeight: 600, color: 'var(--text-primary)' }}>
                    {log.action.replace(/_/g, ' ')}
                  </span>
                </div>

                <span style={{ fontSize: '11px', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>
                  {fullDate} {dateStr}
                </span>
              </div>

              <div style={{ fontSize: '12px', color: 'var(--text-secondary)', display: 'flex', gap: '16px' }}>
                <span>
                  Actor: <strong style={{ color: 'var(--text-primary)' }}>{log.actor || 'system'}</strong>
                </span>
                {log.target && (
                  <span>
                    Target: <strong style={{ color: 'var(--accent-cyan)' }}>{log.target}</strong>
                  </span>
                )}
              </div>

              {log.details && Object.keys(log.details).length > 0 && (
                <div
                  style={{
                    marginTop: '8px',
                    padding: '8px 10px',
                    background: 'rgba(0, 0, 0, 0.25)',
                    borderRadius: '4px',
                    fontSize: '11px',
                    fontFamily: 'var(--font-mono)',
                    color: 'var(--text-muted)',
                    whiteSpace: 'pre-wrap',
                    maxHeight: '60px',
                    overflowY: 'auto',
                  }}
                >
                  {JSON.stringify(log.details)}
                </div>
              )}
            </div>
          </div>
        );
      })}
    </div>
  );
};
