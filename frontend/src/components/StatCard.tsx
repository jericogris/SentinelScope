import React from 'react';

interface StatCardProps {
  title: string;
  value: string | number;
  caption?: string;
  icon?: React.ReactNode;
  accentColor?: string;
  trend?: string;
  trendPositive?: boolean;
}

export const StatCard: React.FC<StatCardProps> = ({
  title,
  value,
  caption,
  icon,
  accentColor = 'var(--accent-cyan)',
  trend,
  trendPositive = true,
}) => {
  return (
    <div
      className="metric-card"
      style={{
        borderTop: `2px solid ${accentColor}`,
      }}
    >
      <div className="metric-label">
        <span>{title}</span>
        {icon && (
          <span
            style={{
              color: accentColor,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              fontSize: '18px',
            }}
          >
            {icon}
          </span>
        )}
      </div>

      <div className="metric-value">{value}</div>

      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginTop: '6px' }}>
        {caption && <span className="metric-caption">{caption}</span>}
        {trend && (
          <span
            style={{
              fontSize: '11px',
              fontWeight: 700,
              color: trendPositive ? 'var(--accent-emerald)' : 'var(--sev-critical)',
              background: trendPositive ? 'rgba(16, 185, 129, 0.12)' : 'var(--sev-critical-bg)',
              border: `1px solid ${trendPositive ? 'rgba(16, 185, 129, 0.3)' : 'var(--sev-critical)'}`,
              padding: '2px 6px',
              borderRadius: '4px',
            }}
          >
            {trend}
          </span>
        )}
      </div>
    </div>
  );
};
