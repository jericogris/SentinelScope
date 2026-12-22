import React from 'react';

interface ProgressBarProps {
  progress: number; // 0 to 100
  label?: string;
  subtext?: string;
  color?: string;
  animated?: boolean;
}

export const ProgressBar: React.FC<ProgressBarProps> = ({
  progress,
  label,
  subtext,
  color,
  animated = false,
}) => {
  const clamped = Math.min(100, Math.max(0, progress));

  return (
    <div style={{ width: '100%' }}>
      {(label || subtext) && (
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            marginBottom: '6px',
            fontSize: '12px',
          }}
        >
          {label && <span style={{ fontWeight: 600, color: 'var(--text-secondary)' }}>{label}</span>}
          <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>
            {subtext || `${Math.round(clamped)}%`}
          </span>
        </div>
      )}
      <div className="progress-bar-container">
        <div
          className="progress-bar-fill"
          style={{
            width: `${clamped}%`,
            background: color || undefined,
            boxShadow: color ? `0 0 10px ${color}` : undefined,
            transition: animated ? 'width 0.6s cubic-bezier(0.4, 0, 0.2, 1)' : 'width 0.3s ease',
          }}
        />
      </div>
    </div>
  );
};
