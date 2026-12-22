import React from 'react';
import { SeverityLevel } from '@/types';

interface SeverityBadgeProps {
  severity: SeverityLevel | string;
  size?: 'sm' | 'md' | 'lg';
}

export const SeverityBadge: React.FC<SeverityBadgeProps> = ({ severity, size = 'md' }) => {
  const sev = (severity || 'INFORMATIONAL').toUpperCase();

  const getStyleClass = () => {
    switch (sev) {
      case 'CRITICAL':
        return 'badge-critical';
      case 'HIGH':
        return 'badge-high';
      case 'MEDIUM':
        return 'badge-medium';
      case 'LOW':
        return 'badge-low';
      default:
        return 'badge-info';
    }
  };

  const getDotColor = () => {
    switch (sev) {
      case 'CRITICAL':
        return 'var(--sev-critical)';
      case 'HIGH':
        return 'var(--sev-high)';
      case 'MEDIUM':
        return 'var(--sev-medium)';
      case 'LOW':
        return 'var(--sev-low)';
      default:
        return 'var(--sev-info)';
    }
  };

  const sizeStyle: React.CSSProperties =
    size === 'sm'
      ? { fontSize: '10px', padding: '2px 8px' }
      : size === 'lg'
      ? { fontSize: '13px', padding: '6px 14px' }
      : { fontSize: '11px', padding: '4px 10px' };

  return (
    <span className={`badge ${getStyleClass()}`} style={sizeStyle}>
      <span
        style={{
          width: size === 'sm' ? 5 : 7,
          height: size === 'sm' ? 5 : 7,
          borderRadius: '50%',
          backgroundColor: getDotColor(),
          boxShadow: `0 0 8px ${getDotColor()}`,
          display: 'inline-block',
        }}
      />
      {sev}
    </span>
  );
};
