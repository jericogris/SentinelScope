import React from 'react';
import { AssessmentStatus as StatusType } from '@/types';

interface AssessmentStatusProps {
  status: StatusType | string;
}

export const AssessmentStatus: React.FC<AssessmentStatusProps> = ({ status }) => {
  const s = (status || 'PENDING').toUpperCase();

  const getBadgeStyle = () => {
    switch (s) {
      case 'READY_FOR_ASSESSMENT':
        return {
          bg: 'rgba(245, 158, 11, 0.15)',
          border: 'var(--accent-amber)',
          color: 'var(--accent-amber)',
          text: 'GATE: READY FOR APPROVAL',
          pulse: true,
        };
      case 'APPROVED':
        return {
          bg: 'rgba(52, 211, 153, 0.15)',
          border: 'var(--accent-emerald)',
          color: 'var(--accent-emerald)',
          text: 'GATE: APPROVED',
          pulse: false,
        };
      case 'RUNNING':
        return {
          bg: 'rgba(56, 189, 248, 0.15)',
          border: 'var(--accent-cyan)',
          color: 'var(--accent-cyan)',
          text: 'RUNNING',
          pulse: true,
        };
      case 'COMPLETED':
        return {
          bg: 'rgba(16, 185, 129, 0.15)',
          border: 'var(--accent-emerald)',
          color: 'var(--accent-emerald)',
          text: 'COMPLETED',
          pulse: false,
        };
      case 'FAILED':
        return {
          bg: 'var(--sev-critical-bg)',
          border: 'var(--sev-critical)',
          color: 'var(--sev-critical)',
          text: 'FAILED',
          pulse: false,
        };
      case 'CANCELLED':
        return {
          bg: 'var(--sev-info-bg)',
          border: 'var(--sev-info)',
          color: 'var(--sev-info)',
          text: 'CANCELLED',
          pulse: false,
        };
      case 'PENDING':
      default:
        return {
          bg: 'rgba(234, 179, 8, 0.15)',
          border: 'var(--accent-amber)',
          color: 'var(--accent-amber)',
          text: 'QUEUED',
          pulse: true,
        };
    }
  };

  const style = getBadgeStyle();

  return (
    <span
      className="badge"
      style={{
        backgroundColor: style.bg,
        border: `1px solid ${style.border}`,
        color: style.color,
        display: 'inline-flex',
        alignItems: 'center',
        gap: '6px',
      }}
    >
      <span
        style={{
          width: 6,
          height: 6,
          borderRadius: '50%',
          backgroundColor: style.color,
          boxShadow: `0 0 8px ${style.color}`,
          display: 'inline-block',
        }}
      />
      {style.text}
    </span>
  );
};
