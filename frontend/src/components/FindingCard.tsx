import React from 'react';
import Link from 'next/link';
import { Finding } from '@/types';
import { SeverityBadge } from './SeverityBadge';

interface FindingCardProps {
  finding: Finding;
  onRetestClick?: (id: string) => void;
  retesting?: boolean;
}

export const FindingCard: React.FC<FindingCardProps> = ({ finding, onRetestClick, retesting }) => {
  const getRemediationBadge = () => {
    switch (finding.remediation_status) {
      case 'RESOLVED':
        return { bg: 'rgba(16, 185, 129, 0.15)', text: 'var(--accent-emerald)', border: 'rgba(16, 185, 129, 0.4)' };
      case 'IN_REMEDIATION':
        return { bg: 'rgba(56, 189, 248, 0.15)', text: 'var(--accent-cyan)', border: 'rgba(56, 189, 248, 0.4)' };
      case 'READY_FOR_RETEST':
        return { bg: 'rgba(234, 179, 8, 0.15)', text: 'var(--accent-amber)', border: 'rgba(234, 179, 8, 0.4)' };
      case 'FALSE_POSITIVE':
        return { bg: 'var(--sev-info-bg)', text: 'var(--sev-info)', border: 'var(--border-subtle)' };
      case 'REOPENED':
      case 'OPEN':
      default:
        return { bg: 'var(--sev-critical-bg)', text: 'var(--sev-critical)', border: 'var(--sev-critical)' };
    }
  };

  const remBadge = getRemediationBadge();

  return (
    <div
      style={{
        background: 'var(--bg-card)',
        backdropFilter: 'blur(12px)',
        border: '1px solid var(--border-card)',
        borderRadius: 'var(--radius-md)',
        padding: '18px 20px',
        transition: 'all 0.2s ease',
        display: 'flex',
        flexDirection: 'column',
        gap: '12px',
      }}
      className="finding-card-hover"
    >
      <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: '12px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
          <SeverityBadge severity={finding.severity} size="sm" />
          <span
            style={{
              fontFamily: 'var(--font-mono)',
              fontSize: '11px',
              fontWeight: 700,
              padding: '2px 8px',
              borderRadius: '4px',
              background: finding.cvss_score >= 7.0 ? 'var(--sev-critical-bg)' : 'rgba(56, 189, 248, 0.15)',
              color: finding.cvss_score >= 7.0 ? 'var(--sev-critical)' : 'var(--accent-cyan)',
              border: `1px solid ${finding.cvss_score >= 7.0 ? 'var(--sev-critical)' : 'var(--border-card)'}`,
            }}
          >
            CVSS {finding.cvss_score.toFixed(1)}
          </span>
          <span
            style={{
              fontSize: '11px',
              color: 'var(--text-muted)',
              background: 'rgba(255, 255, 255, 0.04)',
              padding: '2px 8px',
              borderRadius: '4px',
              border: '1px solid var(--border-subtle)',
            }}
          >
            {finding.owasp_category || finding.category || 'Vulnerability'}
          </span>
          {finding.rule_id && (
            <span
              style={{
                fontFamily: 'var(--font-mono)',
                fontSize: '11px',
                color: 'var(--accent-cyan)',
                background: 'rgba(6, 182, 212, 0.1)',
                padding: '2px 8px',
                borderRadius: '4px',
                border: '1px solid rgba(6, 182, 212, 0.25)',
              }}
            >
              {finding.rule_id}
            </span>
          )}
          {finding.asvs_control && (
            <span
              style={{
                fontFamily: 'var(--font-mono)',
                fontSize: '11px',
                color: '#a78bfa',
                background: 'rgba(167, 139, 250, 0.1)',
                padding: '2px 8px',
                borderRadius: '4px',
                border: '1px solid rgba(167, 139, 250, 0.25)',
              }}
              title="OWASP ASVS Verification Requirement"
            >
              ASVS {finding.asvs_control}
            </span>
          )}
          {finding.confidence && (
            <span
              style={{
                fontSize: '10px',
                fontWeight: 600,
                color: 'var(--text-muted)',
                background: 'rgba(255, 255, 255, 0.05)',
                padding: '2px 6px',
                borderRadius: '4px',
                textTransform: 'uppercase',
                border: '1px solid var(--border-subtle)',
              }}
            >
              {finding.confidence}
            </span>
          )}
        </div>

        <span
          style={{
            fontSize: '10px',
            fontWeight: 700,
            textTransform: 'uppercase',
            letterSpacing: '0.5px',
            padding: '3px 8px',
            borderRadius: '4px',
            backgroundColor: remBadge.bg,
            color: remBadge.text,
            border: `1px solid ${remBadge.border}`,
          }}
        >
          {finding.remediation_status}
        </span>
      </div>

      <div>
        <Link
          href={`/findings/${finding.id}`}
          style={{
            fontSize: '15px',
            fontWeight: 700,
            color: 'var(--text-primary)',
            textDecoration: 'none',
            lineHeight: 1.3,
          }}
        >
          {finding.title}
        </Link>
        <p
          style={{
            fontSize: '13px',
            color: 'var(--text-secondary)',
            marginTop: '6px',
            lineHeight: 1.4,
            display: '-webkit-box',
            WebkitLineClamp: 2,
            WebkitBoxOrient: 'vertical',
            overflow: 'hidden',
          }}
        >
          {finding.description}
        </p>

        {(finding.remediation || finding.remediation_advice) && (
          <div
            style={{
              fontSize: '12px',
              color: 'var(--text-muted)',
              background: 'rgba(0, 0, 0, 0.2)',
              padding: '6px 10px',
              borderRadius: '4px',
              borderLeft: '3px solid var(--accent-cyan)',
              marginTop: '8px',
            }}
          >
            <strong style={{ color: 'var(--text-secondary)', marginRight: '4px' }}>Remediation:</strong>
            <span style={{ display: '-webkit-box', WebkitLineClamp: 1, WebkitBoxOrient: 'vertical', overflow: 'hidden' }}>
              {finding.remediation || finding.remediation_advice}
            </span>
          </div>
        )}
      </div>

      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          paddingTop: '10px',
          borderTop: '1px solid var(--border-subtle)',
          fontSize: '12px',
        }}
      >
        <span
          style={{
            fontFamily: 'var(--font-mono)',
            color: 'var(--accent-cyan)',
            maxWidth: '380px',
            overflow: 'hidden',
            textOverflow: 'ellipsis',
            whiteSpace: 'nowrap',
          }}
        >
          {finding.affected_endpoint || 'Target Host'}
        </span>

        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          {onRetestClick && (
            <button
              onClick={() => onRetestClick(finding.id)}
              disabled={retesting}
              className="btn btn-secondary btn-sm"
              style={{ fontSize: '11px', padding: '4px 10px' }}
            >
              {retesting ? 'Re-testing...' : '↻ Re-Test'}
            </button>
          )}
          <Link
            href={`/findings/${finding.id}`}
            className="btn btn-primary btn-sm"
            style={{ fontSize: '11px', padding: '4px 10px' }}
          >
            Inspect Evidence →
          </Link>
        </div>
      </div>
    </div>
  );
};
