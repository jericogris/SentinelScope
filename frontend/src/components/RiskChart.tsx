import React from 'react';
import { Finding, DashboardMetricsResponse } from '@/types';

interface RiskChartProps {
  findings?: Finding[];
  metrics?: DashboardMetricsResponse;
}

export const RiskChart: React.FC<RiskChartProps> = ({ findings, metrics }) => {
  // Aggregate by Severity
  const sevCounts = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFORMATIONAL: 0,
  };

  const owaspCounts: Record<string, number> = {};
  let total = 1;
  let avgCvss = '0.0';

  if (metrics) {
    sevCounts.CRITICAL = metrics.severity_distribution['CRITICAL'] || 0;
    sevCounts.HIGH = metrics.severity_distribution['HIGH'] || 0;
    sevCounts.MEDIUM = metrics.severity_distribution['MEDIUM'] || 0;
    sevCounts.LOW = metrics.severity_distribution['LOW'] || 0;
    sevCounts.INFORMATIONAL = metrics.severity_distribution['INFORMATIONAL'] || 0;

    Object.entries(metrics.owasp_distribution).forEach(([cat, count]) => {
      owaspCounts[cat] = count;
    });

    total = Object.values(sevCounts).reduce((a, b) => a + b, 0) || 1;
  } else if (findings) {
    findings.forEach((f) => {
      const sev = (f.severity || 'INFORMATIONAL').toUpperCase() as keyof typeof sevCounts;
      if (sevCounts[sev] !== undefined) {
        sevCounts[sev]++;
      } else {
        sevCounts.INFORMATIONAL++;
      }

      const cat = f.owasp_category || f.category || 'Other';
      owaspCounts[cat] = (owaspCounts[cat] || 0) + 1;
    });

    total = findings.length || 1;
    avgCvss = findings.length > 0
      ? (findings.reduce((acc, curr) => acc + (curr.cvss_score || 0), 0) / findings.length).toFixed(1)
      : '0.0';
  }

  const sevConfig = [
    { label: 'Critical', count: sevCounts.CRITICAL, color: 'var(--sev-critical)', bg: 'var(--sev-critical-bg)' },
    { label: 'High', count: sevCounts.HIGH, color: 'var(--sev-high)', bg: 'var(--sev-high-bg)' },
    { label: 'Medium', count: sevCounts.MEDIUM, color: 'var(--sev-medium)', bg: 'var(--sev-medium-bg)' },
    { label: 'Low', count: sevCounts.LOW, color: 'var(--sev-low)', bg: 'var(--sev-low-bg)' },
    { label: 'Info', count: sevCounts.INFORMATIONAL, color: 'var(--sev-info)', bg: 'var(--sev-info-bg)' },
  ];

  const sortedOwasp = Object.entries(owaspCounts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5);

  return (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '20px' }}>
      {/* Severity Distribution */}
      <div
        style={{
          background: 'var(--bg-card)',
          border: '1px solid var(--border-card)',
          borderRadius: 'var(--radius-lg)',
          padding: '20px',
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
          <h4 style={{ fontSize: '14px', fontWeight: 700, color: 'var(--text-primary)' }}>
            Findings by Severity
          </h4>
          <span
            style={{
              fontFamily: 'var(--font-mono)',
              fontSize: '11px',
              padding: '2px 8px',
              borderRadius: '4px',
              background: 'rgba(56, 189, 248, 0.1)',
              color: 'var(--accent-cyan)',
              border: '1px solid rgba(56, 189, 248, 0.3)',
            }}
          >
            Avg CVSS: {avgCvss}
          </span>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
          {sevConfig.map((item) => {
            const percent = Math.round((item.count / total) * 100);
            return (
              <div key={item.label}>
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    fontSize: '12px',
                    marginBottom: '4px',
                  }}
                >
                  <span style={{ fontWeight: 600, color: item.color }}>{item.label}</span>
                  <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>
                    {item.count} ({percent}%)
                  </span>
                </div>
                <div
                  style={{
                    height: '6px',
                    borderRadius: '999px',
                    background: 'var(--chart-grid)',
                    overflow: 'hidden',
                  }}
                >
                  <div
                    style={{
                      height: '100%',
                      width: `${percent}%`,
                      background: item.color,
                      boxShadow: `0 0 8px ${item.color}`,
                      transition: 'width 0.5s ease',
                    }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* OWASP Top 10 Breakdown */}
      <div
        style={{
          background: 'var(--bg-card)',
          border: '1px solid var(--border-card)',
          borderRadius: 'var(--radius-lg)',
          padding: '20px',
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
          <h4 style={{ fontSize: '14px', fontWeight: 700, color: 'var(--text-primary)' }}>
            Findings by OWASP Category
          </h4>
          <span style={{ fontSize: '11px', color: 'var(--text-muted)' }}>Top Vectors</span>
        </div>

        {sortedOwasp.length === 0 ? (
          <div style={{ fontSize: '13px', color: 'var(--text-muted)', textAlign: 'center', padding: '24px 0' }}>
            No vulnerability categories to chart.
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
            {sortedOwasp.map(([cat, count]) => {
              const percent = Math.round((count / total) * 100);
              return (
                <div key={cat}>
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      fontSize: '12px',
                      marginBottom: '4px',
                    }}
                  >
                    <span
                      style={{
                        fontWeight: 600,
                        color: 'var(--text-secondary)',
                        maxWidth: '200px',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                      title={cat}
                    >
                      {cat}
                    </span>
                    <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--accent-cyan)' }}>
                      {count}
                    </span>
                  </div>
                  <div
                    style={{
                      height: '6px',
                      borderRadius: '999px',
                      background: 'var(--chart-grid)',
                      overflow: 'hidden',
                    }}
                  >
                    <div
                      style={{
                        height: '100%',
                        width: `${percent}%`,
                        background: 'linear-gradient(90deg, var(--accent-blue), var(--accent-purple))',
                        boxShadow: '0 0 8px var(--accent-purple)',
                        transition: 'width 0.5s ease',
                      }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};

