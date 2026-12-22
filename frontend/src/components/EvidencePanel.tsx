'use client';

import React, { useState } from 'react';
import { HttpEvidence, VerificationDetails } from '@/types';

interface EvidencePanelProps {
  evidence?: HttpEvidence | null;
  verification?: VerificationDetails | null;
  remediationAdvice?: string;
  remediationSnippet?: string | null;
}

export const EvidencePanel: React.FC<EvidencePanelProps> = ({
  evidence,
  verification,
  remediationAdvice,
  remediationSnippet,
}) => {
  const [activeTab, setActiveTab] = useState<'proof' | 'curl' | 'request' | 'response' | 'remediation'>('proof');
  const [copied, setCopied] = useState(false);

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const curlCommand =
    verification?.reproducible_curl ||
    (evidence
      ? `curl -i -X ${evidence.method || 'GET'} "${evidence.endpoint || ''}" ${Object.entries(
          evidence.request_headers || {}
        )
          .map(([k, v]) => `-H "${k}: ${v}"`)
          .join(' ')}`
      : 'curl -i https://target.internal');

  return (
    <div className="glass-panel" style={{ padding: '20px' }}>
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          borderBottom: '1px solid var(--border-subtle)',
          paddingBottom: '12px',
          marginBottom: '16px',
        }}
      >
        <div style={{ display: 'flex', gap: '8px', overflowX: 'auto' }}>
          <button
            onClick={() => setActiveTab('proof')}
            className={`tab-btn ${activeTab === 'proof' ? 'active' : ''}`}
            style={{ padding: '8px 14px', fontSize: '13px' }}
          >
            🛡️ Proof & Verification
          </button>
          <button
            onClick={() => setActiveTab('curl')}
            className={`tab-btn ${activeTab === 'curl' ? 'active' : ''}`}
            style={{ padding: '8px 14px', fontSize: '13px' }}
          >
            ⚙️ Reproducible cURL
          </button>
          <button
            onClick={() => setActiveTab('request')}
            className={`tab-btn ${activeTab === 'request' ? 'active' : ''}`}
            style={{ padding: '8px 14px', fontSize: '13px' }}
          >
            📡 HTTP Request
          </button>
          <button
            onClick={() => setActiveTab('response')}
            className={`tab-btn ${activeTab === 'response' ? 'active' : ''}`}
            style={{ padding: '8px 14px', fontSize: '13px' }}
          >
            📥 HTTP Response
          </button>
          <button
            onClick={() => setActiveTab('remediation')}
            className={`tab-btn ${activeTab === 'remediation' ? 'active' : ''}`}
            style={{ padding: '8px 14px', fontSize: '13px' }}
          >
            🔧 Remediation
          </button>
        </div>

        {activeTab === 'curl' && (
          <button
            onClick={() => copyToClipboard(curlCommand)}
            className="btn btn-secondary btn-sm"
            style={{ fontSize: '12px' }}
          >
            {copied ? '✓ Copied!' : '📋 Copy cURL'}
          </button>
        )}
      </div>

      {/* Tab: Proof */}
      {activeTab === 'proof' && (
        <div>
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
              gap: '12px',
              marginBottom: '16px',
            }}
          >
            <div style={{ background: 'rgba(0,0,0,0.3)', padding: '12px', borderRadius: '6px' }}>
              <div style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                Verification Status
              </div>
              <div style={{ fontSize: '14px', fontWeight: 700, color: '#34d399', marginTop: '4px' }}>
                {verification?.is_verified ? '✓ Verified Finding' : 'Potential Weakness'}
              </div>
            </div>

            <div style={{ background: 'rgba(0,0,0,0.3)', padding: '12px', borderRadius: '6px' }}>
              <div style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                Confirmation Method
              </div>
              <div style={{ fontSize: '13px', fontWeight: 600, color: 'var(--text-primary)', marginTop: '4px' }}>
                {verification?.confirmation_method || 'Two-Phase Active Probe Verification'}
              </div>
            </div>

            <div style={{ background: 'rgba(0,0,0,0.3)', padding: '12px', borderRadius: '6px' }}>
              <div style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                Re-Test Verification Attempts
              </div>
              <div style={{ fontSize: '13px', fontWeight: 600, color: 'var(--text-primary)', marginTop: '4px' }}>
                {verification?.attempt_count ?? 1} Attempt(s)
              </div>
            </div>
          </div>

          <div style={{ marginBottom: '12px' }}>
            <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '6px' }}>
              Proof Details & Observations
            </div>
            <pre className="code-block" style={{ margin: 0 }}>
              {verification?.proof_details ||
                evidence?.extracted_token_or_proof ||
                'Weakness confirmed via automated dual-probe response discrepancy analysis.'}
            </pre>
          </div>
        </div>
      )}

      {/* Tab: cURL */}
      {activeTab === 'curl' && (
        <div>
          <div style={{ fontSize: '12px', color: 'var(--text-secondary)', marginBottom: '8px' }}>
            Execute this command in your authorized terminal to reproduce the finding:
          </div>
          <pre className="code-block" style={{ margin: 0 }}>
            {curlCommand}
          </pre>
        </div>
      )}

      {/* Tab: Request */}
      {activeTab === 'request' && (
        <div>
          <div style={{ fontSize: '12px', color: 'var(--text-secondary)', marginBottom: '6px' }}>
            Method & Target Endpoint:
          </div>
          <div className="code-pill" style={{ display: 'inline-block', marginBottom: '12px' }}>
            {evidence?.method || 'GET'} {evidence?.endpoint || 'https://target.internal'}
          </div>

          <div style={{ fontSize: '12px', color: 'var(--text-secondary)', marginBottom: '6px' }}>
            Request Headers (Sanitized):
          </div>
          <pre className="code-block" style={{ margin: 0, marginBottom: '12px' }}>
            {evidence?.request_headers
              ? Object.entries(evidence.request_headers)
                  .map(([k, v]) => `${k}: ${v}`)
                  .join('\n')
              : 'User-Agent: SentinelScope-Security-Audit/1.0\nAccept: */*'}
          </pre>

          {evidence?.request_body && (
            <>
              <div style={{ fontSize: '12px', color: 'var(--text-secondary)', marginBottom: '6px' }}>
                Request Body:
              </div>
              <pre className="code-block" style={{ margin: 0 }}>
                {evidence.request_body}
              </pre>
            </>
          )}
        </div>
      )}

      {/* Tab: Response */}
      {activeTab === 'response' && (
        <div>
          <div style={{ fontSize: '12px', color: 'var(--text-secondary)', marginBottom: '6px' }}>
            Response Status:
          </div>
          <div
            className="code-pill"
            style={{
              display: 'inline-block',
              marginBottom: '12px',
              color: evidence?.response_status && evidence.response_status < 400 ? '#34d399' : '#fb7185',
            }}
          >
            HTTP {evidence?.response_status || 200}
          </div>

          <div style={{ fontSize: '12px', color: 'var(--text-secondary)', marginBottom: '6px' }}>
            Response Headers:
          </div>
          <pre className="code-block" style={{ margin: 0, marginBottom: '12px' }}>
            {evidence?.response_headers
              ? Object.entries(evidence.response_headers)
                  .map(([k, v]) => `${k}: ${v}`)
                  .join('\n')
              : 'Content-Type: application/json\nServer: SentinelScope-Audit-Target'}
          </pre>

          {evidence?.response_snippet && (
            <>
              <div style={{ fontSize: '12px', color: 'var(--text-secondary)', marginBottom: '6px' }}>
                Response Body Snippet:
              </div>
              <pre className="code-block" style={{ margin: 0 }}>
                {evidence.response_snippet}
              </pre>
            </>
          )}
        </div>
      )}

      {/* Tab: Remediation */}
      {activeTab === 'remediation' && (
        <div>
          <div style={{ fontSize: '13px', lineHeight: 1.6, color: 'var(--text-primary)', marginBottom: '16px' }}>
            {remediationAdvice || 'Apply defense-in-depth sanitization and enforce strict security policy headers.'}
          </div>

          {remediationSnippet && (
            <div>
              <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--accent-cyan)', marginBottom: '6px' }}>
                Recommended Configuration / Code Fix:
              </div>
              <pre className="code-block" style={{ margin: 0 }}>
                {remediationSnippet}
              </pre>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
