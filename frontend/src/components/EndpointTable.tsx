import React, { useState } from 'react';
import { Endpoint } from '@/types';

interface EndpointTableProps {
  endpoints: Endpoint[];
  emptyMessage?: string;
}

export const EndpointTable: React.FC<EndpointTableProps> = ({
  endpoints,
  emptyMessage = 'No attack surface endpoints discovered yet.',
}) => {
  const [search, setSearch] = useState('');
  const [methodFilter, setMethodFilter] = useState('ALL');

  const filtered = endpoints.filter((ep) => {
    const matchesSearch = ep.url.toLowerCase().includes(search.toLowerCase());
    const matchesMethod = methodFilter === 'ALL' || ep.http_method.toUpperCase() === methodFilter;
    return matchesSearch && matchesMethod;
  });

  const getMethodBadgeColor = (method: string) => {
    switch (method.toUpperCase()) {
      case 'GET':
        return { bg: 'rgba(56, 189, 248, 0.15)', text: 'var(--accent-cyan)' };
      case 'POST':
        return { bg: 'rgba(16, 185, 129, 0.15)', text: 'var(--accent-emerald)' };
      case 'PUT':
      case 'PATCH':
        return { bg: 'rgba(234, 179, 8, 0.15)', text: 'var(--accent-amber)' };
      case 'DELETE':
        return { bg: 'var(--sev-critical-bg)', text: 'var(--sev-critical)' };
      default:
        return { bg: 'var(--sev-info-bg)', text: 'var(--text-secondary)' };
    }
  };

  return (
    <div>
      <div
        style={{
          display: 'flex',
          gap: '12px',
          marginBottom: '16px',
          alignItems: 'center',
          flexWrap: 'wrap',
        }}
      >
        <div style={{ flex: 1, minWidth: '220px' }}>
          <input
            type="text"
            placeholder="🔍 Filter endpoints by path or URL..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="form-input"
            style={{ fontSize: '13px', padding: '8px 12px' }}
          />
        </div>

        <select
          value={methodFilter}
          onChange={(e) => setMethodFilter(e.target.value)}
          className="form-select"
          style={{ width: '130px', fontSize: '13px', padding: '8px 12px' }}
        >
          <option value="ALL">All Methods</option>
          <option value="GET">GET</option>
          <option value="POST">POST</option>
          <option value="PUT">PUT</option>
          <option value="PATCH">PATCH</option>
          <option value="DELETE">DELETE</option>
        </select>
      </div>

      <div className="table-responsive" style={{ border: '1px solid var(--border-card)', borderRadius: 'var(--radius-md)' }}>
        <table className="data-table">
          <thead>
            <tr>
              <th style={{ width: '100px' }}>Method</th>
              <th>Endpoint URL</th>
              <th style={{ width: '130px' }}>Source</th>
              <th style={{ width: '130px' }}>Auth Required</th>
              <th style={{ width: '160px' }}>Discovered</th>
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={5} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '32px' }}>
                  {emptyMessage}
                </td>
              </tr>
            ) : (
              filtered.map((ep) => {
                const badge = getMethodBadgeColor(ep.http_method);
                return (
                  <tr key={ep.id}>
                    <td>
                      <span
                        style={{
                          fontFamily: 'var(--font-mono)',
                          fontSize: '11px',
                          fontWeight: 700,
                          padding: '3px 8px',
                          borderRadius: '4px',
                          backgroundColor: badge.bg,
                          color: badge.text,
                        }}
                      >
                        {ep.http_method}
                      </span>
                    </td>
                    <td>
                      <span
                        style={{
                          fontFamily: 'var(--font-mono)',
                          fontSize: '13px',
                          color: 'var(--text-primary)',
                        }}
                      >
                        {ep.url}
                      </span>
                    </td>
                    <td>
                      <span style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
                        {ep.source}
                      </span>
                    </td>
                    <td>
                      <span
                        style={{
                          fontSize: '11px',
                          fontWeight: 600,
                          color: ep.authentication_required ? '#fb7185' : '#34d399',
                        }}
                      >
                        {ep.authentication_required ? '🔒 Required' : '🔓 Public'}
                      </span>
                    </td>
                    <td>
                      <span style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                        {new Date(ep.discovered_at).toLocaleDateString()}
                      </span>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
