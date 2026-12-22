'use client';

import React, { useState, useEffect, useCallback } from 'react';
import Link from 'next/link';
import { api } from '@/lib/api';
import { Project, Target, Assessment, DashboardMetricsResponse } from '@/types';
import { DashboardLayout } from '@/components/DashboardLayout';
import { PipelineBar } from '@/components/PipelineBar';
import { StatCard } from '@/components/StatCard';
import { RiskChart } from '@/components/RiskChart';

export default function DashboardPage() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [assessments, setAssessments] = useState<Assessment[]>([]);
  const [metrics, setMetrics] = useState<DashboardMetricsResponse | null>(null);

  const [loading, setLoading] = useState(true);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  // Filters
  const [filters, setFilters] = useState({
    project_id: '',
    target_id: '',
    assessment_id: '',
    severity: '',
    category: '',
    status: '',
    days: 30,
  });

  const loadBaseData = useCallback(async () => {
    try {
      const [projList, targetList, assessList] = await Promise.all([
        api.getProjects().catch(() => []),
        api.getTargets().catch(() => []),
        api.getAssessments().catch(() => []),
      ]);
      setProjects(projList);
      setTargets(targetList);
      setAssessments(assessList);
    } catch (err) {
      console.error(err);
    }
  }, []);

  const loadMetrics = useCallback(async () => {
    try {
      setLoading(true);
      const metricsData = await api.getDashboardMetrics(filters);
      setMetrics(metricsData);
      setErrorBanner(null);
    } catch (err: any) {
      setErrorBanner(err.message || 'Failed to load metrics.');
    } finally {
      setLoading(false);
    }
  }, [filters]);

  useEffect(() => {
    loadBaseData();
  }, [loadBaseData]);

  useEffect(() => {
    loadMetrics();
    const interval = setInterval(loadMetrics, 30000); // 30s auto-refresh
    return () => clearInterval(interval);
  }, [loadMetrics]);

  const handleFilterChange = (e: React.ChangeEvent<HTMLSelectElement | HTMLInputElement>) => {
    setFilters({ ...filters, [e.target.name]: e.target.value });
  };

  const hasActiveFilters = Boolean(
    filters.project_id ||
    filters.target_id ||
    filters.assessment_id ||
    filters.severity ||
    Number(filters.days) !== 30
  );

  const handleResetFilters = () => {
    setFilters({
      project_id: '',
      target_id: '',
      assessment_id: '',
      severity: '',
      category: '',
      status: '',
      days: 30,
    });
  };

  // Safe destructuring of metrics
  const totalFindings = metrics ? Object.values(metrics.severity_distribution).reduce((a, b) => a + b, 0) : 0;
  const criticalHigh = metrics ? (metrics.severity_distribution['CRITICAL'] || 0) + (metrics.severity_distribution['HIGH'] || 0) : 0;
  const confirmedFindings = metrics ? (metrics.validation_distribution['CONFIRMED'] || 0) : 0;
  const rejectedFindings = metrics ? (metrics.validation_distribution['REJECTED'] || 0) + (metrics.validation_distribution['FALSE_POSITIVE'] || 0) : 0;
  const openFindings = metrics ? (metrics.remediation_distribution['OPEN'] || 0) : 0;
  const resolvedFindings = metrics ? (metrics.remediation_distribution['RESOLVED'] || 0) : 0;
  const passedRetests = metrics ? (metrics.retest_distribution['FIXED'] || 0) : 0;
  const failedRetests = metrics ? (metrics.retest_distribution['STILL_PRESENT'] || 0) + (metrics.retest_distribution['REGRESSION'] || 0) : 0;

  return (
    <DashboardLayout
      pageTitle="Executive Security Dashboard"
      actionButton={
        <Link href="/assessments" className="btn btn-primary btn-sm">
          ⚡ Launch Assessment
        </Link>
      }
    >
      <PipelineBar />

      {errorBanner && (
        <div style={{ padding: '12px 16px', borderRadius: 'var(--radius-md)', background: 'rgba(244, 63, 94, 0.15)', color: '#fda4af', marginBottom: '24px', fontSize: '13px' }}>
          ⚠️ {errorBanner}
        </div>
      )}

      {/* Filters Toolbar */}
      <div className="filter-toolbar">
        <div className="filter-toolbar-header">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
            <polygon points="22 3 2 3 10 12.46 10 19 14 21 14 12.46 22 3"></polygon>
          </svg>
          <span>Scope Filters</span>
        </div>

        <select
          name="project_id"
          value={filters.project_id}
          onChange={handleFilterChange}
          className={`filter-select ${filters.project_id ? 'active-filter' : ''}`}
          title="Filter by Project"
        >
          <option value="">All Projects</option>
          {projects.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
        </select>

        <select
          name="target_id"
          value={filters.target_id}
          onChange={handleFilterChange}
          className={`filter-select ${filters.target_id ? 'active-filter' : ''}`}
          title="Filter by Target"
        >
          <option value="">All Targets</option>
          {targets.map(t => <option key={t.id} value={t.id}>{t.name}</option>)}
        </select>

        <select
          name="assessment_id"
          value={filters.assessment_id}
          onChange={handleFilterChange}
          className={`filter-select ${filters.assessment_id ? 'active-filter' : ''}`}
          title="Filter by Assessment"
        >
          <option value="">All Assessments</option>
          {assessments.map(a => <option key={a.id} value={a.id}>{a.id.slice(0, 8)} - {a.profile}</option>)}
        </select>

        <select
          name="severity"
          value={filters.severity}
          onChange={handleFilterChange}
          className={`filter-select ${filters.severity ? 'active-filter' : ''}`}
          title="Filter by Severity"
        >
          <option value="">All Severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
          <option value="INFORMATIONAL">Informational</option>
        </select>

        <select
          name="days"
          value={filters.days}
          onChange={handleFilterChange}
          className={`filter-select ${Number(filters.days) !== 30 ? 'active-filter' : ''}`}
          title="Filter by Time Period"
        >
          <option value={7}>Last 7 Days</option>
          <option value={30}>Last 30 Days</option>
          <option value={90}>Last 90 Days</option>
          <option value={365}>Last Year</option>
        </select>

        {hasActiveFilters && (
          <button
            onClick={handleResetFilters}
            className="btn btn-secondary btn-sm"
            style={{
              padding: '6px 12px',
              fontSize: '12px',
              gap: '6px',
              borderColor: 'rgba(244, 63, 94, 0.4)',
              color: '#fda4af',
              marginLeft: 'auto',
            }}
            title="Reset all filters to defaults"
          >
            <span>✕</span>
            <span>Reset Filters</span>
          </button>
        )}
      </div>

      <div className="metrics-grid" style={{ marginBottom: '32px' }}>
        <StatCard
          title="Total Findings"
          value={totalFindings}
          caption={`${criticalHigh} Critical/High`}
          icon="🛡️"
          accentColor="#38bdf8"
        />
        <StatCard
          title="Validation"
          value={confirmedFindings}
          caption={`${rejectedFindings} Rejected/FP`}
          icon="✅"
          accentColor="#10b981"
          trend={`${Math.round(confirmedFindings / (totalFindings || 1) * 100)}% Confirmed`}
          trendPositive={true}
        />
        <StatCard
          title="Remediation"
          value={openFindings}
          caption={`${resolvedFindings} Resolved`}
          icon="🔧"
          accentColor="#f43f5e"
          trend={openFindings > 0 ? "Action Needed" : "Clean"}
          trendPositive={openFindings === 0}
        />
        <StatCard
          title="Re-test Success"
          value={passedRetests}
          caption={`${failedRetests} Failed/Regressions`}
          icon="🔄"
          accentColor="#8b5cf6"
        />
      </div>

      {metrics && (
        <div style={{ display: 'grid', gridTemplateColumns: '1fr', gap: '32px', marginBottom: '32px' }}>
          <RiskChart metrics={metrics} />
          
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '20px' }}>
            
            {/* Assessment History */}
            <div className="glass-panel" style={{ margin: 0 }}>
              <div className="panel-header">
                <h3 className="panel-title">📈 Assessment History</h3>
              </div>
              <div style={{ display: 'flex', alignItems: 'flex-end', height: '160px', gap: '8px', marginTop: '16px', paddingBottom: '20px' }}>
                {metrics.assessment_history.length > 0 ? metrics.assessment_history.map((pt, i) => {
                  const maxCount = Math.max(...metrics.assessment_history.map(p => p.count), 1);
                  const heightPct = Math.round((pt.count / maxCount) * 100);
                  return (
                    <div key={i} style={{ flex: 1, display: 'flex', flexDirection: 'column', justifyContent: 'flex-end', alignItems: 'center' }}>
                      <div style={{ fontSize: '10px', color: 'var(--accent-cyan)', marginBottom: '4px' }}>{pt.count}</div>
                      <div style={{ width: '100%', backgroundColor: 'rgba(56, 189, 248, 0.4)', borderRadius: '4px 4px 0 0', height: `${heightPct}%`, transition: 'height 0.3s' }}></div>
                      <div style={{ fontSize: '9px', color: 'var(--text-muted)', marginTop: '4px', transform: 'rotate(-45deg)', whiteSpace: 'nowrap' }}>{pt.date.slice(5)}</div>
                    </div>
                  );
                }) : (
                  <div style={{ width: '100%', textAlign: 'center', color: 'var(--text-muted)' }}>No data available</div>
                )}
              </div>
            </div>

            {/* Validation vs Remediation */}
            <div className="glass-panel" style={{ margin: 0 }}>
              <div className="panel-header">
                <h3 className="panel-title">⚖️ Status Distribution</h3>
              </div>
              <div style={{ marginTop: '16px', display: 'flex', flexDirection: 'column', gap: '16px' }}>
                <div>
                  <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '8px' }}>Validation Status</div>
                  {Object.entries(metrics.validation_distribution).map(([status, count]) => (
                    <div key={status} style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px', marginBottom: '4px' }}>
                      <span style={{ color: 'var(--text-muted)' }}>{status}</span>
                      <span style={{ fontFamily: 'var(--font-mono)' }}>{count}</span>
                    </div>
                  ))}
                </div>
                <div>
                  <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '8px' }}>Remediation Status</div>
                  {Object.entries(metrics.remediation_distribution).map(([status, count]) => (
                    <div key={status} style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px', marginBottom: '4px' }}>
                      <span style={{ color: 'var(--text-muted)' }}>{status}</span>
                      <span style={{ fontFamily: 'var(--font-mono)' }}>{count}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>

          </div>
        </div>
      )}

    </DashboardLayout>
  );
}
