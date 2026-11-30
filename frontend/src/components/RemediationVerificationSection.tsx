import React, { useState } from 'react';
import {
  ShieldCheck,
  AlertTriangle,
  XCircle,
  HelpCircle,
  TrendingDown,
  TrendingUp,
  Minus,
  RefreshCw,
  Clock,
  Activity,
  History,
  Sliders,
  CheckCircle2,
  AlertCircle,
} from 'lucide-react';
import type { RemediationVerification, VerificationStatus } from '../types';
import { verifyIncidentRemediation } from '../services/api';
import { formatISTShort, formatISTTime } from '../utils/timezone';

interface RemediationVerificationSectionProps {
  incidentId: string;
  verifications: RemediationVerification[];
  onVerificationUpdated: () => void;
  activeActionId?: string;
}

/** Render the percent-change value correctly, handling None/null from backend */
function renderPct(pct: number | null | undefined): string {
  if (pct === null || pct === undefined) return 'N/A';
  const sign = pct > 0 ? '+' : '';
  return `${sign}${pct.toFixed(2)}%`;
}

/** Render the absolute delta with sign and unit */
function renderDelta(delta: number, unit: string): string {
  const sign = delta > 0 ? '+' : '';
  return `${sign}${delta} ${unit}`;
}

/** Format a value for display (handle boolean-ish state values) */
function renderValue(val: number | boolean, unit: string): string {
  if (unit === 'state') {
    return val === 1 || val === true ? 'Active' : 'Stopped';
  }
  if (typeof val === 'boolean') return val ? 'Yes' : 'No';
  return `${val} ${unit}`;
}

export const RemediationVerificationSection: React.FC<RemediationVerificationSectionProps> = ({
  incidentId,
  verifications,
  onVerificationUpdated,
  activeActionId,
}) => {
  const [isVerifying, setIsVerifying] = useState(false);
  const [stabilizationSeconds, setStabilizationSeconds] = useState(3.0);
  const [selectedAttemptIndex, setSelectedAttemptIndex] = useState(0);

  // Sort verifications newest first
  const sortedVerifications = [...verifications].sort(
    (a, b) => new Date(b.verified_at).getTime() - new Date(a.verified_at).getTime()
  );

  const activeVerification = sortedVerifications[selectedAttemptIndex] || null;

  const handleRunVerification = async () => {
    try {
      setIsVerifying(true);
      await verifyIncidentRemediation(incidentId, activeActionId, stabilizationSeconds);
      onVerificationUpdated();
      setSelectedAttemptIndex(0);
    } catch (err) {
      console.error('Manual verification failed:', err);
      alert(`Verification failed: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setIsVerifying(false);
    }
  };

  const getStatusBadge = (status: VerificationStatus) => {
    switch (status) {
      case 'verified_successful':
        return (
          <div className="verif-status-pill verif-pill-success">
            <ShieldCheck size={16} />
            <span>VERIFIED SUCCESSFUL</span>
          </div>
        );
      case 'partially_successful':
        return (
          <div className="verif-status-pill verif-pill-partial">
            <CheckCircle2 size={16} />
            <span>PARTIALLY SUCCESSFUL</span>
          </div>
        );
      case 'unsuccessful':
        return (
          <div className="verif-status-pill verif-pill-fail">
            <XCircle size={16} />
            <span>UNSUCCESSFUL</span>
          </div>
        );
      case 'potential_side_effects':
        return (
          <div className="verif-status-pill verif-pill-warn">
            <AlertTriangle size={16} />
            <span>POTENTIAL SIDE EFFECTS</span>
          </div>
        );
      case 'inconclusive':
      default:
        return (
          <div className="verif-status-pill verif-pill-inconclusive">
            <HelpCircle size={16} />
            <span>INCONCLUSIVE</span>
          </div>
        );
    }
  };

  const getMetricOutcomeBadge = (status: string, lowerIsBetter?: boolean) => {
    switch (status) {
      case 'improved':
        return (
          <span className="verif-metric-badge verif-metric-improved">
            {lowerIsBetter !== false ? <TrendingDown size={12} /> : <TrendingUp size={12} />}
            <span>IMPROVED</span>
          </span>
        );
      case 'deteriorated':
        return (
          <span className="verif-metric-badge verif-metric-deteriorated">
            {lowerIsBetter !== false ? <TrendingUp size={12} /> : <TrendingDown size={12} />}
            <span>DETERIORATED</span>
          </span>
        );
      case 'unchanged':
        return (
          <span className="verif-metric-badge verif-metric-unchanged">
            <Minus size={12} />
            <span>UNCHANGED</span>
          </span>
        );
      case 'inconclusive':
      default:
        return (
          <span className="verif-metric-badge verif-metric-inconclusive">
            <HelpCircle size={12} />
            <span>INCONCLUSIVE</span>
          </span>
        );
    }
  };

  // Compute counts for the active verification
  const metricCounts = activeVerification
    ? {
        improved:     activeVerification.metric_comparisons.filter(c => c.status === 'improved').length,
        unchanged:    activeVerification.metric_comparisons.filter(c => c.status === 'unchanged').length,
        deteriorated: activeVerification.metric_comparisons.filter(c => c.status === 'deteriorated').length,
        inconclusive: activeVerification.metric_comparisons.filter(c => c.status === 'inconclusive').length,
        total:        activeVerification.metric_comparisons.length,
      }
    : null;

  return (
    <div className="verif-container">
      {/* ── Header Row ── */}
      <div className="verif-header">
        <div className="verif-header-left">
          <Activity size={18} className="text-cyan flex-shrink-0" />
          <h3 className="verif-title">Live Telemetry Remediation Verification</h3>
        </div>
        <div className="verif-header-right">
          <label className="verif-stab-label">
            <Sliders size={13} className="text-muted" />
            <span className="text-xs text-muted font-mono">Stabilization:</span>
            <select
              className="verif-stab-select font-mono"
              value={stabilizationSeconds}
              onChange={e => setStabilizationSeconds(parseFloat(e.target.value))}
            >
              <option value="1.0">1.0s (Fast)</option>
              <option value="2.0">2.0s</option>
              <option value="3.0">3.0s (Standard)</option>
              <option value="5.0">5.0s</option>
              <option value="10.0">10.0s (Deep)</option>
              <option value="30.0">30.0s (Extended)</option>
            </select>
          </label>
          <button
            className="btn btn-outline btn-sm font-mono flex items-center gap-1.5"
            onClick={handleRunVerification}
            disabled={isVerifying}
          >
            <RefreshCw size={14} className={isVerifying ? 'spin-icon' : ''} />
            <span>{isVerifying ? 'Capturing...' : 'Verify Telemetry Now'}</span>
          </button>
        </div>
      </div>

      {/* ── Verification History Bar ── */}
      {sortedVerifications.length > 0 && (
        <div className="verif-history-bar">
          <History size={13} className="text-muted flex-shrink-0" />
          <span className="verif-history-label">
            Verification History ({sortedVerifications.length}):
          </span>
          <div className="verif-history-pills">
            {sortedVerifications.map((v, idx) => (
              <button
                key={v.id}
                onClick={() => setSelectedAttemptIndex(idx)}
                className={`verif-attempt-pill font-mono ${selectedAttemptIndex === idx ? 'active' : ''}`}
                title={`Attempt #${sortedVerifications.length - idx} — ${formatISTShort(v.verified_at)} — ${v.status}`}
              >
                Attempt #{sortedVerifications.length - idx}&nbsp;
                <span className="verif-attempt-time">
                  ({formatISTTime(v.verified_at)})
                </span>
              </button>
            ))}
          </div>
        </div>
      )}

      {activeVerification ? (
        <div className="verif-body">

          {/* ── Status + Summary Card ── */}
          <div className="verif-summary-card">
            <div className="verif-summary-top">
              <div className="verif-summary-top-left">
                {getStatusBadge(activeVerification.status)}
                <span className="verif-timestamp">
                  <Clock size={13} className="text-muted" />
                  <span>
                    Verified at: <strong>{formatISTShort(activeVerification.verified_at)}</strong>
                    &nbsp;({activeVerification.stabilization_seconds}s stabilization)
                  </span>
                </span>
              </div>
              <span className="verif-profile-tag font-mono">
                Profile: {activeVerification.incident_type.replace(/_/g, ' ')}
              </span>
            </div>

            {/* Metric count summary chips */}
            {metricCounts && (
              <div className="verif-metric-counts">
                <span className="verif-count-chip verif-count-improved">
                  ↑ {metricCounts.improved} Improved
                </span>
                <span className="verif-count-chip verif-count-unchanged">
                  — {metricCounts.unchanged} Unchanged
                </span>
                {metricCounts.deteriorated > 0 && (
                  <span className="verif-count-chip verif-count-deteriorated">
                    ↓ {metricCounts.deteriorated} Deteriorated
                  </span>
                )}
                {metricCounts.inconclusive > 0 && (
                  <span className="verif-count-chip verif-count-inconclusive">
                    ? {metricCounts.inconclusive} Inconclusive
                  </span>
                )}
              </div>
            )}

            {/* Explanation text generated from actual evidence */}
            <p className="verif-explanation">
              {activeVerification.explanation}
            </p>

            {/* Side-effects panel */}
            {activeVerification.side_effects && activeVerification.side_effects.length > 0 ? (
              <div className="verif-side-effects-box">
                <div className="verif-se-header">
                  <AlertTriangle size={16} className="text-amber-400 flex-shrink-0" />
                  <span className="font-semibold text-amber-300 text-xs font-mono uppercase tracking-wide">
                    {activeVerification.side_effects.length} Potential Side Effect{activeVerification.side_effects.length > 1 ? 's' : ''} Detected
                  </span>
                </div>
                <ul className="verif-se-list">
                  {activeVerification.side_effects.map((se, i) => (
                    <li key={i} className="verif-se-item">
                      <span className={`verif-se-severity verif-se-${se.severity}`}>
                        [{se.severity.toUpperCase()}]
                      </span>
                      <span className="text-amber-100/80">{se.feature}:</span>
                      <span className="text-amber-200/70">{se.observation}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ) : (
              <div className="verif-no-side-effects">
                <AlertCircle size={13} className="text-emerald-400" />
                <span className="text-xs text-emerald-400/80 font-mono">No unexpected system-level side effects detected</span>
              </div>
            )}
          </div>

          {/* ── Metric Comparison Table ── */}
          <div className="verif-table-container">
            <div className="verif-table-header">
              <h4 className="verif-table-title font-mono">
                Telemetry Feature Deltas — Stage A (Baseline) vs Stage B (Stabilized)
              </h4>
              <span className="verif-table-count font-mono">
                {activeVerification.metric_comparisons.length} tracked features
              </span>
            </div>

            <div className="verif-table-scroll">
              <table className="verif-table">
                <thead>
                  <tr className="verif-table-head-row">
                    <th className="verif-th verif-th-metric">Telemetry Metric</th>
                    <th className="verif-th verif-th-num">Before (Baseline)</th>
                    <th className="verif-th verif-th-num">After (Remediated)</th>
                    <th className="verif-th verif-th-delta">Absolute Change</th>
                    <th className="verif-th verif-th-delta">% Change</th>
                    <th className="verif-th verif-th-outcome">Outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {activeVerification.metric_comparisons.map((item, idx) => {
                    const isDeterioration = item.status === 'deteriorated';
                    const isImproved      = item.status === 'improved';

                    return (
                      <tr
                        key={idx}
                        className={`verif-table-row ${
                          isDeterioration ? 'verif-row-deteriorated' :
                          isImproved      ? 'verif-row-improved'    : ''
                        }`}
                      >
                        <td className="verif-td verif-td-metric">
                          {item.metric}
                        </td>
                        <td className="verif-td verif-td-num text-secondary">
                          {renderValue(item.before as unknown as number, item.unit)}
                        </td>
                        <td className={`verif-td verif-td-num font-semibold ${
                          isDeterioration ? 'text-rose-300' :
                          isImproved      ? 'text-emerald-300' : 'text-main'
                        }`}>
                          {renderValue(item.after as unknown as number, item.unit)}
                        </td>
                        <td className={`verif-td verif-td-delta font-mono ${
                          isDeterioration ? 'text-rose-400' :
                          isImproved      ? 'text-emerald-400' : 'text-muted'
                        }`}>
                          {item.unit === 'state'
                            ? (item.delta === 0 ? '—' : item.delta > 0 ? '↑' : '↓')
                            : renderDelta(item.delta, item.unit)
                          }
                        </td>
                        <td className={`verif-td verif-td-delta font-mono ${
                          isDeterioration ? 'text-rose-400' :
                          isImproved      ? 'text-emerald-400' : 'text-muted'
                        }`}>
                          {item.unit === 'state' ? 'N/A' : renderPct(item.percent_change)}
                        </td>
                        <td className="verif-td verif-td-outcome">
                          {getMetricOutcomeBadge(item.status, item.lower_is_better)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {/* ── Visual Before vs. After Comparison Bars ── */}
          {activeVerification.metric_comparisons.some(c => c.unit !== 'state') && (
            <div className="verif-visual-card">
              <div className="verif-table-header">
                <h4 className="verif-table-title font-mono">
                  Visual Telemetry Shift (Stage A Baseline vs Stage B Stabilized)
                </h4>
                <div className="flex items-center gap-4 text-2xs font-mono text-muted">
                  <span className="inline-flex items-center gap-1.5">
                    <span className="w-2.5 h-2 rounded-sm bg-slate-500/70 inline-block" /> Before
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="w-2.5 h-2 rounded-sm bg-cyan inline-block" /> After (Improved/Unchanged)
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="w-2.5 h-2 rounded-sm bg-rose-400 inline-block" /> After (Deteriorated)
                  </span>
                </div>
              </div>
              <div className="verif-visual-grid">
                {activeVerification.metric_comparisons
                  .filter(c => c.unit !== 'state' && typeof c.before === 'number' && typeof c.after === 'number')
                  .map((item, idx) => {
                    const beforeNum = Number(item.before);
                    const afterNum = Number(item.after);
                    const scaleMax = item.unit === '%' ? 100 : Math.max(beforeNum, afterNum, 1);
                    const beforePct = Math.min(Math.max((beforeNum / scaleMax) * 100, 0), 100);
                    const afterPct = Math.min(Math.max((afterNum / scaleMax) * 100, 0), 100);
                    const afterBarColor =
                      item.status === 'deteriorated'
                        ? 'bg-rose-400'
                        : item.status === 'improved'
                        ? 'bg-emerald-400'
                        : 'bg-cyan';

                    return (
                      <div key={idx} className="verif-visual-item">
                        <div className="flex items-center justify-between text-xs font-mono mb-1.5">
                          <span className="text-main font-medium truncate pr-2">{item.metric}</span>
                          <span className="text-2xs text-muted flex-shrink-0">
                            {renderValue(beforeNum, item.unit)} →{' '}
                            <strong className={
                              item.status === 'deteriorated' ? 'text-rose-300' :
                              item.status === 'improved' ? 'text-emerald-300' : 'text-main'
                            }>
                              {renderValue(afterNum, item.unit)}
                            </strong>
                          </span>
                        </div>
                        <div className="space-y-1">
                          <div className="verif-bar-track">
                            <div
                              className="verif-bar-fill bg-slate-500/70"
                              style={{ width: `${beforePct}%` }}
                              title={`Before: ${renderValue(beforeNum, item.unit)}`}
                            />
                          </div>
                          <div className="verif-bar-track">
                            <div
                              className={`verif-bar-fill ${afterBarColor}`}
                              style={{ width: `${afterPct}%` }}
                              title={`After: ${renderValue(afterNum, item.unit)}`}
                            />
                          </div>
                        </div>
                      </div>
                    );
                  })}
              </div>
            </div>
          )}

        </div>
      ) : (
        <div className="verif-empty-state">
          <HelpCircle size={30} className="text-muted opacity-50" />
          <h4 className="text-sm font-semibold text-main">No Verification Record Yet</h4>
          <p className="text-xs text-muted max-w-sm text-center font-sans">
            Before-and-after system telemetry is captured automatically when remediation
            actions are executed. You can also trigger an on-demand verification at any time.
          </p>
          <button
            className="btn btn-outline btn-sm font-mono inline-flex items-center gap-1.5"
            onClick={handleRunVerification}
            disabled={isVerifying}
          >
            <RefreshCw size={14} className={isVerifying ? 'spin-icon' : ''} />
            <span>{isVerifying ? 'Capturing Telemetry...' : 'Capture Baseline & Verify Now'}</span>
          </button>
        </div>
      )}
    </div>
  );
};
