import React, { useState } from 'react';
import { Award, Activity, Zap, ShieldAlert, Clock, Cpu } from 'lucide-react';
import type { ModelBenchmarkResult } from '../types';

interface BenchmarkChartsProps {
  models: ModelBenchmarkResult[];
}

const SHORT_NAME_MAP: Record<string, string> = {
  'Isolation Forest': 'IsoForest',
  'Local Outlier Factor': 'LOF',
  'One-Class SVM': 'OC-SVM',
  'Deep Autoencoder': 'Deep AE',
  'Variational Autoencoder': 'VAE',
  'Denoising Autoencoder': 'Denoising AE',
};

function shortModelName(name: string): string {
  return SHORT_NAME_MAP[name] ?? (name.length > 14 ? `${name.slice(0, 12)}…` : name);
}

function isValidNum(val: unknown): val is number {
  return typeof val === 'number' && Number.isFinite(val);
}

interface HorizontalBarRow {
  model: ModelBenchmarkResult;
  value: number | null;
  displayValue: string;
  barPct: number;
  barColor: string;
  badge?: string;
}

const HorizontalBarCard: React.FC<{
  title: string;
  subtitle: string;
  icon: React.ReactNode;
  rows: HorizontalBarRow[];
  scaleLabels: string[];
  legend?: React.ReactNode;
}> = ({ title, subtitle, icon, rows, scaleLabels, legend }) => {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);

  return (
    <div className="bm-chart-card">
      <div className="bm-chart-header">
        <div>
          <h4 className="bm-chart-title">{title}</h4>
          <p className="bm-chart-subtitle">{subtitle}</p>
        </div>
        <div className="bm-chart-icon">{icon}</div>
      </div>

      <div className="bm-hbar-list">
        {rows.map((row, idx) => {
          const isML = row.model.category === 'machine_learning';
          const isHovered = hoveredIdx === idx;
          return (
            <div
              key={row.model.model_name}
              className={`bm-hbar-item ${isHovered ? 'is-hovered' : ''}`}
              onMouseEnter={() => setHoveredIdx(idx)}
              onMouseLeave={() => setHoveredIdx(null)}
            >
              <div className="bm-hbar-label-row">
                <span className="bm-hbar-name">
                  <span
                    className="bm-family-dot"
                    style={{ backgroundColor: isML ? '#38bdf8' : '#a855f7' }}
                    title={isML ? 'Machine Learning' : 'Deep Learning'}
                  />
                  <span>{row.model.model_name}</span>
                  {row.badge && <span className="bm-best-badge">{row.badge}</span>}
                </span>
                <span className="bm-hbar-val">{row.displayValue}</span>
              </div>
              <div className="bm-hbar-track">
                {row.value !== null ? (
                  <div
                    className="bm-hbar-fill"
                    style={{
                      width: `${Math.min(Math.max(row.barPct, 0), 100)}%`,
                      backgroundColor: row.barColor,
                    }}
                  />
                ) : (
                  <span className="bm-na-track-label">N/A</span>
                )}
              </div>
            </div>
          );
        })}
      </div>

      <div className="bm-chart-footer">
        <div className="bm-scale-row">
          {scaleLabels.map((lbl, i) => (
            <span key={i}>{lbl}</span>
          ))}
        </div>
        {legend && <div className="bm-chart-legend">{legend}</div>}
      </div>
    </div>
  );
};

interface GroupedBarSeries {
  label: string;
  color: string;
  getValue: (m: ModelBenchmarkResult) => number | null;
  formatValue: (v: number) => string;
}

const VerticalGroupedBarCard: React.FC<{
  title: string;
  subtitle: string;
  icon: React.ReactNode;
  models: ModelBenchmarkResult[];
  series: [GroupedBarSeries, GroupedBarSeries];
  yMax: number;
  yTicks: { value: number; label: string }[];
}> = ({ title, subtitle, icon, models, series, yMax, yTicks }) => {
  const [hoveredModelIdx, setHoveredModelIdx] = useState<number | null>(null);

  const svgWidth = 540;
  const svgHeight = 230;
  const padLeft = 42;
  const padRight = 16;
  const padTop = 16;
  const padBottom = 42;
  const plotW = svgWidth - padLeft - padRight;
  const plotH = svgHeight - padTop - padBottom;

  const groupCount = Math.max(models.length, 1);
  const groupW = plotW / groupCount;
  const barW = Math.min(18, (groupW - 18) / 2);
  const barGap = 4;

  const [s1, s2] = series;

  return (
    <div className="bm-chart-card">
      <div className="bm-chart-header">
        <div>
          <h4 className="bm-chart-title">{title}</h4>
          <p className="bm-chart-subtitle">{subtitle}</p>
        </div>
        <div className="bm-chart-icon">{icon}</div>
      </div>

      <div className="bm-svg-wrap">
        <svg
          viewBox={`0 0 ${svgWidth} ${svgHeight}`}
          className="bm-svg-chart"
          role="img"
          aria-label={title}
        >
          {/* Horizontal gridlines & Y ticks */}
          {yTicks.map((tick) => {
            const y = padTop + plotH - (tick.value / yMax) * plotH;
            return (
              <g key={tick.label}>
                <line
                  x1={padLeft}
                  y1={y}
                  x2={svgWidth - padRight}
                  y2={y}
                  stroke="rgba(148, 163, 184, 0.14)"
                  strokeDasharray="3 3"
                />
                <text
                  x={padLeft - 8}
                  y={y + 4}
                  textAnchor="end"
                  fill="#64748b"
                  fontSize="10"
                  fontFamily="var(--font-mono)"
                >
                  {tick.label}
                </text>
              </g>
            );
          })}

          {/* Baseline */}
          <line
            x1={padLeft}
            y1={padTop + plotH}
            x2={svgWidth - padRight}
            y2={padTop + plotH}
            stroke="rgba(148, 163, 184, 0.3)"
          />

          {/* Grouped bars */}
          {models.map((m, idx) => {
            const cx = padLeft + idx * groupW + groupW / 2;
            const v1 = s1.getValue(m);
            const v2 = s2.getValue(m);

            const h1 = v1 !== null ? Math.max((Math.min(v1, yMax) / yMax) * plotH, 2) : 0;
            const h2 = v2 !== null ? Math.max((Math.min(v2, yMax) / yMax) * plotH, 2) : 0;

            const x1 = cx - barW - barGap / 2;
            const x2 = cx + barGap / 2;
            const isHovered = hoveredModelIdx === idx;

            return (
              <g
                key={m.model_name}
                onMouseEnter={() => setHoveredModelIdx(idx)}
                onMouseLeave={() => setHoveredModelIdx(null)}
                style={{ cursor: 'pointer' }}
              >
                {/* Hover highlight column */}
                <rect
                  x={padLeft + idx * groupW + 4}
                  y={padTop}
                  width={groupW - 8}
                  height={plotH}
                  rx={6}
                  fill={isHovered ? 'rgba(56, 189, 248, 0.06)' : 'transparent'}
                />

                {/* Series 1 bar */}
                {v1 !== null && (
                  <rect
                    x={x1}
                    y={padTop + plotH - h1}
                    width={barW}
                    height={h1}
                    rx={4}
                    fill={s1.color}
                    opacity={hoveredModelIdx === null || isHovered ? 0.95 : 0.45}
                  />
                )}

                {/* Series 2 bar */}
                {v2 !== null && (
                  <rect
                    x={x2}
                    y={padTop + plotH - h2}
                    width={barW}
                    height={h2}
                    rx={4}
                    fill={s2.color}
                    opacity={hoveredModelIdx === null || isHovered ? 0.95 : 0.45}
                  />
                )}

                {/* X-axis label */}
                <text
                  x={cx}
                  y={padTop + plotH + 16}
                  textAnchor="middle"
                  fill={isHovered ? '#f8fafc' : '#94a3b8'}
                  fontSize="10"
                  fontWeight={isHovered ? 700 : 500}
                  fontFamily="var(--font-mono)"
                >
                  {shortModelName(m.model_name)}
                </text>

                {/* ML/DL indicator dot under X label */}
                <circle
                  cx={cx}
                  cy={padTop + plotH + 28}
                  r={3}
                  fill={m.category === 'machine_learning' ? '#38bdf8' : '#a855f7'}
                />
              </g>
            );
          })}
        </svg>

        {/* Interactive tooltip readout */}
        <div className="bm-hover-readout">
          {hoveredModelIdx !== null && models[hoveredModelIdx] ? (
            (() => {
              const m = models[hoveredModelIdx];
              const v1 = s1.getValue(m);
              const v2 = s2.getValue(m);
              return (
                <>
                  <span className="bm-readout-model">{m.model_name}:</span>
                  <span style={{ color: s1.color }}>
                    {s1.label}: <strong>{v1 !== null ? s1.formatValue(v1) : 'N/A'}</strong>
                  </span>
                  <span style={{ color: s2.color }}>
                    {s2.label}: <strong>{v2 !== null ? s2.formatValue(v2) : 'N/A'}</strong>
                  </span>
                </>
              );
            })()
          ) : (
            <span className="bm-readout-hint">Hover over any model column for exact values</span>
          )}
        </div>
      </div>

      <div className="bm-chart-footer">
        <div className="bm-chart-legend">
          <span className="bm-legend-item">
            <span className="bm-legend-swatch" style={{ backgroundColor: s1.color }} />
            {s1.label}
          </span>
          <span className="bm-legend-item">
            <span className="bm-legend-swatch" style={{ backgroundColor: s2.color }} />
            {s2.label}
          </span>
        </div>
        <span className="bm-legend-note">Dot: Cyan = ML · Purple = DL</span>
      </div>
    </div>
  );
};

export const BenchmarkCharts: React.FC<BenchmarkChartsProps> = ({ models }) => {
  // 1. F1-Score rows
  const validF1s = models.map((m) => m.f1_score).filter(isValidNum);
  const bestF1 = validF1s.length > 0 ? Math.max(...validF1s) : null;
  const f1Rows: HorizontalBarRow[] = models.map((m) => {
    const valid = isValidNum(m.f1_score);
    const pct = valid ? m.f1_score * 100 : 0;
    const isBest = valid && bestF1 !== null && m.f1_score === bestF1;
    return {
      model: m,
      value: valid ? pct : null,
      displayValue: valid ? `${pct.toFixed(2)}%` : 'N/A',
      barPct: pct,
      barColor: m.category === 'machine_learning' ? '#38bdf8' : '#a855f7',
      badge: isBest ? 'TOP F1' : undefined,
    };
  });

  // 2. False Positive Rate rows (lower is better)
  const validFprs = models.map((m) => m.false_positive_rate).filter(isValidNum);
  const minFpr = validFprs.length > 0 ? Math.min(...validFprs) : null;
  const maxFprPct = validFprs.length > 0 ? Math.max(...validFprs.map((x) => x * 100), 1) : 10;
  const fprRows: HorizontalBarRow[] = models.map((m) => {
    const valid = isValidNum(m.false_positive_rate);
    const pct = valid ? m.false_positive_rate * 100 : 0;
    const isLowest = valid && minFpr !== null && m.false_positive_rate === minFpr;
    const color = pct < 5.0 ? '#22c55e' : pct < 10.0 ? '#f59e0b' : '#ef4444';
    return {
      model: m,
      value: valid ? pct : null,
      displayValue: valid ? `${pct.toFixed(2)}%` : 'N/A',
      barPct: (pct / maxFprPct) * 100,
      barColor: color,
      badge: isLowest ? 'LOWEST' : undefined,
    };
  });

  // 3. Inference Latency rows (lower is better)
  const validLats = models.map((m) => m.inference_latency_ms_per_1000).filter(isValidNum);
  const minLat = validLats.length > 0 ? Math.min(...validLats) : null;
  const maxLat = validLats.length > 0 ? Math.max(...validLats, 1) : 50;
  const latRows: HorizontalBarRow[] = models.map((m) => {
    const valid = isValidNum(m.inference_latency_ms_per_1000);
    const lat = valid ? m.inference_latency_ms_per_1000 : 0;
    const isFastest = valid && minLat !== null && lat === minLat;
    const ratio = lat / maxLat;
    const color = isFastest ? '#22c55e' : ratio > 0.75 ? '#f59e0b' : '#38bdf8';
    return {
      model: m,
      value: valid ? lat : null,
      displayValue: valid ? `${lat.toFixed(2)} ms` : 'N/A',
      barPct: (lat / maxLat) * 100,
      barColor: color,
      badge: isFastest ? 'FASTEST' : undefined,
    };
  });

  // 4. Training Time rows (lower is better)
  const validTimes = models.map((m) => m.training_time_seconds).filter(isValidNum);
  const minTime = validTimes.length > 0 ? Math.min(...validTimes) : null;
  const maxTime = validTimes.length > 0 ? Math.max(...validTimes, 0.1) : 10;
  const trainRows: HorizontalBarRow[] = models.map((m) => {
    const valid = isValidNum(m.training_time_seconds);
    const t = valid ? m.training_time_seconds : 0;
    const isFastest = valid && minTime !== null && t === minTime;
    const ratio = t / maxTime;
    const color = isFastest ? '#22c55e' : ratio > 0.65 ? '#a855f7' : '#38bdf8';
    return {
      model: m,
      value: valid ? t : null,
      displayValue: valid ? `${t.toFixed(2)}s` : 'N/A',
      barPct: (t / maxTime) * 100,
      barColor: color,
      badge: isFastest ? 'FASTEST' : undefined,
    };
  });

  return (
    <div className="bm-charts-grid">
      {/* Row 1: F1-Score + Precision vs Recall */}
      <HorizontalBarCard
        title="F1-Score Comparison"
        subtitle="Harmonic mean of precision & recall · Higher is better · 6 models"
        icon={<Award size={16} color="#f59e0b" />}
        rows={f1Rows}
        scaleLabels={['0%', '25%', '50%', '75%', '100%']}
        legend={
          <>
            <span className="bm-legend-item">
              <span className="bm-legend-swatch" style={{ backgroundColor: '#38bdf8' }} /> ML
            </span>
            <span className="bm-legend-item">
              <span className="bm-legend-swatch" style={{ backgroundColor: '#a855f7' }} /> DL
            </span>
          </>
        }
      />

      <VerticalGroupedBarCard
        title="Precision vs Recall"
        subtitle="Grouped comparison across all 6 models · Higher is better"
        icon={<Activity size={16} color="#22c55e" />}
        models={models}
        yMax={100}
        yTicks={[
          { value: 0, label: '0%' },
          { value: 25, label: '25%' },
          { value: 50, label: '50%' },
          { value: 75, label: '75%' },
          { value: 100, label: '100%' },
        ]}
        series={[
          {
            label: 'Precision',
            color: '#38bdf8',
            getValue: (m) => (isValidNum(m.precision) ? m.precision * 100 : null),
            formatValue: (v) => `${v.toFixed(2)}%`,
          },
          {
            label: 'Recall',
            color: '#a855f7',
            getValue: (m) => (isValidNum(m.recall) ? m.recall * 100 : null),
            formatValue: (v) => `${v.toFixed(2)}%`,
          },
        ]}
      />

      {/* Row 2: ROC-AUC vs PR-AUC + False Positive Rate */}
      <VerticalGroupedBarCard
        title="ROC-AUC vs PR-AUC"
        subtitle="Discrimination & imbalanced anomaly sensitivity · Scale 0.00–1.00"
        icon={<Zap size={16} color="#38bdf8" />}
        models={models}
        yMax={1.0}
        yTicks={[
          { value: 0, label: '0.00' },
          { value: 0.25, label: '0.25' },
          { value: 0.5, label: '0.50' },
          { value: 0.75, label: '0.75' },
          { value: 1.0, label: '1.00' },
        ]}
        series={[
          {
            label: 'ROC-AUC',
            color: '#38bdf8',
            getValue: (m) => (isValidNum(m.roc_auc) ? m.roc_auc : null),
            formatValue: (v) => v.toFixed(4),
          },
          {
            label: 'PR-AUC',
            color: '#22c55e',
            getValue: (m) => (isValidNum(m.pr_auc) ? m.pr_auc : null),
            formatValue: (v) => v.toFixed(4),
          },
        ]}
      />

      <HorizontalBarCard
        title="False Positive Rate (Lower is Better ↓)"
        subtitle="False alarm rate on benign telemetry · Green < 5% target"
        icon={<ShieldAlert size={16} color="#ef4444" />}
        rows={fprRows}
        scaleLabels={['0%', `${(maxFprPct / 2).toFixed(1)}%`, `${maxFprPct.toFixed(1)}%`]}
        legend={
          <>
            <span className="bm-legend-item">
              <span className="bm-legend-swatch" style={{ backgroundColor: '#22c55e' }} /> &lt;5%
            </span>
            <span className="bm-legend-item">
              <span className="bm-legend-swatch" style={{ backgroundColor: '#f59e0b' }} /> ≥5%
            </span>
          </>
        }
      />

      {/* Row 3: Inference Latency + Training Time */}
      <HorizontalBarCard
        title="Inference Latency (Lower is Better ↓)"
        subtitle="Prediction time in milliseconds per 1,000 telemetry samples"
        icon={<Clock size={16} color="#f59e0b" />}
        rows={latRows}
        scaleLabels={['0 ms', `${(maxLat / 2).toFixed(1)} ms`, `${maxLat.toFixed(1)} ms`]}
      />

      <HorizontalBarCard
        title="Training Time (Lower is Better ↓)"
        subtitle="Model fit duration in seconds on training split"
        icon={<Cpu size={16} color="#a855f7" />}
        rows={trainRows}
        scaleLabels={['0s', `${(maxTime / 2).toFixed(1)}s`, `${maxTime.toFixed(1)}s`]}
      />
    </div>
  );
};
