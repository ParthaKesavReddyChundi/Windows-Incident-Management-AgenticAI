import React, { useState, useEffect, useCallback } from 'react';
import {
  Brain,
  Cpu,
  Layers,
  Sparkles,
  Zap,
  BarChart3,
  ShieldAlert,
  Award,
  RefreshCw,
  Table as TableIcon,
  Lightbulb,
  CheckCircle2,
  HardDrive,
  Activity,
  ArrowUpDown,
  ArrowUp,
  ArrowDown,
} from 'lucide-react';
import type { BenchmarkReport, ModelBenchmarkResult, BenchmarkStatus } from '../types';
import { getBenchmarkResults, runBenchmarkSuite, getBenchmarkStatus } from '../services/api';
import type { WebSocketMessage } from '../hooks/useWebSocket';
import { formatIST } from '../utils/timezone';
import { BenchmarkCharts } from './BenchmarkCharts';

interface ModelBenchmarkingDashboardProps {
  lastEvent?: WebSocketMessage | null;
}

export const ModelBenchmarkingDashboard: React.FC<ModelBenchmarkingDashboardProps> = ({ lastEvent }) => {
  const [selectedDataset, setSelectedDataset] = useState<'windows10' | 'windows7'>('windows10');
  const [report, setReport] = useState<BenchmarkReport | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [benchmarkStatus, setBenchmarkStatus] = useState<BenchmarkStatus | null>(null);
  const [sortField, setSortField] = useState<keyof ModelBenchmarkResult>('f1_score');
  const [sortAsc, setSortAsc] = useState(false);

  // Load benchmark report for the selected dataset
  const fetchReport = useCallback(async (dataset: 'windows10' | 'windows7') => {
    try {
      setIsLoading(true);
      setError(null);
      const data = await getBenchmarkResults(dataset);
      setReport(data);
    } catch (err) {
      console.error('Failed to load benchmark results:', err);
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setIsLoading(false);
    }
  }, []);

  // Poll or check running status
  const checkStatus = useCallback(async () => {
    try {
      const status = await getBenchmarkStatus();
      setBenchmarkStatus(status);
      if (status.is_running) {
        // If still running, poll again in 3 seconds
        setTimeout(checkStatus, 3000);
      }
    } catch (err) {
      console.error('Failed to check benchmark status:', err);
    }
  }, []);

  useEffect(() => {
    fetchReport(selectedDataset);
    checkStatus();
  }, [selectedDataset, fetchReport, checkStatus]);

  // Handle WebSocket broadcast events
  useEffect(() => {
    if (!lastEvent) return;
    if (lastEvent.type === 'benchmark_progress') {
      setBenchmarkStatus((lastEvent.data as unknown) as BenchmarkStatus);
    } else if (lastEvent.type === 'benchmark_completed') {
      fetchReport(selectedDataset);
      checkStatus();
    }
  }, [lastEvent, selectedDataset, fetchReport, checkStatus]);

  const handleRunBenchmark = async () => {
    try {
      await runBenchmarkSuite(selectedDataset);
      checkStatus();
    } catch (err) {
      console.error('Failed to start benchmark run:', err);
      alert(`Could not start benchmark: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const models = report?.models || [];

  // Sort models for table
  const sortedModels = [...models].sort((a, b) => {
    const valA = (a[sortField] as number) ?? 0;
    const valB = (b[sortField] as number) ?? 0;
    return sortAsc ? valA - valB : valB - valA;
  });

  const handleSort = (field: keyof ModelBenchmarkResult) => {
    if (sortField === field) {
      setSortAsc(!sortAsc);
    } else {
      setSortField(field);
      setSortAsc(false);
    }
  };

  const SortIcon = ({ field }: { field: keyof ModelBenchmarkResult }) => {
    if (sortField !== field) return <ArrowUpDown size={10} className="opacity-40" />;
    return sortAsc
      ? <ArrowUp size={10} className="text-cyan" />
      : <ArrowDown size={10} className="text-cyan" />;
  };

  return (
    <div className="tab-pane benchmark-dashboard-container">
      {/* Top Banner & Control Bar */}
      <div className="bm-header-card">
        <div className="bm-header-top">
          <div className="bm-header-brand">
            <div className="bm-header-icon-box">
              <Brain size={22} className="text-purple-400" />
            </div>
            <div>
              <h2 className="bm-header-title">
                Six-Model Anomaly Detection Comparison Study
              </h2>
              <p className="bm-header-subtitle">
                Comparative benchmarking of 3 Machine Learning and 3 Deep Learning architectures
                evaluated on authentic Windows Performance Monitor telemetry without data leakage.
              </p>
            </div>
          </div>

          <div className="bm-header-controls">
            {/* Segmented Dataset Selector */}
            <div className="bm-dataset-group" role="group" aria-label="Dataset Selection">
              <span className="bm-dataset-label">Dataset</span>
              <div className="bm-dataset-segmented">
                <button
                  type="button"
                  className={`bm-dataset-tab ${selectedDataset === 'windows10' ? 'active' : ''}`}
                  onClick={() => setSelectedDataset('windows10')}
                >
                  Windows 10 <span className="bm-dataset-feat">(44 Features)</span>
                </button>
                <button
                  type="button"
                  className={`bm-dataset-tab ${selectedDataset === 'windows7' ? 'active' : ''}`}
                  onClick={() => setSelectedDataset('windows7')}
                >
                  Windows 7 <span className="bm-dataset-feat">(37 Features)</span>
                </button>
              </div>
            </div>

            {/* Trigger Benchmark Execution */}
            <button
              type="button"
              className="btn btn-primary bm-run-btn"
              onClick={handleRunBenchmark}
              disabled={benchmarkStatus?.is_running}
            >
              <RefreshCw size={15} className={benchmarkStatus?.is_running ? 'spin-icon' : ''} />
              <span>
                {benchmarkStatus?.is_running ? `Running (${benchmarkStatus.progress}%)` : 'Run Benchmark Suite'}
              </span>
            </button>
          </div>
        </div>

        {/* Live Running Progress Indicator */}
        {benchmarkStatus?.is_running && (
          <div className="bm-progress-banner">
            <div className="bm-progress-header">
              <span>{benchmarkStatus.message}</span>
              <span>{benchmarkStatus.progress}%</span>
            </div>
            <div className="bm-hbar-track">
              <div
                className="bm-hbar-fill"
                style={{ width: `${benchmarkStatus.progress}%`, backgroundColor: '#a855f7' }}
              />
            </div>
          </div>
        )}
      </div>

      {isLoading && !report ? (
        <div className="section-card text-center py-12">
          <RefreshCw size={32} className="spin-icon mx-auto text-cyan mb-3" />
          <p className="text-sm text-secondary font-mono">Loading model benchmark results...</p>
        </div>
      ) : error && !report ? (
        <div className="section-card text-center py-12 border-rose-500/30 bg-rose-950/10">
          <ShieldAlert size={36} className="mx-auto text-rose-400 mb-3" />
          <h4 className="text-base font-semibold text-rose-300 mb-1">Benchmark Data Unavailable</h4>
          <p className="text-xs text-muted mb-4 max-w-md mx-auto">{error}</p>
          <button className="btn btn-primary font-mono" onClick={handleRunBenchmark}>
            Execute Benchmark Now
          </button>
        </div>
      ) : report ? (
        <>
          {/* SECTION A: Model Overview Cards (3 ML, 3 DL) */}
          <div>
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <Sparkles size={18} className="text-cyan" />
                <h3 className="text-sm font-semibold text-main uppercase font-mono tracking-wider">
                  Section A: Evaluated Model Lineup (3 ML vs 3 DL)
                </h3>
              </div>
              <span className="text-xs text-muted font-mono">
                Evaluated: {formatIST(report.evaluated_at)} | Test Samples: {report.test_samples.toLocaleString()}
              </span>
            </div>

            <div className="model-cards-grid">
              {models.map((m, idx) => {
                const isML = m.category === 'machine_learning';
                return (
                  <div
                    key={idx}
                    className={`benchmark-model-card ${isML ? 'ml-card' : 'dl-card'}`}
                  >
                    <div>
                      <div className="flex items-center justify-between gap-2 mb-2">
                        <h4 className="text-sm font-bold text-main">{m.model_name}</h4>
                        <span
                          className={`text-2xs font-mono uppercase px-2 py-0.5 rounded-full font-semibold ${
                            isML ? 'model-family-pill-ml' : 'model-family-pill-dl'
                          }`}
                        >
                          {isML ? 'Machine Learning' : 'Deep Learning'}
                        </span>
                      </div>
                      <p className="text-xs text-muted leading-relaxed mb-4 font-sans line-clamp-2">
                        {m.description}
                      </p>
                    </div>

                    <div className="pt-3 border-t border-border-subtle grid grid-cols-3 gap-2 text-center font-mono">
                      <div className="bg-subtle-bg p-2 rounded">
                        <div className="text-2xs text-muted uppercase">F1-Score</div>
                        <div className="text-xs font-bold text-main mt-0.5">
                          {(m.f1_score * 100).toFixed(1)}%
                        </div>
                      </div>
                      <div className="bg-subtle-bg p-2 rounded">
                        <div className="text-2xs text-muted uppercase">PR-AUC</div>
                        <div className="text-xs font-bold text-cyan mt-0.5">
                          {m.pr_auc.toFixed(4)}
                        </div>
                      </div>
                      <div className="bg-subtle-bg p-2 rounded">
                        <div className="text-2xs text-muted uppercase">Latency</div>
                        <div className="text-xs font-bold text-secondary mt-0.5">
                          {m.inference_latency_ms_per_1000.toFixed(1)}ms
                        </div>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* SECTION B: Visual Performance Comparison Charts */}
          <div className="section-card">
            <div className="bm-section-header">
              <div className="bm-section-title-group">
                <BarChart3 size={18} className="text-cyan" />
                <h3 className="bm-section-title">
                  Section B: Detection & Operational Metric Comparisons
                </h3>
              </div>
              <div className="bm-section-legend">
                <span className="bm-legend-item">
                  <span className="bm-legend-swatch" style={{ backgroundColor: '#38bdf8' }} /> Machine Learning
                </span>
                <span className="bm-legend-item">
                  <span className="bm-legend-swatch" style={{ backgroundColor: '#a855f7' }} /> Deep Learning
                </span>
              </div>
            </div>

            <BenchmarkCharts models={models} />
          </div>

          {/* SECTION C: Detailed Benchmark Table */}
          <div className="section-card">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <TableIcon size={18} className="text-cyan" />
                <h3 className="text-sm font-semibold text-main uppercase font-mono tracking-wider">
                  Section C: Standardized Evaluation Matrix
                </h3>
              </div>
              <span className="text-2xs text-muted font-mono">
                Click column headers to sort by metric
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="comparison-table w-full text-left text-xs font-mono">
                <thead>
                  <tr className="border-b border-border-color text-muted text-2xs uppercase">
                    <th className="py-3 px-3">Model</th>
                    <th className="py-3 px-2">Family</th>
                    <th className="py-3 px-2 text-right cursor-pointer hover:text-cyan" onClick={() => handleSort('f1_score')}>
                      <span className="inline-flex items-center gap-1">F1 <SortIcon field="f1_score" /></span>
                    </th>
                    <th className="py-3 px-2 text-right cursor-pointer hover:text-cyan" onClick={() => handleSort('precision')}>
                      <span className="inline-flex items-center gap-1">Precision <SortIcon field="precision" /></span>
                    </th>
                    <th className="py-3 px-2 text-right cursor-pointer hover:text-cyan" onClick={() => handleSort('recall')}>
                      <span className="inline-flex items-center gap-1">Recall <SortIcon field="recall" /></span>
                    </th>
                    <th className="py-3 px-2 text-right cursor-pointer hover:text-cyan" onClick={() => handleSort('roc_auc')}>
                      <span className="inline-flex items-center gap-1">ROC-AUC <SortIcon field="roc_auc" /></span>
                    </th>
                    <th className="py-3 px-2 text-right cursor-pointer hover:text-cyan" onClick={() => handleSort('pr_auc')}>
                      <span className="inline-flex items-center gap-1">PR-AUC <SortIcon field="pr_auc" /></span>
                    </th>
                    <th className="py-3 px-2 text-right cursor-pointer hover:text-cyan" onClick={() => handleSort('false_positive_rate')}>
                      <span className="inline-flex items-center gap-1 text-rose-300">FPR ↓ <SortIcon field="false_positive_rate" /></span>
                    </th>
                    <th className="py-3 px-2 text-right cursor-pointer hover:text-cyan" onClick={() => handleSort('inference_latency_ms_per_1000')}>
                      <span className="inline-flex items-center gap-1 text-amber-300">Latency ↓ <SortIcon field="inference_latency_ms_per_1000" /></span>
                    </th>
                    <th className="py-3 px-2 text-right cursor-pointer hover:text-cyan" onClick={() => handleSort('training_time_seconds')}>
                      <span className="inline-flex items-center gap-1">Train (s) <SortIcon field="training_time_seconds" /></span>
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border-color">
                  {sortedModels.map((m, i) => {
                    const isML = m.category === 'machine_learning';
                    const isBestF1 = m.f1_score === Math.max(...models.map((x) => x.f1_score));
                    const isLowestFpr = m.false_positive_rate === Math.min(...models.map((x) => x.false_positive_rate));

                    return (
                      <tr key={i} className="hover:bg-subtle-bg transition-colors">
                        <td className="py-3 px-3 text-main font-semibold flex items-center gap-1.5">
                          {isBestF1 && (
                            <span title="Best F1-Score">
                              <Award size={13} className="text-amber-400" />
                            </span>
                          )}
                          <span>{m.model_name}</span>
                        </td>
                        <td className="py-3 px-2">
                          <span
                            className={`text-2xs font-mono uppercase px-2 py-0.5 rounded font-medium ${
                              isML ? 'model-family-pill-ml' : 'model-family-pill-dl'
                            }`}
                          >
                            {isML ? 'ML' : 'DL'}
                          </span>
                        </td>
                        <td className="py-3 px-2 text-right text-main font-bold">
                          {(m.f1_score * 100).toFixed(2)}%
                        </td>
                        <td className="py-3 px-2 text-right text-secondary">
                          {(m.precision * 100).toFixed(2)}%
                        </td>
                        <td className="py-3 px-2 text-right text-secondary">
                          {(m.recall * 100).toFixed(2)}%
                        </td>
                        <td className="py-3 px-2 text-right text-cyan font-medium">
                          {m.roc_auc.toFixed(4)}
                        </td>
                        <td className="py-3 px-2 text-right text-purple-400 font-medium">
                          {m.pr_auc.toFixed(4)}
                        </td>
                        <td className="py-3 px-2 text-right">
                          <span className={isLowestFpr ? 'text-emerald-400 font-bold' : 'text-secondary'}>
                            {(m.false_positive_rate * 100).toFixed(2)}%
                          </span>
                        </td>
                        <td className="py-3 px-2 text-right text-amber-300">
                          {m.inference_latency_ms_per_1000.toFixed(2)} ms
                        </td>
                        <td className="py-3 px-2 text-right text-muted">
                          {m.training_time_seconds.toFixed(2)}s
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {/* SECTION D: Research Insights & Findings */}
          <div className="section-card">
            <div className="flex items-center gap-2 mb-3">
              <Lightbulb size={18} className="text-amber-400" />
              <h3 className="text-sm font-semibold text-main uppercase font-mono tracking-wider">
                Section D: Scientific Insights & Trade-Off Analysis
              </h3>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {report.insights?.scientific_findings?.map((finding, idx) => (
                <div key={idx} className="p-3.5 rounded bg-subtle-bg border border-border-subtle flex items-start gap-2.5">
                  <CheckCircle2 size={16} className="text-cyan flex-shrink-0 mt-0.5" />
                  <p className="text-xs text-secondary leading-relaxed font-sans">{finding}</p>
                </div>
              ))}
            </div>
          </div>

          {/* SECTION E: Production Recommendations */}
          <div className="section-card">
            <div className="flex items-center gap-2 mb-4">
              <Award size={18} className="text-amber-400" />
              <h3 className="text-sm font-semibold text-main uppercase font-mono tracking-wider">
                Section E: Evidence-Based Model Recommendations
              </h3>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 font-mono text-xs">
              {/* Best Overall */}
              <div className="rec-card rec-card-gold">
                <div className="flex items-center justify-between text-2xs text-amber-400 font-bold mb-1 uppercase tracking-wider">
                  <span>Best Overall Detection</span>
                  <Award size={13} />
                </div>
                <div className="text-sm font-bold text-main mb-1">
                  {report.insights?.recommendations?.best_overall?.model_name}
                </div>
                <p className="text-xs text-secondary font-sans leading-relaxed">
                  {report.insights?.recommendations?.best_overall?.reason}
                </p>
              </div>

              {/* Best ML */}
              <div className="rec-card rec-card-cyan">
                <div className="flex items-center justify-between text-2xs text-cyan font-bold mb-1 uppercase tracking-wider">
                  <span>Best Machine Learning</span>
                  <Cpu size={13} />
                </div>
                <div className="text-sm font-bold text-main mb-1">
                  {report.insights?.recommendations?.best_ml_model?.model_name}
                </div>
                <p className="text-xs text-secondary font-sans leading-relaxed">
                  {report.insights?.recommendations?.best_ml_model?.reason}
                </p>
              </div>

              {/* Best DL */}
              <div className="rec-card rec-card-purple">
                <div className="flex items-center justify-between text-2xs text-purple-400 font-bold mb-1 uppercase tracking-wider">
                  <span>Best Deep Learning</span>
                  <Layers size={13} />
                </div>
                <div className="text-sm font-bold text-main mb-1">
                  {report.insights?.recommendations?.best_dl_model?.model_name}
                </div>
                <p className="text-xs text-secondary font-sans leading-relaxed">
                  {report.insights?.recommendations?.best_dl_model?.reason}
                </p>
              </div>

              {/* Fastest Model */}
              <div className="rec-card rec-card-emerald">
                <div className="flex items-center justify-between text-2xs text-emerald-400 font-bold mb-1 uppercase tracking-wider">
                  <span>Lowest Latency</span>
                  <Zap size={13} />
                </div>
                <div className="text-sm font-bold text-main mb-1">
                  {report.insights?.recommendations?.fastest_model?.model_name}
                </div>
                <p className="text-xs text-secondary font-sans leading-relaxed">
                  {report.insights?.recommendations?.fastest_model?.reason}
                </p>
              </div>

              {/* Most Resource Efficient */}
              <div className="rec-card rec-card-cyan">
                <div className="flex items-center justify-between text-2xs text-cyan font-bold mb-1 uppercase tracking-wider">
                  <span>Most Resource-Efficient</span>
                  <HardDrive size={13} />
                </div>
                <div className="text-sm font-bold text-main mb-1">
                  {report.insights?.recommendations?.most_resource_efficient?.model_name}
                </div>
                <p className="text-xs text-secondary font-sans leading-relaxed">
                  {report.insights?.recommendations?.most_resource_efficient?.reason}
                </p>
              </div>

              {/* Best Real-Time Production */}
              <div className="rec-card rec-card-gold">
                <div className="flex items-center justify-between text-2xs text-amber-400 font-bold mb-1 uppercase tracking-wider">
                  <span>Recommended for Production</span>
                  <Activity size={13} />
                </div>
                <div className="text-sm font-bold text-main mb-1">
                  {report.insights?.recommendations?.best_production_realtime?.model_name}
                </div>
                <p className="text-xs text-secondary font-sans leading-relaxed">
                  {report.insights?.recommendations?.best_production_realtime?.reason}
                </p>
              </div>
            </div>
          </div>
        </>
      ) : null}
    </div>
  );
};
