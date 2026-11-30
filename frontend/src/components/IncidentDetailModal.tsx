import React, { useState, useEffect } from 'react';
import {
  X,
  AlertTriangle,
  Shield,
  Bot,
  Terminal,
  CheckCircle2,
  XCircle,
  Play,
  RotateCcw,
  Loader2,
  Copy,
  Check,
  Layers,
} from 'lucide-react';
import type { Incident, Severity, RiskLevel } from '../types';
import type { WebSocketMessage } from '../hooks/useWebSocket';
import { RemediationVerificationSection } from './RemediationVerificationSection';
import { RemediationReviewPanel } from './RemediationReviewPanel';
import { executeIncidentAction, getIncidentById } from '../services/api';
import { formatIST } from '../utils/timezone';

interface IncidentDetailModalProps {
  incident: Incident | null;
  isOpen: boolean;
  onClose: () => void;
  onInvestigate: (id: string) => Promise<void>;
  onApproveAction: (actionId: string) => Promise<void>;
  onRejectAction: (actionId: string) => Promise<void>;
  onResolve: (id: string) => Promise<void>;
  lastEvent?: WebSocketMessage | null;
}

interface InvestigationStepInfo {
  id: string;
  title: string;
  agent: string;
  desc: string;
  icon: React.ReactNode;
}

const INVESTIGATION_STEPS: InvestigationStepInfo[] = [
  {
    id: 'rag',
    title: 'Context Retrieval',
    agent: 'RAG Knowledge Base',
    desc: 'Dense embeddings search over Windows runbooks & MITRE matrix',
    icon: <Layers size={16} />,
  },
  {
    id: 'diagnosis',
    title: 'Root Cause Diagnosis',
    agent: 'Diagnosis Agent',
    desc: 'Correlation of deviant metrics & affected subsystems',
    icon: <Bot size={16} />,
  },
  {
    id: 'security',
    title: 'Threat Assessment',
    agent: 'Security Agent',
    desc: 'MITRE ATT&CK technique mapping & cyber threat evaluation',
    icon: <Shield size={16} />,
  },
  {
    id: 'remediation',
    title: 'Remediation Planning',
    agent: 'Remediation Agent',
    desc: 'Allowlisted PowerShell runbook actions & rollback plans',
    icon: <Terminal size={16} />,
  },
];

export const IncidentDetailModal: React.FC<IncidentDetailModalProps> = ({
  incident,
  isOpen,
  onClose,
  onInvestigate,
  onApproveAction,
  onRejectAction,
  onResolve,
  lastEvent,
}) => {
  const [activeIncident, setActiveIncident] = useState<Incident | null>(incident);
  const [isInvestigating, setIsInvestigating] = useState(false);
  const [actionProcessingId, setActionProcessingId] = useState<string | null>(null);
  const [copiedActionId, setCopiedActionId] = useState<string | null>(null);

  useEffect(() => {
    setActiveIncident(incident);
  }, [incident]);

  const refreshModalIncident = async () => {
    const incId = activeIncident?.id || incident?.id;
    if (incId) {
      try {
        const fresh = await getIncidentById(incId);
        setActiveIncident(fresh);
      } catch (err) {
        console.error('Failed to reload incident:', err);
      }
    }
  };

  // Stepper state tracked via WebSocket
  const [currentStage, setCurrentStage] = useState<'rag' | 'diagnosis' | 'security' | 'remediation' | 'complete' | 'failed' | 'idle'>('idle');
  const [progressPct, setProgressPct] = useState<number>(0);
  const [liveMessage, setLiveMessage] = useState<string>('');
  const [liveAgent, setLiveAgent] = useState<string>('');

  const isUnderInvestigation = isInvestigating || incident?.status === 'investigating';

  // React to incoming WebSocket investigation events
  useEffect(() => {
    if (!lastEvent || !incident) return;
    if (lastEvent.type === 'investigation_update' && lastEvent.data?.incident_id === incident.id) {
      const data = lastEvent.data as {
        stage?: string;
        step?: string;
        progress?: number;
        message?: string;
        agent?: string;
      };

      if (data.progress !== undefined) {
        setProgressPct(data.progress);
      }
      if (data.message) {
        setLiveMessage(data.message);
      }
      if (data.agent) {
        setLiveAgent(data.agent);
      }

      const stage = data.stage || data.step || '';
      if (stage.includes('rag') || stage.includes('context')) {
        setCurrentStage('rag');
      } else if (stage.includes('diag')) {
        setCurrentStage('diagnosis');
      } else if (stage.includes('sec')) {
        setCurrentStage('security');
      } else if (stage.includes('rem')) {
        setCurrentStage('remediation');
      } else if (stage.includes('completed')) {
        setCurrentStage('complete');
        setIsInvestigating(false);
      } else if (stage.includes('failed')) {
        setCurrentStage('failed');
        setIsInvestigating(false);
      }
    }
  }, [lastEvent, incident]);

  if (!isOpen || !incident) return null;

  const handleInvestigate = async () => {
    try {
      setIsInvestigating(true);
      setCurrentStage('rag');
      setProgressPct(15);
      setLiveMessage('Dispatching multi-agent investigation workflow...');
      setLiveAgent('LangGraph Orchestrator');
      await onInvestigate(incident.id);
    } catch (err) {
      setCurrentStage('failed');
      setLiveMessage(err instanceof Error ? err.message : 'Investigation failed');
    } finally {
      setIsInvestigating(false);
    }
  };

  const handleAction = async (actionId: string, approve: boolean, reason?: string) => {
    try {
      setActionProcessingId(actionId);
      if (approve) {
        await onApproveAction(actionId);
      } else if (reason) {
        await executeIncidentAction(actionId, false, { reason });
      } else {
        await onRejectAction(actionId);
      }
      await refreshModalIncident();
    } finally {
      setActionProcessingId(null);
    }
  };

  const copyToClipboard = (text: string, actionId: string) => {
    navigator.clipboard.writeText(text);
    setCopiedActionId(actionId);
    setTimeout(() => setCopiedActionId(null), 2000);
  };

  const getPowerShellPreview = (act: {
    action_type: string;
    parameters?: Record<string, unknown>;
  }) => {
    const params = act.parameters || {};
    const pid = params.pid ?? params.process_id ?? '$TargetPID';
    const sName = params.service_name ?? params.name ?? '$ServiceName';
    const ip = params.ip ?? params.remote_ip ?? '$RemoteIP';

    switch (act.action_type) {
      case 'throttle_process':
        return `Get-Process -Id ${pid} | ForEach-Object { $_.PriorityClass = [System.Diagnostics.ProcessPriorityClass]::BelowNormal }`;
      case 'kill_process':
        return `Stop-Process -Id ${pid} -Force -ErrorAction Stop`;
      case 'restart_service':
        return `Restart-Service -Name "${sName}" -Force -ErrorAction Stop`;
      case 'flush_memory':
        return `[System.GC]::Collect(); [System.GC]::WaitForPendingFinalizers()`;
      case 'block_ip':
        return `New-NetFirewallRule -DisplayName "Incident-Block-${ip}" -Direction Inbound -Action Block -RemoteAddress "${ip}"`;
      case 'isolate_network':
        return `Get-NetIPInterface | Where-Object { $_.InterfaceAlias -notlike "*Loopback*" } | Set-NetIPInterface -ConnectionState Disconnected`;
      default:
        return `# Allowlisted Action Execution: ${act.action_type}\nInvoke-RemediationAction -Type "${act.action_type}" -Parameters '${JSON.stringify(params)}'`;
    }
  };

  const getSeverityBadgeClass = (sev: Severity) => {
    switch (sev) {
      case 'critical':
        return 'badge-critical';
      case 'high':
        return 'badge-high';
      case 'medium':
        return 'badge-medium';
      case 'low':
        return 'badge-low';
      default:
        return 'badge-neutral';
    }
  };

  const getRiskBadgeClass = (risk: RiskLevel) => {
    switch (risk) {
      case 'high':
        return 'badge-critical';
      case 'medium':
        return 'badge-medium';
      case 'low':
        return 'badge-low';
      case 'read_only':
        return 'badge-info';
      default:
        return 'badge-neutral';
    }
  };

  // Determine stage visual state in stepper
  const getStepStatus = (stepId: string) => {
    const order = ['rag', 'diagnosis', 'security', 'remediation', 'complete'];
    const currentIdx = order.indexOf(currentStage);
    const stepIdx = order.indexOf(stepId);

    if (currentStage === 'complete') return 'completed';
    if (currentStage === 'failed') return stepIdx === currentIdx ? 'failed' : 'pending';
    if (stepIdx < currentIdx) return 'completed';
    if (stepIdx === currentIdx) return 'active';
    return 'pending';
  };

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal-container" onClick={(e) => e.stopPropagation()}>
        {/* Header */}
        <div className="modal-header">
          <div className="modal-header-info">
            <div className="modal-title-row">
              <span className={`badge ${getSeverityBadgeClass(incident.severity)}`}>
                {incident.severity.toUpperCase()}
              </span>
              <span className={`badge badge-status-${incident.status}`}>
                {incident.status.replace('_', ' ').toUpperCase()}
              </span>
              <span className="modal-id">ID: {incident.id.slice(0, 8)}</span>
            </div>
            <h2 className="modal-title">{incident.title}</h2>
          </div>
          <button className="btn-icon modal-close-btn" onClick={onClose} title="Close">
            <X size={18} />
          </button>
        </div>

        {/* Content Body */}
        <div className="modal-body">
          {/* Quick Stats Grid */}
          <div className="modal-meta-grid">
            <div className="meta-item">
              <span className="meta-label">Source</span>
              <span className="meta-value">{incident.source}</span>
            </div>
            <div className="meta-item">
              <span className="meta-label">Anomaly Reconstruction Loss</span>
              <span className="meta-value text-red font-mono font-bold">
                {incident.anomaly_score.toFixed(4)}
              </span>
            </div>
            <div className="meta-item">
              <span className="meta-label">Detected Timestamp</span>
              <span className="meta-value font-mono">
                {formatIST(incident.detected_at)}
              </span>
            </div>
            <div className="meta-item">
              <span className="meta-label">AI Diagnosis Confidence</span>
              <span className="meta-value font-mono">
                {incident.confidence ? `${(incident.confidence * 100).toFixed(0)}%` : 'Pending'}
              </span>
            </div>
          </div>

          {/* Incident Description */}
          {incident.description && (
            <div className="modal-section">
              <h3 className="section-title">Description & Telemetry Evidence</h3>
              <p className="section-description">{incident.description}</p>
            </div>
          )}

          {/* Live Multi-Agent Investigation Stepper */}
          {isUnderInvestigation && (
            <div className="investigation-stepper-panel">
              <div className="stepper-header">
                <div className="stepper-header-left">
                  <div className="stepper-pulse" />
                  <span className="stepper-title">Autonomous Multi-Agent Investigation in Progress</span>
                </div>
                <div className="stepper-progress-pill font-mono">
                  {progressPct}% Complete
                </div>
              </div>

              {/* Progress Bar */}
              <div className="stepper-progress-track">
                <div
                  className="stepper-progress-fill"
                  style={{ width: `${Math.max(progressPct, 5)}%` }}
                />
              </div>

              {/* Active Step Ticker */}
              {liveMessage && (
                <div className="stepper-live-ticker">
                  <span className="stepper-ticker-agent font-mono">{liveAgent || 'Agent Orchestrator'}:</span>
                  <span className="stepper-ticker-msg">{liveMessage}</span>
                </div>
              )}

              {/* Step Flow Grid */}
              <div className="stepper-stages-grid">
                {INVESTIGATION_STEPS.map((step) => {
                  const status = getStepStatus(step.id);
                  return (
                    <div key={step.id} className={`stepper-stage-card status-${status}`}>
                      <div className="stage-top">
                        <div className="stage-icon-wrap">
                          {status === 'completed' && <CheckCircle2 size={16} className="text-green" />}
                          {status === 'active' && <Loader2 size={16} className="spin-icon text-cyan" />}
                          {status === 'pending' && <span className="stage-num font-mono">{step.icon}</span>}
                          {status === 'failed' && <XCircle size={16} className="text-red" />}
                        </div>
                        <span className="stage-agent font-mono">{step.agent}</span>
                      </div>
                      <div className="stage-title">{step.title}</div>
                      <div className="stage-desc">{step.desc}</div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* Multi-Agent Diagnosis Report */}
          {incident.diagnosis ? (
            <div className="modal-section agent-card">
              <div className="agent-card-header">
                <div className="agent-header-left">
                  <Bot className="agent-icon icon-cyan" size={18} />
                  <span className="agent-title">Diagnosis Agent (Root-Cause Analysis)</span>
                </div>
                <span className="badge badge-info font-mono">
                  {Math.round(incident.diagnosis.confidence * 100)}% Confidence
                </span>
              </div>
              <div className="agent-card-body">
                <div className="mb-3">
                  <span className="field-label">Probable Root Cause</span>
                  <p className="root-cause-highlight">{incident.diagnosis.probable_root_cause}</p>
                </div>
                <div className="mb-3">
                  <span className="field-label">Technical Analysis</span>
                  <p className="analysis-text">{incident.diagnosis.technical_analysis}</p>
                </div>
                {incident.diagnosis.affected_subsystems?.length > 0 && (
                  <div className="mb-3">
                    <span className="field-label">Affected Subsystems</span>
                    <div className="tag-list">
                      {incident.diagnosis.affected_subsystems.map((sub, idx) => (
                        <span key={idx} className="tag-subsystem font-mono">
                          {sub}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
                {incident.diagnosis.supporting_evidence?.length > 0 && (
                  <div>
                    <span className="field-label">Correlated Supporting Evidence</span>
                    <ul className="evidence-list font-mono text-xs">
                      {incident.diagnosis.supporting_evidence.map((ev, idx) => (
                        <li key={idx}>{ev}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            </div>
          ) : (
            !isUnderInvestigation && (
              <div className="agent-pending-banner">
                <div className="pending-text">
                  <Bot size={22} className="text-muted" />
                  <div>
                    <div className="font-semibold text-main">No AI Investigation Report Generated Yet</div>
                    <div className="text-xs text-muted">
                      Dispatch Diagnosis, Security, and Remediation agents powered by local Ollama & LangGraph.
                    </div>
                  </div>
                </div>
                <button
                  className="btn btn-primary"
                  onClick={handleInvestigate}
                  disabled={isInvestigating}
                >
                  <Play size={16} />
                  <span>Run Autonomous AI Investigation</span>
                </button>
              </div>
            )
          )}

          {/* Security Assessment & MITRE ATT&CK */}
          {incident.security_assessment && (
            <div className="modal-section agent-card">
              <div className="agent-card-header">
                <div className="agent-header-left">
                  <Shield className="agent-icon icon-amber" size={18} />
                  <span className="agent-title">Security Agent (MITRE ATT&CK & Cyber Threat Assessment)</span>
                </div>
                <div className="agent-header-badges">
                  <span className={`badge ${incident.security_assessment.is_confirmed_threat ? 'badge-critical' : 'badge-neutral'} font-mono`}>
                    {incident.security_assessment.threat_classification.toUpperCase()}
                  </span>
                  <span className={`badge ${getRiskBadgeClass(incident.security_assessment.risk_level as RiskLevel)} font-mono`}>
                    RISK: {incident.security_assessment.risk_level.toUpperCase()}
                  </span>
                </div>
              </div>
              <div className="agent-card-body">
                <p className="analysis-text mb-3">{incident.security_assessment.summary}</p>
                {incident.security_assessment.mitre_techniques?.length > 0 && (
                  <div className="mb-3">
                    <span className="field-label">Mapped MITRE ATT&CK Enterprise Techniques</span>
                    <div className="tag-list">
                      {incident.security_assessment.mitre_techniques.map((tech, idx) => (
                        <span key={idx} className="badge badge-mitre font-mono">
                          {tech}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
                {incident.security_assessment.containment_required && (
                  <div className="alert-warning-box">
                    <AlertTriangle size={16} />
                    <span>Host containment recommended: Active security threat requires isolating network interfaces.</span>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Remediation Actions & Human Approval Gate */}
          <div className="modal-section">
            <div className="section-header-row">
              <h3 className="section-title">
                <Terminal size={18} className="mr-2 inline text-cyan" />
                Proposed Remediation Actions & Execution Runbooks
              </h3>
              <div className="allowlist-tag font-mono">
                <Shield size={12} className="inline mr-1 text-green" />
                ALLOWLIST VERIFIED
              </div>
            </div>

            {incident.actions && incident.actions.length > 0 ? (
              <div className="actions-list">
                {incident.actions.map((act) => {
                  const psCommand = getPowerShellPreview(act);
                  const isCopied = copiedActionId === act.id;

                  return (
                    <div key={act.id} className="action-card">
                      <div className="action-card-header">
                        <div className="action-title-group">
                          <span className="action-type-tag font-mono">{act.action_type.toUpperCase()}</span>
                          <span className={`badge ${getRiskBadgeClass(act.risk_level)} font-mono`}>
                            {act.risk_level.toUpperCase()}
                          </span>
                          <span className={`badge badge-status-${act.status} font-mono`}>
                            {act.status.toUpperCase()}
                          </span>
                        </div>
                        <span className="text-xs text-muted font-mono">
                          Proposed by: {act.proposed_by}
                        </span>
                      </div>

                      <p className="action-description">{act.description}</p>

                      {/* PowerShell Command Terminal Preview */}
                      <div className="terminal-box">
                        <div className="terminal-topbar">
                          <div className="terminal-dots">
                            <span className="dot dot-red" />
                            <span className="dot dot-yellow" />
                            <span className="dot dot-green" />
                          </div>
                          <span className="terminal-title font-mono">PowerShell Runbook Command</span>
                          <button
                            className="btn-copy font-mono"
                            onClick={() => copyToClipboard(psCommand, act.id)}
                            title="Copy PowerShell Command"
                          >
                            {isCopied ? (
                              <>
                                <Check size={12} className="text-green" />
                                <span>Copied</span>
                              </>
                            ) : (
                              <>
                                <Copy size={12} />
                                <span>Copy</span>
                              </>
                            )}
                          </button>
                        </div>
                        <pre className="terminal-code font-mono">
                          <code>{psCommand}</code>
                        </pre>
                      </div>

                      {/* Rollback Plan */}
                      {act.rollback_plan && (
                        <div className="rollback-box">
                          <RotateCcw size={14} className="text-muted inline mr-1 flex-shrink-0" />
                          <div>
                            <span className="font-semibold text-secondary">Rollback Procedure: </span>
                            <span className="font-mono text-xs text-muted">{act.rollback_plan}</span>
                          </div>
                        </div>
                      )}

                      {/* Intelligent Remediation Review Panel & Controls */}
                      <RemediationReviewPanel
                        incident={activeIncident || incident}
                        action={act}
                        isProcessing={actionProcessingId === act.id}
                        onApprove={(id) => handleAction(id, true)}
                        onReject={(id, reason) => handleAction(id, false, reason)}
                        onRequestInvestigation={handleInvestigate}
                        isInvestigating={isInvestigating}
                      />

                      {act.status === 'executed' && (
                        <div className="action-executed-pill">
                          <CheckCircle2 size={16} className="text-green" />
                          <span className="font-mono text-xs">
                            Action executed — see post-execution verification &amp; live telemetry below
                          </span>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            ) : (
              <div className="empty-text-box">
                {incident.recommended_actions?.length ? (
                  <ul className="evidence-list font-mono text-xs">
                    {incident.recommended_actions.map((rec, i) => (
                      <li key={i}>{rec}</li>
                    ))}
                  </ul>
                ) : (
                  <span>No remediation actions proposed yet. Trigger autonomous AI investigation above.</span>
                )}
              </div>
            )}
          </div>

          {/* Live Telemetry Remediation Verification */}
          {activeIncident && (
            <RemediationVerificationSection
              incidentId={activeIncident.id}
              verifications={activeIncident.verifications || []}
              onVerificationUpdated={refreshModalIncident}
              activeActionId={activeIncident.actions?.find((a) => a.status === 'executed')?.id}
            />
          )}

          {/* Remediation & State Audit History */}
          {activeIncident?.audit_logs && activeIncident.audit_logs.length > 0 && (
            <details className="modal-section rev-audit-details">
              <summary className="rev-audit-summary font-mono">
                <span>Audit History ({activeIncident.audit_logs.length} recorded events)</span>
                <span className="text-muted text-xs">Click to expand</span>
              </summary>
              <div className="rev-audit-list">
                {activeIncident.audit_logs.map((log) => (
                  <div key={log.id} className="rev-audit-row font-mono">
                    <span className="rev-audit-time">{formatIST(log.timestamp)}</span>
                    <span className="rev-audit-actor">{log.actor}</span>
                    <span className="rev-audit-action">{log.action}</span>
                  </div>
                ))}
              </div>
            </details>
          )}
        </div>

        {/* Modal Footer */}
        <div className="modal-footer">
          <div className="modal-footer-left">
            {incident.status !== 'resolved' && (
              <button
                className="btn btn-outline"
                onClick={() => onResolve(incident.id)}
              >
                <CheckCircle2 size={16} />
                <span>Mark Incident as Resolved</span>
              </button>
            )}
          </div>
          <button className="btn btn-secondary" onClick={onClose}>
            Close
          </button>
        </div>
      </div>
    </div>
  );
};
