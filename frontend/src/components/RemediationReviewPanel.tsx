import React, { useState } from 'react';
import {
  ChevronDown,
  ChevronUp,
  ShieldCheck,
  AlertTriangle,
  PlayCircle,
  CheckCircle2,
  XCircle,
  Search,
  RotateCcw,
  Loader2,
  Info,
  Eye,
} from 'lucide-react';
import type { Incident, IncidentAction } from '../types';
import { executeIncidentAction, type ActionExecutionResponse } from '../services/api';

interface RemediationReviewPanelProps {
  incident: Incident;
  action: IncidentAction;
  isProcessing: boolean;
  onApprove: (actionId: string) => Promise<void>;
  onReject: (actionId: string, reason?: string) => Promise<void>;
  onRequestInvestigation: () => Promise<void>;
  isInvestigating: boolean;
}

interface ActionKnowledge {
  expectedImpact: string;
  sideEffects: string[];
  prerequisites: string[];
  verificationCriteria: string;
  reversibility: 'Reversible' | 'Partially Reversible' | 'Not Reversible (Requires Manual Restart)';
  rollbackLimitations: string;
}

const AUTHORITATIVE_RISK: Record<string, 'low' | 'medium' | 'high'> = {
  throttle_process: 'low',
  flush_memory: 'low',
  restart_service: 'medium',
  kill_process: 'medium',
  block_ip: 'high',
  isolate_network: 'high',
};

function getTargetLabel(action: IncidentAction): string {
  const p = action.parameters || {};
  const parts: string[] = [];
  if (p.process_name) parts.push(`Process: ${String(p.process_name)}`);
  if (p.pid) parts.push(`PID: ${String(p.pid)}`);
  if (p.service_name) parts.push(`Service: ${String(p.service_name)}`);
  if (p.remote_ip) parts.push(`Remote IP: ${String(p.remote_ip)}`);
  return parts.length > 0 ? parts.join(' · ') : 'System-wide / Not specified';
}

function getActionKnowledge(action: IncidentAction): ActionKnowledge {
  const target = getTargetLabel(action);
  switch (action.action_type) {
    case 'throttle_process':
      return {
        expectedImpact: `Lowers scheduling priority of ${target} to BelowNormal so other system processes receive more CPU time. Expected to reduce contention, not guaranteed to resolve underlying bugs.`,
        sideEffects: [
          'Targeted application may respond more slowly or take longer to complete tasks.',
          'If the process is leaking resources or spawning child workers, CPU pressure may persist.',
        ],
        prerequisites: [
          'Confirm the PID still maps to the identified process executable.',
          'Verify the process is not a protected Windows system process.',
          'Confirm the process is actively contributing to abnormal CPU load.',
        ],
        verificationCriteria:
          'Post-execution check verifies process PriorityClass is BelowNormal (or process exited) and live telemetry monitors whether system CPU utilization improves.',
        reversibility: 'Reversible',
        rollbackLimitations:
          'Priority can be restored to Normal, though CPU time already delayed cannot be retroactively recovered.',
      };
    case 'kill_process':
      return {
        expectedImpact: `Terminates ${target} immediately and halts its current CPU, memory, and handle consumption. Does not automatically remove persistence mechanisms if the binary is respawned.`,
        sideEffects: [
          'Immediate termination causes unsaved in-memory data loss for the targeted application.',
          'Dependent child processes or services relying on this process may fail.',
          'If triggered by a scheduled task or service watchdog, the process may restart under a new PID.',
        ],
        prerequisites: [
          'Confirm that the PID still belongs to the identified executable.',
          'Confirm executable path and verify it is not a protected OS process.',
          'Ensure no critical user work or dependent service will be corrupted by forced termination.',
        ],
        verificationCriteria:
          'Post-execution check confirms the target PID no longer exists, checks whether the executable respawned, and evaluates live CPU/memory recovery.',
        reversibility: 'Not Reversible (Requires Manual Restart)',
        rollbackLimitations:
          'A terminated process and its unsaved runtime state cannot be restored by rollback; the application must be relaunched manually if needed.',
      };
    case 'restart_service':
      return {
        expectedImpact: `Restarts the Windows service (${target}) to clear transient hangs, deadlocks, or stale state. Expected to restore healthy Running status.`,
        sideEffects: [
          'Temporary service unavailability during stop/start transition.',
          'Dependent Windows services or applications may experience brief connection drops.',
        ],
        prerequisites: [
          'Confirm the Windows service exists and inspect its current state.',
          'Review dependent services that may be interrupted during restart.',
        ],
        verificationCriteria:
          'Post-execution check confirms the service reaches Running status and monitors for immediate re-failure.',
        reversibility: 'Partially Reversible',
        rollbackLimitations:
          'Service state is restarted cleanly, but in-flight requests or transient state prior to restart are lost.',
      };
    case 'flush_memory':
      return {
        expectedImpact:
          'Triggers .NET/system garbage collection and working-set trimming to reclaim standby memory. Provides temporary relief only; does not fix an active memory leak.',
        sideEffects: [
          'Brief CPU spike during garbage collection.',
          'Pages trimmed from working sets may be faulted back from disk if actively needed.',
        ],
        prerequisites: [
          'Confirm system memory pressure is elevated in live telemetry.',
          'Identify whether a specific leaking process requires throttling or termination.',
        ],
        verificationCriteria:
          'Measures available physical RAM and system memory utilization before and after execution.',
        reversibility: 'Reversible',
        rollbackLimitations:
          'No destructive state change occurs; applications automatically page needed memory back into working set.',
      };
    case 'block_ip':
      return {
        expectedImpact: `Creates inbound and outbound Windows Firewall block rules for ${target}. Blocks new/active traffic to that IP address.`,
        sideEffects: [
          'Legitimate traffic to/from that IP will also be dropped if misidentified.',
          'Does not terminate already-compromised local processes or alternate C2 IPs.',
        ],
        prerequisites: [
          'Verify the IP address is not a loopback, broadcast, or critical internal management host.',
          'Confirm threat evidence (Security Agent / active socket telemetry) supports blocking this IP.',
        ],
        verificationCriteria:
          'Verifies the Windows Firewall rule exists and is enabled, and monitors active connections to the target IP.',
        reversibility: 'Reversible',
        rollbackLimitations:
          'Firewall rule can be removed cleanly, though connections dropped while blocked must be retried by applications.',
      };
    case 'isolate_network':
      return {
        expectedImpact:
          'Disables all non-loopback network adapters to contain host-level network compromise. Severely restricts all external communication.',
        sideEffects: [
          'Complete loss of host network connectivity, including remote management, SMB shares, and API access.',
          'Active remote sessions and cloud/database connections will drop immediately.',
        ],
        prerequisites: [
          'Confirm confirmed/high-confidence security containment requirement.',
          'Ensure local console or out-of-band recovery access is available before isolating.',
        ],
        verificationCriteria:
          'Confirms all external network adapters are disabled while loopback remains intact.',
        reversibility: 'Reversible',
        rollbackLimitations:
          'Adapters can be re-enabled locally, but remote dashboard control is unavailable while the host is isolated.',
      };
    default:
      return {
        expectedImpact: 'Executes allowlisted remediation action against the specified target.',
        sideEffects: ['Potential operational impact depending on target state.'],
        prerequisites: ['Verify target identity and parameters before approval.'],
        verificationCriteria: 'Post-execution verification checks target state and live telemetry.',
        reversibility: 'Partially Reversible',
        rollbackLimitations: 'Review rollback plan carefully prior to execution.',
      };
  }
}

export const RemediationReviewPanel: React.FC<RemediationReviewPanelProps> = ({
  incident,
  action,
  isProcessing,
  onApprove,
  onReject,
  onRequestInvestigation,
  isInvestigating,
}) => {
  const [expanded, setExpanded] = useState(action.status === 'proposed');
  const [dryRunResult, setDryRunResult] = useState<ActionExecutionResponse | null>(null);
  const [isDryRunning, setIsDryRunning] = useState(false);
  const [dryRunError, setDryRunError] = useState<string | null>(null);
  const [showRejectBox, setShowRejectBox] = useState(false);
  const [rejectReason, setRejectReason] = useState('');

  const knowledge = getActionKnowledge(action);
  const authRisk = AUTHORITATIVE_RISK[action.action_type] ?? 'high';
  const requiresApproval = authRisk === 'medium' || authRisk === 'high';
  const execMeta = (action.execution_result || {}) as Record<string, unknown>;
  const execObj = execMeta.execution as Record<string, unknown> | undefined;
  const verifObj = execMeta.verification as Record<string, unknown> | undefined;
  const rollbackObj = execMeta.rollback as Record<string, unknown> | undefined;

  const handleDryRun = async () => {
    try {
      setIsDryRunning(true);
      setDryRunError(null);
      const res = await executeIncidentAction(action.id, true, { dryRun: true });
      setDryRunResult(res);
    } catch (err) {
      setDryRunError(err instanceof Error ? err.message : 'Dry-run preview failed');
    } finally {
      setIsDryRunning(false);
    }
  };

  const handleConfirmReject = async () => {
    await onReject(action.id, rejectReason.trim() || undefined);
    setShowRejectBox(false);
    setRejectReason('');
  };

  // Supporting evidence from actual incident / diagnosis / security records
  const evidenceItems: string[] = [];
  if (incident.diagnosis?.supporting_evidence?.length) {
    evidenceItems.push(...incident.diagnosis.supporting_evidence);
  }
  if (incident.security_assessment?.mitre_techniques?.length) {
    evidenceItems.push(
      `MITRE ATT&CK: ${incident.security_assessment.mitre_techniques.join(', ')}`
    );
  }

  return (
    <div className="rev-panel">
      <button
        type="button"
        className="rev-toggle-btn font-mono"
        onClick={() => setExpanded((prev) => !prev)}
      >
        <span className="rev-toggle-left">
          <ShieldCheck size={14} className="text-cyan" />
          <span>Remediation Review & Safety Analysis</span>
        </span>
        <span className="rev-toggle-right">
          <span className="rev-risk-note">
            Policy Risk: {authRisk.toUpperCase()} · {requiresApproval ? 'Explicit Approval Required' : 'Low-Risk Policy'}
          </span>
          {expanded ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
        </span>
      </button>

      {expanded && (
        <div className="rev-body">
          {/* A. Action Information & B. Why Recommended */}
          <div className="rev-grid-2">
            <div className="rev-box">
              <div className="rev-box-title">A. Action Information</div>
              <dl className="rev-dl font-mono">
                <div><dt>Target:</dt><dd>{getTargetLabel(action)}</dd></div>
                <div><dt>Policy Risk:</dt><dd>{authRisk.toUpperCase()}</dd></div>
                <div><dt>Approval Policy:</dt><dd>{requiresApproval ? 'Human Approval Required' : 'Low-Risk Standard'}</dd></div>
                <div><dt>Action Status:</dt><dd>{action.status.toUpperCase()}</dd></div>
                <div><dt>Parameters:</dt><dd>{Object.keys(action.parameters || {}).length ? JSON.stringify(action.parameters) : 'None'}</dd></div>
              </dl>
            </div>

            <div className="rev-box">
              <div className="rev-box-title">B. Why Is This Action Recommended?</div>
              <p className="rev-text">
                {action.description || 'Not available'}
              </p>
              <p className="rev-subtext">
                <strong>Diagnosis Link:</strong>{' '}
                {incident.diagnosis?.probable_root_cause || 'Not available'}
              </p>
              <p className="rev-subtext">
                <strong>Security Link:</strong>{' '}
                {incident.security_assessment?.summary || 'Not available'}
              </p>
            </div>
          </div>

          {/* C. Supporting Evidence */}
          <div className="rev-box">
            <div className="rev-box-title">C. Supporting Evidence</div>
            {evidenceItems.length > 0 ? (
              <ul className="rev-list font-mono">
                {evidenceItems.map((item, idx) => (
                  <li key={idx}>{item}</li>
                ))}
              </ul>
            ) : (
              <p className="rev-muted">Not available — run AI investigation or inspect live telemetry above.</p>
            )}
          </div>

          {/* D. Expected Impact & E. Possible Side Effects */}
          <div className="rev-grid-2">
            <div className="rev-box">
              <div className="rev-box-title">D. Expected Impact (Not Guaranteed)</div>
              <p className="rev-text">{knowledge.expectedImpact}</p>
            </div>

            <div className="rev-box rev-box-warn">
              <div className="rev-box-title">E. Possible Side Effects</div>
              <ul className="rev-list">
                {knowledge.sideEffects.map((se, idx) => (
                  <li key={idx}>{se}</li>
                ))}
              </ul>
            </div>
          </div>

          {/* F. Prerequisites & G. Verification Criteria */}
          <div className="rev-grid-2">
            <div className="rev-box">
              <div className="rev-box-title">F. Prerequisites Before Execution</div>
              <ul className="rev-list">
                {knowledge.prerequisites.map((pre, idx) => (
                  <li key={idx}>{pre}</li>
                ))}
              </ul>
            </div>

            <div className="rev-box">
              <div className="rev-box-title">G. Verification Criteria</div>
              <p className="rev-text">{knowledge.verificationCriteria}</p>
            </div>
          </div>

          {/* H. Rollback Information */}
          <div className="rev-box">
            <div className="rev-box-title">
              H. Rollback Information — <span className="text-amber-300">{knowledge.reversibility}</span>
            </div>
            <p className="rev-text">
              <strong>Procedure:</strong> {action.rollback_plan || 'Not available'}
            </p>
            <p className="rev-subtext">
              <strong>Limitations:</strong> {knowledge.rollbackLimitations}
            </p>
          </div>

          {/* Execution & Verification Breakdown (for non-proposed actions) */}
          {(execObj || verifObj || rollbackObj) && (
            <div className="rev-exec-summary font-mono">
              <div className="rev-exec-pill-row">
                <span className={`rev-status-chip ${execObj?.success ? 'chip-ok' : 'chip-fail'}`}>
                  Execution: {execObj?.success ? 'EXECUTED' : 'FAILED'}
                </span>
                {verifObj && (
                  <span className={`rev-status-chip ${verifObj.verified ? 'chip-ok' : 'chip-fail'}`}>
                    Verification: {verifObj.verified ? 'PASSED' : 'FAILED'}
                  </span>
                )}
                {Boolean(rollbackObj?.rollback_triggered) && (
                  <span className="rev-status-chip chip-warn">
                    Rollback: {rollbackObj?.success ? 'COMPLETED' : 'ATTEMPTED'}
                  </span>
                )}
              </div>
              {Boolean(verifObj?.details) && (
                <div className="rev-exec-detail">Verification Check: {String(verifObj?.details)}</div>
              )}
              {Boolean(execObj?.error_message) && (
                <div className="rev-exec-detail text-rose-300">Error: {String(execObj?.error_message)}</div>
              )}
            </div>
          )}

          {/* Dry-Run Simulated Preview Output */}
          {dryRunError && (
            <div className="rev-dryrun-box rev-dryrun-err font-mono">
              <AlertTriangle size={14} />
              <span>Dry-Run Blocked: {dryRunError}</span>
            </div>
          )}

          {dryRunResult && (
            <div className="rev-dryrun-box font-mono">
              <div className="rev-dryrun-header">
                <Eye size={14} className="text-cyan" />
                <span>SIMULATED DRY-RUN PREVIEW — NO SYSTEM CHANGES MADE</span>
              </div>
              <div className="rev-dryrun-meta">
                <span>Validation: {dryRunResult.validation_passed ? 'PASSED' : 'FAILED'}</span>
                <span>Risk: {(dryRunResult.authoritative_risk || authRisk).toUpperCase()}</span>
                <span>Status: {dryRunResult.final_status}</span>
              </div>
              {dryRunResult.execution?.stdout && (
                <pre className="rev-dryrun-pre">{dryRunResult.execution.stdout}</pre>
              )}
            </div>
          )}

          {/* Operator Decision Controls for Proposed Actions */}
          {action.status === 'proposed' && (
            <div className="rev-actions-footer">
              <div className="action-btn-row">
                <button
                  type="button"
                  className="btn btn-outline btn-sm font-mono"
                  disabled={isDryRunning || isProcessing}
                  onClick={handleDryRun}
                >
                  {isDryRunning ? <Loader2 size={14} className="spin-icon" /> : <PlayCircle size={14} />}
                  <span>Dry-Run Preview</span>
                </button>

                <button
                  type="button"
                  className="btn btn-success"
                  disabled={isProcessing}
                  onClick={() => onApprove(action.id)}
                >
                  {isProcessing ? <Loader2 size={15} className="spin-icon" /> : <CheckCircle2 size={15} />}
                  <span>Approve & Execute</span>
                </button>

                <button
                  type="button"
                  className="btn btn-danger-outline"
                  disabled={isProcessing}
                  onClick={() => setShowRejectBox((prev) => !prev)}
                >
                  <XCircle size={15} />
                  <span>Reject</span>
                </button>

                <button
                  type="button"
                  className="btn btn-secondary btn-sm font-mono"
                  disabled={isInvestigating || isProcessing}
                  onClick={onRequestInvestigation}
                >
                  <Search size={14} />
                  <span>Request Further Investigation</span>
                </button>
              </div>

              {showRejectBox && (
                <div className="rev-reject-box">
                  <input
                    type="text"
                    className="rev-reject-input font-mono"
                    placeholder="Optional: Enter reason for rejecting this action..."
                    value={rejectReason}
                    onChange={(e) => setRejectReason(e.target.value)}
                  />
                  <button
                    type="button"
                    className="btn btn-danger-outline btn-sm"
                    disabled={isProcessing}
                    onClick={handleConfirmReject}
                  >
                    Confirm Rejection
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => setShowRejectBox(false)}
                  >
                    Cancel
                  </button>
                </div>
              )}
            </div>
          )}

          {action.status === 'rejected' && (
            <div className="rev-rejected-banner font-mono">
              <Info size={14} />
              <span>Action rejected by operator ({action.approved_by || 'dashboard_operator'}) — will never execute.</span>
            </div>
          )}

          {action.status === 'failed' && (
            <div className="rev-failed-banner font-mono">
              <RotateCcw size={14} />
              <span>Execution or post-execution verification failed. Incident remains open for further review.</span>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
