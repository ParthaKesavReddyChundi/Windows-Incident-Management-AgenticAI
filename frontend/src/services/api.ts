/**
 * API service for communicating with FastAPI backend endpoints.
 */

import type {
  BenchmarkReport,
  BenchmarkStatus,
  Incident,
  IncidentAction,
  RAGQueryResponse,
  RemediationVerification,
  StatsSummary,
  TelemetrySnapshot,
} from '../types';

const API_BASE = '/api';

async function handleResponse<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let errorDetail = `HTTP ${res.status}: ${res.statusText}`;
    try {
      const errJson = await res.json();
      if (errJson.detail) errorDetail = errJson.detail;
    } catch {
      // Keep default text
    }
    throw new Error(errorDetail);
  }
  return res.json();
}

// ── Telemetry & Simulator ───────────────────────────────────────────────────

export async function getTelemetryStatus(): Promise<{
  is_running: boolean;
  interval_seconds: number;
  queue_size: number;
  queue_max_size: number;
  available_collectors: string[];
}> {
  const res = await fetch(`${API_BASE}/telemetry/status`);
  return handleResponse(res);
}

export async function getLatestTelemetry(): Promise<TelemetrySnapshot> {
  const res = await fetch(`${API_BASE}/telemetry/latest`);
  return handleResponse(res);
}

export async function collectTelemetryNow(): Promise<TelemetrySnapshot> {
  const res = await fetch(`${API_BASE}/telemetry/collect-now`, { method: 'POST' });
  return handleResponse(res);
}

export async function getSimulatorScenarios(): Promise<string[]> {
  const res = await fetch(`${API_BASE}/telemetry/simulator/scenarios`);
  return handleResponse(res);
}

export async function runSimulatorScenario(scenarioName: string): Promise<{
  scenario: string;
  duration_seconds: number;
  sample_count: number;
  saved_files: string[];
}> {
  const res = await fetch(`${API_BASE}/telemetry/simulator/run/${scenarioName}`, {
    method: 'POST',
  });
  const data = await handleResponse(res);
  if (Array.isArray(data)) {
    return {
      scenario: scenarioName,
      sample_count: data.length,
      duration_seconds: data.length * 5,
      saved_files: [`sim_${scenarioName}.json`],
    };
  }
  return data as {
    scenario: string;
    duration_seconds: number;
    sample_count: number;
    saved_files: string[];
  };
}

// ── Incidents ───────────────────────────────────────────────────────────────

export async function getIncidents(params?: {
  status?: string;
  severity?: string;
  limit?: number;
  offset?: number;
}): Promise<{ total: number; incidents: Incident[] }> {
  const searchParams = new URLSearchParams();
  if (params?.status && params.status !== 'all') searchParams.set('status', params.status);
  if (params?.severity && params.severity !== 'all') searchParams.set('severity', params.severity);
  if (params?.limit) searchParams.set('limit', String(params.limit));
  if (params?.offset) searchParams.set('offset', String(params.offset));

  const url = `${API_BASE}/incidents${searchParams.toString() ? `?${searchParams.toString()}` : ''}`;
  const res = await fetch(url);
  return handleResponse(res);
}

export async function getIncidentStats(): Promise<StatsSummary> {
  const res = await fetch(`${API_BASE}/incidents/stats/summary`);
  return handleResponse(res);
}

export async function getIncidentById(id: string): Promise<Incident> {
  const res = await fetch(`${API_BASE}/incidents/${id}`);
  return handleResponse(res);
}

export async function updateIncidentStatus(
  id: string,
  status: string,
  reason?: string
): Promise<Incident> {
  const res = await fetch(`${API_BASE}/incidents/${id}/status`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ status, reason, actor: 'dashboard_user' }),
  });
  return handleResponse(res);
}

export async function triggerInvestigation(id: string): Promise<Record<string, unknown>> {
  const res = await fetch(`${API_BASE}/incidents/${id}/investigate`, {
    method: 'POST',
  });
  return handleResponse(res);
}

export async function getIncidentActions(id: string): Promise<IncidentAction[]> {
  const res = await fetch(`${API_BASE}/incidents/${id}/actions`);
  return handleResponse(res);
}

export interface ActionExecutionResponse {
  action_id: string;
  action_type: string;
  dry_run?: boolean;
  simulated?: boolean;
  validation_passed?: boolean;
  authoritative_risk?: string;
  requires_human_approval?: boolean;
  final_status: string;
  error?: string;
  execution?: {
    success: boolean;
    returncode: number | null;
    stdout: string;
    stderr: string;
    command_used: string[];
    elapsed_seconds: number;
    error_message?: string | null;
  };
  verification?: {
    verified: boolean;
    check_output: string;
    details: string;
  } | null;
  rollback?: {
    rollback_triggered: boolean;
    success: boolean;
    stdout: string;
    error_message?: string | null;
  } | null;
}

export async function executeIncidentAction(
  actionId: string,
  approved: boolean = true,
  options?: { dryRun?: boolean; reason?: string }
): Promise<ActionExecutionResponse> {
  const endpoint = approved ? 'approve' : 'reject';
  const payload = approved
    ? { approved_by: 'dashboard_operator', dry_run: Boolean(options?.dryRun) }
    : { rejected_by: 'dashboard_operator', reason: options?.reason || undefined };
  const res = await fetch(`${API_BASE}/actions/${actionId}/${endpoint}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  return handleResponse(res);
}

// ── RAG Knowledge Base ──────────────────────────────────────────────────────

export async function queryRAG(
  query: string,
  top_k: number = 4,
  category?: string
): Promise<RAGQueryResponse> {
  const res = await fetch(`${API_BASE}/rag/query`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      query,
      top_k,
      category: category && category !== 'all' ? category : undefined,
      min_score: 0.1,
    }),
  });
  return handleResponse(res);
}

export async function getRAGStats(): Promise<{
  collection_name: string;
  total_chunks: number;
  categories: Record<string, number>;
  embedding_model: string;
  embedding_dimension: number;
}> {
  const res = await fetch(`${API_BASE}/rag/stats`);
  return handleResponse(res);
}

export async function reindexRAG(): Promise<{
  status: string;
  chunks_indexed: number;
  elapsed_seconds: number;
  message: string;
}> {
  const res = await fetch(`${API_BASE}/rag/reindex?force=true`, {
    method: 'POST',
  });
  return handleResponse(res);
}

// ── Remediation Verification ────────────────────────────────────────────────

export async function getIncidentVerifications(
  incidentId: string
): Promise<RemediationVerification[]> {
  const res = await fetch(`${API_BASE}/incidents/${incidentId}/verifications`);
  return handleResponse(res);
}

export async function verifyIncidentRemediation(
  incidentId: string,
  actionId?: string,
  stabilizationSeconds: number = 3.0
): Promise<RemediationVerification> {
  const searchParams = new URLSearchParams();
  if (actionId) searchParams.set('action_id', actionId);
  searchParams.set('stabilization_seconds', String(stabilizationSeconds));

  const url = `${API_BASE}/incidents/${incidentId}/verify?${searchParams.toString()}`;
  const res = await fetch(url, { method: 'POST' });
  return handleResponse(res);
}

// ── Model Benchmarking ──────────────────────────────────────────────────────

export async function getBenchmarkResults(
  dataset: string = 'windows10'
): Promise<BenchmarkReport> {
  const res = await fetch(`${API_BASE}/benchmark/results?dataset=${dataset}`);
  return handleResponse(res);
}

export async function runBenchmarkSuite(
  dataset: string = 'windows10',
  seed: number = 42
): Promise<{ status: string; dataset: string; message: string }> {
  const res = await fetch(`${API_BASE}/benchmark/run?dataset=${dataset}&seed=${seed}`, {
    method: 'POST',
  });
  return handleResponse(res);
}

export async function getBenchmarkStatus(): Promise<BenchmarkStatus> {
  const res = await fetch(`${API_BASE}/benchmark/status`);
  return handleResponse(res);
}
