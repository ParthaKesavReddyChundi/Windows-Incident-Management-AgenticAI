"""
remediation/telemetry_verification.py
======================================
Live telemetry before-and-after verification engine.

Captures system telemetry before and after remediation, evaluates incident-specific
telemetry features, detects improvements, deterioration, and side effects, and assigns
definitive verification states:
    - verified_successful
    - partially_successful
    - unsuccessful
    - inconclusive
    - potential_side_effects
"""
from __future__ import annotations

import asyncio
import logging
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from database.models import Incident, RemediationActionRecord, RemediationVerificationRecord, utc_now

logger = logging.getLogger("remediation.telemetry_verification")


# ── Live Telemetry Snapshot Capture ──────────────────────────────────────────

def capture_live_system_state(
    target_process: Optional[str] = None,
    target_pid: Optional[int] = None,
    target_service: Optional[str] = None,
    target_ip: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Capture a detailed telemetry snapshot directly from the host system.
    Extracts CPU, memory, disk, network, process details, and service states.
    """
    snapshot: Dict[str, Any] = {
        "timestamp": utc_now().isoformat(),
        "platform": sys.platform,
        "available": False,
    }

    try:
        import psutil
        snapshot["available"] = True

        # CPU Metrics
        cpu_pct = psutil.cpu_percent(interval=0.1)
        per_core = psutil.cpu_percent(interval=None, percpu=True)
        snapshot["cpu"] = {
            "percent": float(cpu_pct),
            "cores_count": len(per_core),
            "per_core_percent": [float(p) for p in per_core],
        }

        # Memory Metrics
        mem = psutil.virtual_memory()
        swap = psutil.swap_memory()
        snapshot["memory"] = {
            "percent": float(mem.percent),
            "used_mb": round(mem.used / (1024 * 1024), 2),
            "available_mb": round(mem.available / (1024 * 1024), 2),
            "total_mb": round(mem.total / (1024 * 1024), 2),
            "swap_percent": float(swap.percent),
        }

        # Disk I/O Metrics
        try:
            disk_io = psutil.disk_io_counters()
            snapshot["disk"] = {
                "read_bytes_sec": float(disk_io.read_bytes) if disk_io else 0.0,
                "write_bytes_sec": float(disk_io.write_bytes) if disk_io else 0.0,
                "read_count": int(disk_io.read_count) if disk_io else 0,
                "write_count": int(disk_io.write_count) if disk_io else 0,
            }
        except Exception:
            snapshot["disk"] = {"read_bytes_sec": 0.0, "write_bytes_sec": 0.0}

        # Network Metrics
        try:
            net_io = psutil.net_io_counters()
            snapshot["network"] = {
                "bytes_sent": int(net_io.bytes_sent) if net_io else 0,
                "bytes_recv": int(net_io.bytes_recv) if net_io else 0,
                "packets_sent": int(net_io.packets_sent) if net_io else 0,
                "packets_recv": int(net_io.packets_recv) if net_io else 0,
            }
        except Exception:
            snapshot["network"] = {"bytes_sent": 0, "bytes_recv": 0}

        # Process Information
        matching_processes = []
        suspicious_process_count = 0
        total_process_count = 0
        target_found = False
        target_cpu_sum = 0.0
        target_mem_sum = 0.0

        for proc in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_info', 'status']):
            try:
                total_process_count += 1
                p_info = proc.info
                p_name = (p_info.get('name') or "").lower()
                p_pid = p_info.get('pid')

                # Check if this matches a runaway/suspicious pattern
                is_suspicious = any(s in p_name for s in ["crypto", "miner", "sim_", "flood", "malware", "runaway"])
                if is_suspicious:
                    suspicious_process_count += 1

                # Check target match
                is_target = False
                if target_pid and p_pid == target_pid:
                    is_target = True
                elif target_process and target_process.lower() in p_name:
                    is_target = True

                if is_target:
                    target_found = True
                    mem_mb = round((p_info.get('memory_info').rss if p_info.get('memory_info') else 0) / (1024 * 1024), 2)
                    cpu_p = float(p_info.get('cpu_percent') or 0.0)
                    target_cpu_sum += cpu_p
                    target_mem_sum += mem_mb
                    matching_processes.append({
                        "pid": p_pid,
                        "name": p_info.get('name'),
                        "cpu_percent": cpu_p,
                        "memory_mb": mem_mb,
                        "status": p_info.get('status'),
                    })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        snapshot["processes"] = {
            "total_count": total_process_count,
            "suspicious_count": suspicious_process_count,
            "target_found": target_found,
            "target_cpu_percent": round(target_cpu_sum, 2),
            "target_memory_mb": round(target_mem_sum, 2),
            "matching_instances": matching_processes,
        }

        # Network Connections & Target IP check
        active_connections_count = 0
        target_ip_connections = 0
        try:
            for conn in psutil.net_connections(kind='inet'):
                active_connections_count += 1
                if target_ip and conn.raddr and conn.raddr.ip == target_ip:
                    target_ip_connections += 1
        except (psutil.AccessDenied, Exception):
            pass

        snapshot["connections"] = {
            "active_count": active_connections_count,
            "target_ip_connections": target_ip_connections,
        }

        # Service Check on Windows
        if target_service and sys.platform == "win32":
            try:
                import subprocess
                ps_cmd = f"(Get-Service -Name '{target_service}' -ErrorAction SilentlyContinue).Status"
                res = subprocess.run(["powershell.exe", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True, timeout=5)
                status_str = res.stdout.strip()
                snapshot["service"] = {
                    "name": target_service,
                    "status": status_str if status_str else "NotFound",
                    "is_running": status_str.lower() == "running",
                }
            except Exception as e:
                snapshot["service"] = {"name": target_service, "status": "Unknown", "error": str(e)}

    except Exception as exc:
        logger.warning(f"Error capturing live telemetry: {exc}")
        snapshot["error"] = str(exc)

    return snapshot


# ── Incident Categorization ──────────────────────────────────────────────────

def categorize_incident(incident: Incident, action: Optional[RemediationActionRecord] = None) -> str:
    """
    Categorize incident into one of the specialized verification profiles:
    - suspicious_process
    - suspicious_network
    - resource_exhaustion
    - persistence_service
    - general_system
    """
    text = f"{incident.title} {incident.description or ''} {incident.root_cause or ''}".lower()
    act_type = (action.action_type if action else "").lower()

    if any(k in act_type for k in ["kill_process", "throttle_process"]) or any(k in text for k in ["process", "cpu overload", "crypto", "miner", "runaway"]):
        return "suspicious_process"

    if any(k in act_type for k in ["block_ip", "isolate_network"]) or any(k in text for k in ["network", "ddos", "dos", "flood", "connection", "socket", "beacon"]):
        return "suspicious_network"

    if any(k in act_type for k in ["restart_service"]) or any(k in text for k in ["service", "daemon", "spooler", "crash"]):
        return "persistence_service"

    if any(k in act_type for k in ["flush_memory"]) or any(k in text for k in ["memory", "ram", "leak", "disk", "thrash", "io"]):
        return "resource_exhaustion"

    return "general_system"


# ── Metric Comparison & Verification Logic ───────────────────────────────────

def compare_telemetry_features(
    pre_snap: Dict[str, Any],
    post_snap: Dict[str, Any],
    incident_category: str,
    target: Optional[str] = None,
    action_type: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], str, str, List[Dict[str, Any]]]:
    """
    Perform mathematical comparison between pre-remediation and post-remediation telemetry.

    Returns:
        comparisons: List of metric comparison records
        overall_status: One of verified_successful, partially_successful, unsuccessful, inconclusive, potential_side_effects
        explanation: Clear concise summary of verification findings
        side_effects: Detected negative side effects
    """
    if not pre_snap.get("available") or not post_snap.get("available"):
        return (
            [],
            "inconclusive",
            "Insufficient live system telemetry available to verify remediation outcome.",
            [],
        )

    # Natural tolerance: system metrics fluctuate; treat insignificant changes as UNCHANGED
    _NUMERIC_TOLERANCE_ABS = 0.5   # absolute units (e.g. 0.5% CPU)
    _NUMERIC_TOLERANCE_PCT = 2.0   # percent change threshold for "unchanged" verdict

    comparisons: List[Dict[str, Any]] = []
    side_effects: List[Dict[str, Any]] = []

    def _calc_change(before: float, after: float, unit: str, metric_name: str, lower_is_better: bool = True) -> Dict[str, Any]:
        """
        Compute absolute delta, percentage change, and outcome for a numeric metric.

        Percentage-change rules (no divide-by-zero):
          - 0 → 0  : delta=0, pct=None (displayed as N/A)
          - 0 → n  : delta=n, pct=None (undefined baseline)
          - n → 0  : delta=-n, pct=-100.0
          - a → b  : standard formula
        """
        delta = round(after - before, 4)

        if before == 0 and after == 0:
            pct_change = None          # No change, percentage is meaningless
        elif before == 0:
            pct_change = None          # Cannot define % change from zero baseline
        elif after == 0:
            pct_change = -100.0        # 100% reduction
        else:
            pct_change = round((delta / abs(before)) * 100.0, 2)

        # Outcome classification: compare absolute change and % change against tolerance
        abs_delta = abs(delta)
        abs_pct   = abs(pct_change) if pct_change is not None else 0.0

        if abs_delta < _NUMERIC_TOLERANCE_ABS and abs_pct < _NUMERIC_TOLERANCE_PCT:
            status = "unchanged"
        elif lower_is_better:
            status = "improved"    if delta < 0 else "deteriorated"
        else:
            status = "improved"    if delta > 0 else "deteriorated"

        return {
            "metric": metric_name,
            "before": round(before, 2),
            "after": round(after, 2),
            "delta": round(delta, 2),
            "percent_change": pct_change,  # None → N/A in frontend
            "unit": unit,
            "status": status,
            "lower_is_better": lower_is_better,
        }

    # 1. Incident-Specific Metric Selection
    if incident_category == "suspicious_process":
        # Target process existence
        pre_proc = pre_snap.get("processes", {})
        post_proc = post_snap.get("processes", {})

        target_name = target or "Target Process"
        before_running = 1 if pre_proc.get("target_found") else 0
        after_running = 1 if post_proc.get("target_found") else 0

        # Correct classification for categorical "process present/absent":
        # before=0 & after=0 → process was never found, UNCHANGED (not IMPROVED)
        # before=1 & after=0 → process terminated, IMPROVED
        # before=0 & after=1 → process appeared unexpectedly, DETERIORATED
        # before=1 & after=1 → process still running, UNCHANGED (objective unmet)
        if before_running == 1 and after_running == 0:
            proc_status = "improved"
            proc_pct    = -100.0
        elif before_running == 0 and after_running == 1:
            proc_status = "deteriorated"
            proc_pct    = None   # appeared from zero
        elif before_running == after_running:
            proc_status = "unchanged"
            proc_pct    = None   # categorical state / zero-baseline has no % change
        else:
            proc_status = "unchanged"
            proc_pct    = None

        comp_term = {
            "metric": f"Process State ({target_name})",
            "before": before_running,
            "after": after_running,
            "delta": after_running - before_running,
            "percent_change": proc_pct,
            "unit": "state",
            "status": proc_status,
            "lower_is_better": True,
        }
        comparisons.append(comp_term)

        # Target Process CPU
        comparisons.append(_calc_change(
            pre_proc.get("target_cpu_percent", 0.0),
            post_proc.get("target_cpu_percent", 0.0),
            "%",
            f"Process CPU Utilization ({target_name})",
            lower_is_better=True,
        ))

        # Overall System CPU
        comparisons.append(_calc_change(
            pre_snap.get("cpu", {}).get("percent", 0.0),
            post_snap.get("cpu", {}).get("percent", 0.0),
            "%",
            "Total System CPU Load",
            lower_is_better=True,
        ))

        # Suspicious processes count
        comparisons.append(_calc_change(
            pre_proc.get("suspicious_count", 0),
            post_proc.get("suspicious_count", 0),
            "count",
            "Active Suspicious Process Count",
            lower_is_better=True,
        ))

        # System Memory
        comparisons.append(_calc_change(
            pre_snap.get("memory", {}).get("percent", 0.0),
            post_snap.get("memory", {}).get("percent", 0.0),
            "%",
            "System Memory Utilization",
            lower_is_better=True,
        ))

    elif incident_category == "suspicious_network":
        # Target IP connections
        pre_conn = pre_snap.get("connections", {})
        post_conn = post_snap.get("connections", {})

        comparisons.append(_calc_change(
            pre_conn.get("target_ip_connections", 0),
            post_conn.get("target_ip_connections", 0),
            "connections",
            f"Connections to Target ({target or 'Remote Host'})",
            lower_is_better=True,
        ))

        comparisons.append(_calc_change(
            pre_conn.get("active_count", 0),
            post_conn.get("active_count", 0),
            "sockets",
            "Total Active TCP/IP Sockets",
            lower_is_better=True,
        ))

        comparisons.append(_calc_change(
            pre_snap.get("cpu", {}).get("percent", 0.0),
            post_snap.get("cpu", {}).get("percent", 0.0),
            "%",
            "Total System CPU Load",
            lower_is_better=True,
        ))

    elif incident_category == "resource_exhaustion":
        # Memory metrics
        pre_mem = pre_snap.get("memory", {})
        post_mem = post_snap.get("memory", {})

        comparisons.append(_calc_change(
            pre_mem.get("percent", 0.0),
            post_mem.get("percent", 0.0),
            "%",
            "System Memory Utilization",
            lower_is_better=True,
        ))

        comparisons.append(_calc_change(
            pre_mem.get("available_mb", 0.0),
            post_mem.get("available_mb", 0.0),
            "MB",
            "Available Physical RAM",
            lower_is_better=False,  # More available RAM is better
        ))

        comparisons.append(_calc_change(
            pre_snap.get("cpu", {}).get("percent", 0.0),
            post_snap.get("cpu", {}).get("percent", 0.0),
            "%",
            "Total System CPU Load",
            lower_is_better=True,
        ))

    elif incident_category == "persistence_service":
        pre_svc = pre_snap.get("service", {})
        post_svc = post_snap.get("service", {})
        svc_name = target or pre_svc.get("name", "Target Service")

        before_active = 1 if pre_svc.get("is_running") else 0
        after_active = 1 if post_svc.get("is_running") else 0

        if before_active == 0 and after_active == 1:
            svc_status = "improved"
        elif before_active == 1 and after_active == 0:
            svc_status = "deteriorated"
        else:
            svc_status = "unchanged"

        comparisons.append({
            "metric": f"Service Status ({svc_name})",
            "before": before_active,
            "after": after_active,
            "delta": after_active - before_active,
            "percent_change": None,
            "unit": "state",
            "status": svc_status,
            "lower_is_better": False,
        })

        comparisons.append(_calc_change(
            pre_snap.get("cpu", {}).get("percent", 0.0),
            post_snap.get("cpu", {}).get("percent", 0.0),
            "%",
            "Total System CPU Load",
            lower_is_better=True,
        ))

    else:
        # General System Profile
        comparisons.append(_calc_change(
            pre_snap.get("cpu", {}).get("percent", 0.0),
            post_snap.get("cpu", {}).get("percent", 0.0),
            "%",
            "Total System CPU Load",
            lower_is_better=True,
        ))
        comparisons.append(_calc_change(
            pre_snap.get("memory", {}).get("percent", 0.0),
            post_snap.get("memory", {}).get("percent", 0.0),
            "%",
            "System Memory Utilization",
            lower_is_better=True,
        ))

    # 2. Side Effect Analysis
    # Detect *unexpected* system resource regressions that are NOT already tracked
    # as primary target metrics in the comparison list.
    pre_cpu  = pre_snap.get("cpu", {}).get("percent", 0.0)
    post_cpu = post_snap.get("cpu", {}).get("percent", 0.0)
    pre_mem  = pre_snap.get("memory", {}).get("percent", 0.0)
    post_mem = post_snap.get("memory", {}).get("percent", 0.0)
    cpu_delta = post_cpu - pre_cpu
    mem_delta = post_mem - pre_mem

    # For suspicious_process incidents: CPU changes are already in comparisons.
    # Only flag as side-effect if the increase is severe (>25pp) AND CPU is a secondary concern.
    cpu_already_primary = incident_category in ("suspicious_process", "resource_exhaustion")
    if cpu_delta > 20.0 and not cpu_already_primary:
        side_effects.append({
            "feature": "CPU Utilization",
            "observation": f"Unexpected CPU surge (+{round(cpu_delta, 1)}pp: {round(pre_cpu,1)}% → {round(post_cpu,1)}%) after remediation",
            "severity": "high",
        })
    elif cpu_delta > 10.0 and cpu_already_primary:
        # Even in a CPU-focused incident, if CPU rose further that is a critical regression
        side_effects.append({
            "feature": "CPU Utilization (Regression)",
            "observation": f"CPU increased further after remediation: {round(pre_cpu,1)}% → {round(post_cpu,1)}% (+{round(cpu_delta,1)}pp)",
            "severity": "high",
        })

    mem_already_primary = incident_category in ("resource_exhaustion",)
    if mem_delta > 15.0 and not mem_already_primary:
        side_effects.append({
            "feature": "Memory Utilization",
            "observation": f"Unexpected memory escalation (+{round(mem_delta, 1)}pp: {round(pre_mem,1)}% → {round(post_mem,1)}%) after remediation",
            "severity": "medium",
        })

    # 3. Formulate Overall Status
    improved_count    = sum(1 for c in comparisons if c["status"] == "improved")
    deteriorated_count= sum(1 for c in comparisons if c["status"] == "deteriorated")
    unchanged_count   = sum(1 for c in comparisons if c["status"] == "unchanged")
    total_metrics     = len(comparisons)

    # Primary (first) metric = incident's most important success indicator
    primary_comp     = comparisons[0] if comparisons else None
    primary_improved = primary_comp["status"] == "improved" if primary_comp else False
    primary_unchanged= primary_comp["status"] == "unchanged" if primary_comp else False
    primary_deteriorated = primary_comp["status"] == "deteriorated" if primary_comp else False

    # Helper: build a human-readable percent string
    def _pct_str(c: Dict) -> str:
        pct = c.get("percent_change")
        if pct is None:
            return "N/A"
        sign = "+" if pct > 0 else ""
        return f"{sign}{pct}%"

    # --- Decision rules (in priority order) ---

    # Rule 1: Critical deterioration on the primary target → FAILURE
    if primary_deteriorated and deteriorated_count >= 1:
        overall_status = "unsuccessful"
        explanation = (
            f"Remediation unsuccessful. The primary target metric '{primary_comp['metric']}' "
            f"deteriorated ({primary_comp['before']} → {primary_comp['after']} {primary_comp['unit']}, "
            f"{_pct_str(primary_comp)}). {improved_count} metric(s) improved, "
            f"{deteriorated_count} deteriorated, {unchanged_count} unchanged."
        )

    # Rule 2: Primary metric UNCHANGED AND no other improvements → FAILURE
    elif primary_unchanged and improved_count == 0:
        overall_status = "unsuccessful"
        explanation = (
            f"Remediation unsuccessful. The primary target '{primary_comp['metric']}' "
            f"remained unchanged ({primary_comp['before']} {primary_comp['unit']}). "
            f"No tracked metrics improved. The incident condition appears unresolved."
        )

    # Rule 3: Side effects detected → flag regardless of primary success
    elif side_effects:
        overall_status = "potential_side_effects"
        se_summary = "; ".join(se["observation"] for se in side_effects)
        explanation = (
            f"Remediation produced unexpected side effects: {se_summary}. "
            f"Primary target '{primary_comp['metric'] if primary_comp else 'N/A'}' was "
            f"{primary_comp['status'] if primary_comp else 'N/A'}. "
            f"({improved_count} improved, {deteriorated_count} deteriorated, {unchanged_count} unchanged)"
        )

    # Rule 4: Primary IMPROVED AND majority of metrics positive → SUCCESS
    elif primary_improved and deteriorated_count == 0:
        overall_status = "verified_successful"
        pct_display = _pct_str(primary_comp)
        explanation = (
            f"Remediation verified successful. '{primary_comp['metric']}' resolved "
            f"({primary_comp['before']} → {primary_comp['after']} {primary_comp['unit']}, {pct_display}). "
            f"{improved_count}/{total_metrics} tracked metrics improved with no deteriorations."
        )

    # Rule 5: Primary IMPROVED but some metrics deteriorated → PARTIAL
    elif primary_improved and deteriorated_count > 0:
        overall_status = "partially_successful"
        det_metrics = [c["metric"] for c in comparisons if c["status"] == "deteriorated"]
        explanation = (
            f"Remediation partially successful. The primary target '{primary_comp['metric']}' "
            f"improved ({primary_comp['before']} → {primary_comp['after']} {primary_comp['unit']}), "
            f"but {deteriorated_count} metric(s) deteriorated: {', '.join(det_metrics)}. "
            f"Further investigation is recommended."
        )

    # Rule 6: Some secondary improvements but primary unchanged → PARTIAL
    elif improved_count > 0 and primary_unchanged:
        overall_status = "partially_successful"
        explanation = (
            f"Remediation partially successful. {improved_count} secondary metric(s) improved, "
            f"but the primary target '{primary_comp['metric']}' remained unchanged "
            f"({primary_comp['before']} {primary_comp['unit']}). The core incident condition may persist."
        )

    # Rule 7: Everything else
    else:
        overall_status = "unsuccessful"
        explanation = (
            f"Live telemetry indicates the remediation did not resolve the incident. "
            f"Target indicator '{primary_comp['metric'] if primary_comp else 'unknown'}' "
            f"remained unchanged or deteriorated. {improved_count} of {total_metrics} metrics improved."
        )

    return comparisons, overall_status, explanation, side_effects


# ── Full Verification Workflow Orchestrator ──────────────────────────────────

class TelemetryVerificationService:
    """Orchestrates live telemetry capture before & after remediation."""

    @staticmethod
    async def capture_baseline(
        incident: Incident,
        action: Optional[RemediationActionRecord] = None,
    ) -> Dict[str, Any]:
        """Capture Stage A: Baseline telemetry snapshot before remediation."""
        target = ""
        target_pid = None
        target_service = None
        target_ip = None

        if action and action.parameters:
            target_pid = action.parameters.get("pid")
            target = str(action.parameters.get("process_name") or action.parameters.get("service_name") or action.parameters.get("remote_ip") or "")
            if action.action_type == "restart_service":
                target_service = target
            elif action.action_type == "block_ip":
                target_ip = target
            elif action.action_type in ["kill_process", "throttle_process"]:
                pass

        loop = asyncio.get_running_loop()
        snap = await loop.run_in_executor(
            None,
            lambda: capture_live_system_state(
                target_process=target,
                target_pid=target_pid,
                target_service=target_service,
                target_ip=target_ip,
            ),
        )
        return snap

    @staticmethod
    async def verify_remediation(
        incident_id: str,
        action_id: Optional[str],
        db: AsyncSession,
        pre_snapshot: Dict[str, Any],
        stabilization_seconds: float = 3.0,
    ) -> RemediationVerificationRecord:
        """
        Execute Stage B: Wait stabilization period, capture post-remediation snapshot,
        compare metrics, record verification in SQLite, and broadcast WebSocket update.
        """
        # Load incident and action
        stmt = (
            select(Incident)
            .options(selectinload(Incident.actions))
            .where(Incident.id == incident_id)
        )
        res = await db.execute(stmt)
        incident = res.scalar_one_or_none()
        if not incident:
            raise ValueError(f"Incident '{incident_id}' not found")

        action: Optional[RemediationActionRecord] = None
        if action_id:
            for act in incident.actions:
                if act.id == action_id:
                    action = act
                    break

        category = categorize_incident(incident, action)
        target = ""
        target_pid = None
        target_service = None
        target_ip = None

        if action and action.parameters:
            target_pid = action.parameters.get("pid")
            target = str(action.parameters.get("process_name") or action.parameters.get("service_name") or action.parameters.get("remote_ip") or "")
            if action.action_type == "restart_service":
                target_service = target
            elif action.action_type == "block_ip":
                target_ip = target

        # Stabilization sleep
        if stabilization_seconds > 0:
            logger.info(f"Verification: Waiting {stabilization_seconds}s for system stabilization...")
            await asyncio.sleep(stabilization_seconds)

        # Stage B: Capture post-remediation snapshot
        loop = asyncio.get_running_loop()
        post_snapshot = await loop.run_in_executor(
            None,
            lambda: capture_live_system_state(
                target_process=target,
                target_pid=target_pid,
                target_service=target_service,
                target_ip=target_ip,
            ),
        )

        # Compare
        comparisons, status, explanation, side_effects = compare_telemetry_features(
            pre_snap=pre_snapshot,
            post_snap=post_snapshot,
            incident_category=category,
            target=target,
            action_type=action.action_type if action else None,
        )

        # Save verification record
        verification_record = RemediationVerificationRecord(
            incident_id=incident.id,
            action_id=action.id if action else None,
            verified_at=utc_now(),
            status=status,
            incident_type=category,
            stabilization_seconds=stabilization_seconds,
            pre_telemetry=pre_snapshot,
            post_telemetry=post_snapshot,
            metric_comparisons=comparisons,
            explanation=explanation,
            side_effects=side_effects,
            execution_duration_seconds=stabilization_seconds,
        )
        db.add(verification_record)

        # If verified successful, transition incident state machine to mitigated or resolved if appropriate
        if status == "verified_successful":
            from database.state_machine import IncidentStateMachine
            if IncidentStateMachine.can_transition(incident.status, "mitigated"):
                audit_entry = IncidentStateMachine.transition(
                    incident=incident,
                    target_status="mitigated",
                    actor="telemetry_verifier",
                    reason=f"Remediation verified successful via live telemetry: {explanation}",
                )
                db.add(audit_entry)

        await db.commit()
        await db.refresh(verification_record)

        # Broadcast via WebSocket
        try:
            from backend.app.api.ws import manager as ws_manager
            await ws_manager.broadcast(
                "remediation_verified",
                {
                    "incident_id": incident.id,
                    "action_id": action.id if action else None,
                    "status": status,
                    "explanation": explanation,
                    "comparisons": comparisons,
                    "side_effects": side_effects,
                    "verified_at": verification_record.verified_at.isoformat(),
                },
            )
        except Exception as ws_err:
            logger.debug(f"Failed broadcasting verification event: {ws_err}")

        logger.info(f"Remediation Verification completed for incident {incident_id}: status={status}")
        return verification_record
