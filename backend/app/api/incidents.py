"""
backend/app/api/incidents.py
============================
Incidents REST API endpoints backed by SQLAlchemy async SQLite persistence.
"""
from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.schemas.incident import (
    AnomalyRecordResponse,
    AuditLogResponse,
    IncidentCreate,
    IncidentDetailResponse,
    IncidentListResponse,
    IncidentResponse,
    IncidentStatsSummary,
    IncidentUpdateStatus,
    RemediationActionCreate,
    RemediationActionResponse,
    RemediationVerificationResponse,
)
from backend.app.services.incident_service import IncidentService
from database.session import get_db
from database.state_machine import InvalidStateTransitionError

router = APIRouter()


# ── Listing & Aggregations ───────────────────────────────────────────────────

@router.get("", response_model=IncidentListResponse)
@router.get("/", response_model=IncidentListResponse, include_in_schema=False)
async def list_incidents(
    status: Optional[str] = Query(None, description="Filter by status (e.g. 'detected', 'investigating', 'resolved')"),
    severity: Optional[str] = Query(None, description="Filter by severity ('low', 'medium', 'high', 'critical')"),
    source: Optional[str] = Query(None, description="Filter by source ('live', 'simulated')"),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    session: AsyncSession = Depends(get_db),
) -> IncidentListResponse:
    """List all incidents with optional filtering and pagination."""
    incidents, total = await IncidentService.list_incidents(
        session=session,
        status=status,
        severity=severity,
        source=source,
        limit=limit,
        offset=offset,
    )
    return IncidentListResponse(
        total=total,
        incidents=[IncidentResponse.model_validate(inc) for inc in incidents],
    )


@router.get("/stats/summary", response_model=IncidentStatsSummary)
async def get_stats_summary(
    session: AsyncSession = Depends(get_db),
) -> IncidentStatsSummary:
    """Get high-level counters for dashboard widgets."""
    return await IncidentService.get_stats_summary(session)


# ── Single Incident Operations ────────────────────────────────────────────────

@router.post("", response_model=IncidentResponse, status_code=status.HTTP_201_CREATED)
@router.post("/", response_model=IncidentResponse, status_code=status.HTTP_201_CREATED, include_in_schema=False)
async def create_incident(
    data: IncidentCreate,
    session: AsyncSession = Depends(get_db),
) -> IncidentResponse:
    """Manually create an incident ticket."""
    incident = await IncidentService.create_incident(session, data)
    return IncidentResponse.model_validate(incident)


@router.get("/{incident_id}", response_model=IncidentDetailResponse)
async def get_incident(
    incident_id: str,
    session: AsyncSession = Depends(get_db),
) -> IncidentDetailResponse:
    """Fetch full incident details including related anomalies, actions, and audit logs."""
    incident = await IncidentService.get_incident(session, incident_id, include_children=True)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident with ID '{incident_id}' not found."
        )
    return IncidentDetailResponse.model_validate(incident)


@router.patch("/{incident_id}/status", response_model=IncidentResponse)
async def update_incident_status(
    incident_id: str,
    payload: IncidentUpdateStatus,
    session: AsyncSession = Depends(get_db),
) -> IncidentResponse:
    """
    Transition an incident's lifecycle state via the state machine.
    Validates transition rules and generates an audit log entry.
    """
    try:
        incident = await IncidentService.transition_status(
            session=session,
            incident_id=incident_id,
            target_status=payload.status.value,
            actor=payload.actor,
            reason=payload.reason,
        )
        return IncidentResponse.model_validate(incident)
    except InvalidStateTransitionError as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(e),
        )
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(e),
        )


# ── Child Entity Endpoints ───────────────────────────────────────────────────

@router.get("/{incident_id}/anomalies", response_model=List[AnomalyRecordResponse])
async def get_incident_anomalies(
    incident_id: str,
    session: AsyncSession = Depends(get_db),
) -> List[AnomalyRecordResponse]:
    """Retrieve all anomaly events correlated with this incident."""
    incident = await IncidentService.get_incident(session, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")
    anomalies = await IncidentService.get_incident_anomalies(session, incident_id)
    return [AnomalyRecordResponse.model_validate(a) for a in anomalies]


@router.get("/{incident_id}/actions", response_model=List[RemediationActionResponse])
async def get_incident_actions(
    incident_id: str,
    session: AsyncSession = Depends(get_db),
) -> List[RemediationActionResponse]:
    """Retrieve all proposed or executed remediation actions for this incident."""
    incident = await IncidentService.get_incident(session, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")
    actions = await IncidentService.get_incident_actions(session, incident_id)
    return [RemediationActionResponse.model_validate(a) for a in actions]


@router.post("/{incident_id}/actions", response_model=RemediationActionResponse, status_code=status.HTTP_201_CREATED)
async def add_incident_action(
    incident_id: str,
    payload: RemediationActionCreate,
    session: AsyncSession = Depends(get_db),
) -> RemediationActionResponse:
    """Propose a new remediation action for this incident."""
    try:
        action = await IncidentService.add_remediation_action(session, incident_id, payload)
        return RemediationActionResponse.model_validate(action)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/{incident_id}/audit-logs", response_model=List[AuditLogResponse])
async def get_incident_audit_logs(
    incident_id: str,
    session: AsyncSession = Depends(get_db),
) -> List[AuditLogResponse]:
    """Retrieve the complete audit trail for this incident."""
    incident = await IncidentService.get_incident(session, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")
    logs = await IncidentService.get_incident_audit_logs(session, incident_id)
    return [AuditLogResponse.model_validate(log) for log in logs]


# ── Multi-Agent AI Investigation Endpoints ────────────────────────────────────

@router.post("/{incident_id}/investigate")
async def investigate_incident(
    incident_id: str,
    session: AsyncSession = Depends(get_db),
) -> dict:
    """
    Trigger Multi-Agent AI (Diagnosis -> Security -> Remediation) investigation
    over the incident using LangGraph and local Ollama.
    """
    from backend.app.services.investigation_service import InvestigationService
    try:
        service = InvestigationService.get_instance()
        result = await service.investigate_incident(incident_id=incident_id, db=session)
        return result
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Investigation workflow failed: {str(e)}",
        )


@router.get("/{incident_id}/investigation")
async def get_incident_investigation(
    incident_id: str,
    session: AsyncSession = Depends(get_db),
) -> dict:
    """Retrieve the stored Multi-Agent investigation report for this incident."""
    incident = await IncidentService.get_incident(session, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")
    return {
        "incident_id": incident.id,
        "status": incident.status,
        "root_cause": incident.root_cause,
        "confidence": incident.confidence,
        "diagnosis": incident.diagnosis,
        "security_assessment": incident.security_assessment,
        "recommended_actions": incident.recommended_actions,
    }


# ── Remediation Verification Endpoints ────────────────────────────────────────

@router.get("/{incident_id}/verifications", response_model=List[RemediationVerificationResponse])
async def get_incident_verifications(
    incident_id: str,
    session: AsyncSession = Depends(get_db),
) -> List[RemediationVerificationResponse]:
    """Retrieve the full history of live telemetry remediation verifications for this incident."""
    from sqlalchemy import select
    from database.models import RemediationVerificationRecord

    stmt = (
        select(RemediationVerificationRecord)
        .where(RemediationVerificationRecord.incident_id == incident_id)
        .order_by(RemediationVerificationRecord.verified_at.desc())
    )
    res = await session.execute(stmt)
    records = res.scalars().all()
    return [RemediationVerificationResponse.model_validate(r) for r in records]


@router.post("/{incident_id}/verify", response_model=RemediationVerificationResponse)
async def trigger_incident_remediation_verification(
    incident_id: str,
    action_id: Optional[str] = Query(None, description="Optional remediation action ID to verify"),
    stabilization_seconds: float = Query(default=3.0, ge=0.5, le=30.0),
    session: AsyncSession = Depends(get_db),
) -> RemediationVerificationResponse:
    """
    Trigger an on-demand live telemetry verification comparison for an incident.
    Captures baseline telemetry, applies stabilization interval, captures post-remediation
    telemetry, evaluates mathematical deltas, and stores the verification outcome.
    """
    from remediation.telemetry_verification import TelemetryVerificationService

    incident = await IncidentService.get_incident(session, incident_id, include_children=True)
    if not incident:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")

    matched_action = None
    if action_id:
        for act in incident.actions:
            if act.id == action_id:
                matched_action = act
                break
    elif incident.actions:
        # Default to latest executed action if not specified
        matched_action = incident.actions[-1]

    # Stage A: Capture baseline
    pre_snap = await TelemetryVerificationService.capture_baseline(incident, matched_action)

    # Stage B: Run verification with stabilization
    verification_record = await TelemetryVerificationService.verify_remediation(
        incident_id=incident_id,
        action_id=matched_action.id if matched_action else None,
        db=session,
        pre_snapshot=pre_snap,
        stabilization_seconds=stabilization_seconds,
    )

    return RemediationVerificationResponse.model_validate(verification_record)
