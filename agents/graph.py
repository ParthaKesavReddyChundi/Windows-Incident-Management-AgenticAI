"""
agents/graph.py
===============
LangGraph orchestration graph connecting Diagnosis, Security, and Remediation
agents into a sequential, state-managed investigation pipeline.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph

from agents.diagnosis_agent import DiagnosisAgent, DiagnosisAgentOutput
from agents.remediation_agent import RemediationAgent, RemediationAgentOutput
from agents.schemas import InvestigationWorkflowState, SecurityAgentOutput
from agents.security_agent import SecurityAgent

logger = logging.getLogger("agents.graph")


async def _safe_broadcast(event_type: str, data: dict) -> None:
    """Safely broadcast investigation step events via WebSocket."""
    try:
        from backend.app.api.ws import manager as ws_manager
        await ws_manager.broadcast(event_type, data)
    except Exception as exc:
        logger.debug(f"WebSocket broadcast skipped: {exc}")


def build_investigation_graph(
    diagnosis_agent: Optional[DiagnosisAgent] = None,
    security_agent: Optional[SecurityAgent] = None,
    remediation_agent: Optional[RemediationAgent] = None,
) -> CompiledStateGraph:
    """
    Construct and compile the LangGraph incident investigation workflow.
    """
    diag_agent = diagnosis_agent or DiagnosisAgent()
    sec_agent = security_agent or SecurityAgent()
    rem_agent = remediation_agent or RemediationAgent()

    async def diagnose_node(state: InvestigationWorkflowState) -> Dict[str, Any]:
        """Diagnosis Agent execution node."""
        incident_id = state.get("incident_id")
        logger.info(f"LangGraph Node [diagnose] starting for incident {incident_id}")
        await _safe_broadcast(
            "investigation_update",
            {
                "incident_id": incident_id,
                "status": "investigating",
                "step": "diagnosis_started",
                "stage": "diagnosis",
                "progress": 30,
                "agent": "Diagnosis Agent",
                "message": "Analyzing system telemetry, anomalous features, and identifying root causes...",
            },
        )
        try:
            diag_output = await diag_agent.analyze(
                incident_title=state.get("title", "Untitled Incident"),
                description=state.get("description", ""),
                severity=state.get("severity", "medium"),
                anomaly_score=state.get("anomaly_score", 0.0),
                top_deviant_features=state.get("top_deviant_features", []),
                telemetry_summary=state.get("telemetry_summary", {}),
                rag_context=state.get("rag_context", ""),
            )
            await _safe_broadcast(
                "investigation_update",
                {
                    "incident_id": incident_id,
                    "status": "investigating",
                    "step": "diagnosis_completed",
                    "stage": "diagnosis",
                    "progress": 55,
                    "agent": "Diagnosis Agent",
                    "message": f"Diagnosed: {diag_output.probable_root_cause}",
                    "diagnosis": diag_output.model_dump(),
                },
            )
            return {
                "diagnosis": diag_output.model_dump(),
                "current_step": "diagnosis_complete",
            }
        except Exception as e:
            logger.error(f"Error in diagnose_node: {e}", exc_info=True)
            errors = state.get("errors", []) + [f"Diagnosis error: {str(e)}"]
            await _safe_broadcast(
                "investigation_update",
                {
                    "incident_id": incident_id,
                    "status": "investigating",
                    "step": "diagnosis_failed",
                    "stage": "diagnosis",
                    "progress": 30,
                    "agent": "Diagnosis Agent",
                    "message": f"Diagnosis failed: {str(e)}",
                },
            )
            return {"current_step": "diagnosis_failed", "errors": errors}

    async def security_node(state: InvestigationWorkflowState) -> Dict[str, Any]:
        """Security Agent execution node."""
        incident_id = state.get("incident_id")
        logger.info(f"LangGraph Node [security] starting for incident {incident_id}")
        diag_raw = state.get("diagnosis")
        if not diag_raw:
            logger.warning("Skipping security node because diagnosis is missing")
            return {"current_step": "security_skipped"}

        await _safe_broadcast(
            "investigation_update",
            {
                "incident_id": incident_id,
                "status": "investigating",
                "step": "security_started",
                "stage": "security",
                "progress": 65,
                "agent": "Security Agent",
                "message": "Assessing cybersecurity threat level, indicators of compromise, and mapping to MITRE ATT&CK...",
            },
        )
        try:
            diag_output = DiagnosisAgentOutput.model_validate(diag_raw)
            sec_output = await sec_agent.assess(
                incident_title=state.get("title", "Untitled Incident"),
                diagnosis=diag_output,
                top_deviant_features=state.get("top_deviant_features", []),
                telemetry_summary=state.get("telemetry_summary", {}),
                rag_context=state.get("rag_context", ""),
            )
            await _safe_broadcast(
                "investigation_update",
                {
                    "incident_id": incident_id,
                    "status": "investigating",
                    "step": "security_completed",
                    "stage": "security",
                    "progress": 80,
                    "agent": "Security Agent",
                    "message": f"Security assessed: {sec_output.threat_classification} (Risk: {sec_output.risk_level})",
                    "security_assessment": sec_output.model_dump(),
                },
            )
            return {
                "security_assessment": sec_output.model_dump(),
                "current_step": "security_complete",
            }
        except Exception as e:
            logger.error(f"Error in security_node: {e}", exc_info=True)
            errors = state.get("errors", []) + [f"Security error: {str(e)}"]
            await _safe_broadcast(
                "investigation_update",
                {
                    "incident_id": incident_id,
                    "status": "investigating",
                    "step": "security_failed",
                    "stage": "security",
                    "progress": 65,
                    "agent": "Security Agent",
                    "message": f"Security assessment failed: {str(e)}",
                },
            )
            return {"current_step": "security_failed", "errors": errors}

    async def remediation_node(state: InvestigationWorkflowState) -> Dict[str, Any]:
        """Remediation Agent execution node."""
        incident_id = state.get("incident_id")
        logger.info(f"LangGraph Node [remediation] starting for incident {incident_id}")
        diag_raw = state.get("diagnosis")
        sec_raw = state.get("security_assessment")

        if not diag_raw or not sec_raw:
            logger.warning("Skipping remediation node: missing prerequisite agent outputs")
            return {"current_step": "remediation_skipped"}

        await _safe_broadcast(
            "investigation_update",
            {
                "incident_id": incident_id,
                "status": "investigating",
                "step": "remediation_started",
                "stage": "remediation",
                "progress": 85,
                "agent": "Remediation Agent",
                "message": "Formulating allowlisted remediation actions, parameter validation, and rollback procedures...",
            },
        )
        try:
            diag_output = DiagnosisAgentOutput.model_validate(diag_raw)
            sec_output = SecurityAgentOutput.model_validate(sec_raw)

            rem_output = await rem_agent.propose(
                incident_title=state.get("title", "Untitled Incident"),
                diagnosis=diag_output,
                security=sec_output,
                top_deviant_features=state.get("top_deviant_features", []),
                rag_context=state.get("rag_context", ""),
            )
            await _safe_broadcast(
                "investigation_update",
                {
                    "incident_id": incident_id,
                    "status": "investigating",
                    "step": "remediation_completed",
                    "stage": "remediation",
                    "progress": 95,
                    "agent": "Remediation Agent",
                    "message": f"Formulated {len(rem_output.proposed_actions)} remediation action(s)",
                    "remediation": rem_output.model_dump(),
                },
            )
            return {
                "remediation": rem_output.model_dump(),
                "current_step": "investigation_complete",
            }
        except Exception as e:
            logger.error(f"Error in remediation_node: {e}", exc_info=True)
            errors = state.get("errors", []) + [f"Remediation error: {str(e)}"]
            await _safe_broadcast(
                "investigation_update",
                {
                    "incident_id": incident_id,
                    "status": "investigating",
                    "step": "remediation_failed",
                    "stage": "remediation",
                    "progress": 85,
                    "agent": "Remediation Agent",
                    "message": f"Remediation formulation failed: {str(e)}",
                },
            )
            return {"current_step": "remediation_failed", "errors": errors}

    # Construct the graph
    workflow = StateGraph(InvestigationWorkflowState)
    workflow.add_node("diagnose", diagnose_node)
    workflow.add_node("security", security_node)
    workflow.add_node("remediation", remediation_node)

    workflow.add_edge(START, "diagnose")
    workflow.add_edge("diagnose", "security")
    workflow.add_edge("security", "remediation")
    workflow.add_edge("remediation", END)

    compiled = workflow.compile()
    logger.info("Compiled LangGraph investigation workflow graph successfully")
    return compiled
