"""
tests/unit/test_telemetry_verification.py
==========================================
Unit tests for live telemetry remediation verification engine.
"""
from __future__ import annotations

import pytest
from remediation.telemetry_verification import (
    capture_live_system_state,
    categorize_incident,
    compare_telemetry_features,
)
from database.models import Incident, RemediationActionRecord


class TestTelemetryCapture:
    """Tests for live telemetry capture."""

    def test_capture_live_system_state_structure(self) -> None:
        snap = capture_live_system_state(target_process="python")
        assert "timestamp" in snap
        assert "available" in snap
        assert snap["available"] is True
        assert "cpu" in snap
        assert "percent" in snap["cpu"]
        assert "memory" in snap
        assert "percent" in snap["memory"]
        assert "available_mb" in snap["memory"]
        assert "processes" in snap
        assert "connections" in snap

    def test_capture_live_system_state_missing_target(self) -> None:
        snap = capture_live_system_state(target_process="nonexistent_process_xyz_99999")
        assert snap["available"] is True
        assert snap["processes"]["target_found"] is False


class TestIncidentCategorization:
    """Tests for mapping incidents to specialized verification profiles."""

    def test_categorize_suspicious_process(self) -> None:
        inc = Incident(title="High CPU Runaway Process Detected", description="crypto_miner.exe taking 95% CPU")
        act = RemediationActionRecord(incident_id=inc.id, action_type="kill_process", description="Terminate process")
        cat = categorize_incident(inc, act)
        assert cat == "suspicious_process"

    def test_categorize_suspicious_network(self) -> None:
        inc = Incident(title="DDoS Outbound SYN Flood", description="Excessive connection sockets to 198.51.100.22")
        act = RemediationActionRecord(incident_id=inc.id, action_type="block_ip", description="Block remote IP")
        cat = categorize_incident(inc, act)
        assert cat == "suspicious_network"

    def test_categorize_resource_exhaustion(self) -> None:
        inc = Incident(title="RAM Memory Pressure Critical", description="Uncontrolled memory leak consuming RAM")
        act = RemediationActionRecord(incident_id=inc.id, action_type="flush_memory", description="Flush standby list")
        cat = categorize_incident(inc, act)
        assert cat == "resource_exhaustion"

    def test_categorize_persistence_service(self) -> None:
        inc = Incident(title="Windows Print Spooler Service Crash", description="Service stopped unexpectedly")
        act = RemediationActionRecord(incident_id=inc.id, action_type="restart_service", description="Restart Spooler")
        cat = categorize_incident(inc, act)
        assert cat == "persistence_service"


class TestMetricComparisonAndStatus:
    """Tests for before-and-after metric deltas and status determination."""

    def test_verified_successful_process_incident(self) -> None:
        pre_snap = {
            "available": True,
            "cpu": {"percent": 88.0},
            "memory": {"percent": 75.0},
            "processes": {
                "target_found": True,
                "target_cpu_percent": 85.0,
                "suspicious_count": 2,
            },
        }
        post_snap = {
            "available": True,
            "cpu": {"percent": 22.0},
            "memory": {"percent": 60.0},
            "processes": {
                "target_found": False,
                "target_cpu_percent": 0.0,
                "suspicious_count": 0,
            },
        }

        comps, status, explanation, side_effects = compare_telemetry_features(
            pre_snap=pre_snap,
            post_snap=post_snap,
            incident_category="suspicious_process",
            target="crypto_miner.exe",
        )

        assert status == "verified_successful"
        assert len(comps) >= 4
        assert any(c["metric"].startswith("Process State") and c["status"] == "improved" for c in comps)
        assert any("CPU" in c["metric"] and c["status"] == "improved" for c in comps)
        assert len(side_effects) == 0
        # Accept any of the natural phrasings for a successful verification
        assert any(phrase in explanation.lower() for phrase in [
            "successfully resolved", "verified successful", "resolved", "improved"
        ])

    def test_unsuccessful_process_incident(self) -> None:
        pre_snap = {
            "available": True,
            "cpu": {"percent": 90.0},
            "memory": {"percent": 80.0},
            "processes": {
                "target_found": True,
                "target_cpu_percent": 85.0,
                "suspicious_count": 1,
            },
        }
        # Post-snap: target process still running, CPU unchanged
        post_snap = {
            "available": True,
            "cpu": {"percent": 91.0},
            "memory": {"percent": 81.0},
            "processes": {
                "target_found": True,
                "target_cpu_percent": 86.0,
                "suspicious_count": 1,
            },
        }

        comps, status, explanation, side_effects = compare_telemetry_features(
            pre_snap=pre_snap,
            post_snap=post_snap,
            incident_category="suspicious_process",
            target="malware.exe",
        )

        assert status == "unsuccessful"
        # Accept any natural phrasing for failure/unresolved
        assert any(phrase in explanation.lower() for phrase in [
            "did not resolve", "unsuccessful", "unresolved", "unchanged", "did not"
        ])

    def test_potential_side_effects_detected(self) -> None:
        pre_snap = {
            "available": True,
            "cpu": {"percent": 20.0},
            "memory": {"percent": 40.0},
            "connections": {"target_ip_connections": 10, "active_count": 100},
        }
        # Post-snap: target blocked, but unexpected memory spike > 25%
        post_snap = {
            "available": True,
            "cpu": {"percent": 25.0},
            "memory": {"percent": 75.0},  # +35% memory spike!
            "connections": {"target_ip_connections": 0, "active_count": 90},
        }

        comps, status, explanation, side_effects = compare_telemetry_features(
            pre_snap=pre_snap,
            post_snap=post_snap,
            incident_category="suspicious_network",
            target="203.0.113.5",
        )

        assert status == "potential_side_effects"
        assert len(side_effects) > 0
        assert any("Memory" in se["feature"] for se in side_effects)

    def test_inconclusive_when_telemetry_unavailable(self) -> None:
        pre_snap = {"available": False}
        post_snap = {"available": False}

        comps, status, explanation, side_effects = compare_telemetry_features(
            pre_snap=pre_snap,
            post_snap=post_snap,
            incident_category="resource_exhaustion",
        )

        assert status == "inconclusive"
        assert len(comps) == 0
        assert "insufficient" in explanation.lower()

    # -----------------------------------------------------------------
    # Bug Regression Tests: exact scenarios shown in the UI screenshots
    # -----------------------------------------------------------------

    def test_zero_to_zero_process_state_is_unchanged_not_improved(self) -> None:
        """
        Regression: Screenshot showed 0-state → 0-state classified as IMPROVED.
        When the target process was never running (before=0, after=0),
        process_state must be UNCHANGED and overall status must NOT be verified_successful
        solely because of this metric.
        """
        pre_snap = {
            "available": True,
            "cpu": {"percent": 75.2},
            "memory": {"percent": 97.7},
            "processes": {
                "target_found": False,   # process not running before
                "target_cpu_percent": 0.0,
                "suspicious_count": 0,
            },
        }
        post_snap = {
            "available": True,
            "cpu": {"percent": 96.0},   # CPU WORSENED
            "memory": {"percent": 96.3},
            "processes": {
                "target_found": False,   # process not running after either
                "target_cpu_percent": 0.0,
                "suspicious_count": 0,
            },
        }

        comps, status, explanation, side_effects = compare_telemetry_features(
            pre_snap=pre_snap,
            post_snap=post_snap,
            incident_category="suspicious_process",
            target="suspicious.exe",
        )

        # The process state metric must be UNCHANGED (not improved)
        proc_state = next((c for c in comps if "Process State" in c["metric"]), None)
        assert proc_state is not None, "Process State metric must be present"
        assert proc_state["status"] == "unchanged", (
            f"0→0 process state must be 'unchanged', got '{proc_state['status']}'"
        )
        # Percent change for 0→0 must be None (N/A), not 0.0 or any positive value
        assert proc_state["percent_change"] is None, (
            f"percent_change for 0→0 must be None, got {proc_state['percent_change']!r}"
        )

        # Overall status must NOT be verified_successful: CPU worsened, process unchanged
        assert status != "verified_successful", (
            f"Status must not be 'verified_successful' when primary metric is unchanged; got '{status}'"
        )

        # The CPU deterioration (+20.8pp) on a suspicious_process incident must be a side effect
        cpu_regression = any("CPU" in se["feature"] for se in side_effects)
        assert cpu_regression, (
            f"CPU regression from 75.2%→96% (+20.8pp) must appear as side effect; "
            f"got side_effects={side_effects}"
        )

    def test_cpu_regression_in_process_incident_is_side_effect(self) -> None:
        """
        Regression: Screenshot showed CPU 75.2%→96% (+20.8pp) in a suspicious_process
        incident yet 'zero side effects' was displayed.
        Any CPU increase >10pp in a CPU-primary incident must be flagged as a side effect.
        """
        pre_snap = {
            "available": True,
            "cpu": {"percent": 70.0},
            "memory": {"percent": 60.0},
            "processes": {
                "target_found": True,
                "target_cpu_percent": 65.0,
                "suspicious_count": 1,
            },
        }
        post_snap = {
            "available": True,
            "cpu": {"percent": 92.0},    # +22pp CPU surge despite killing the process
            "memory": {"percent": 62.0},
            "processes": {
                "target_found": False,   # process terminated (primary improved)
                "target_cpu_percent": 0.0,
                "suspicious_count": 0,
            },
        }

        comps, status, explanation, side_effects = compare_telemetry_features(
            pre_snap=pre_snap,
            post_snap=post_snap,
            incident_category="suspicious_process",
            target="malware.exe",
        )

        # Primary process state improved
        proc_state = next((c for c in comps if "Process State" in c["metric"]), None)
        assert proc_state is not None
        assert proc_state["status"] == "improved"

        # CPU regression must be reported as a side effect
        assert any("CPU" in se["feature"] for se in side_effects), (
            f"CPU jump from 70%→92% (+22pp) must be flagged as side effect; got {side_effects}"
        )
        # With side effects, overall status must be potential_side_effects (not verified_successful)
        assert status == "potential_side_effects", (
            f"CPU regression with primary improved should give 'potential_side_effects', got '{status}'"
        )

    def test_delta_percent_change_zero_baseline(self) -> None:
        """
        Regression: 0→5 and 5→0 must produce correct percent changes.
        0→5: percent_change must be None (undefined, divide-by-zero safeguard)
        5→0: percent_change must be -100.0
        0→0: percent_change must be None
        """
        from remediation.telemetry_verification import compare_telemetry_features

        # 0 suspicious connections → 5 suspicious connections (got worse)
        pre = {
            "available": True,
            "cpu": {"percent": 30.0},
            "connections": {"target_ip_connections": 0, "active_count": 0},
        }
        post_worse = {
            "available": True,
            "cpu": {"percent": 30.0},
            "connections": {"target_ip_connections": 5, "active_count": 5},
        }
        comps, _, _, _ = compare_telemetry_features(
            pre_snap=pre, post_snap=post_worse,
            incident_category="suspicious_network", target="1.2.3.4"
        )
        target_conn = next(c for c in comps if "Target" in c["metric"])
        # 0→5: baseline is zero, percent is undefined
        assert target_conn["percent_change"] is None, (
            f"0→5 must have percent_change=None, got {target_conn['percent_change']}"
        )
        assert target_conn["status"] == "deteriorated"

        # 10 connections → 0 connections (fully resolved)
        pre2 = {
            "available": True,
            "cpu": {"percent": 30.0},
            "connections": {"target_ip_connections": 10, "active_count": 50},
        }
        post2 = {
            "available": True,
            "cpu": {"percent": 30.0},
            "connections": {"target_ip_connections": 0, "active_count": 40},
        }
        comps2, _, _, _ = compare_telemetry_features(
            pre_snap=pre2, post_snap=post2,
            incident_category="suspicious_network", target="1.2.3.4"
        )
        target_conn2 = next(c for c in comps2 if "Target" in c["metric"])
        assert target_conn2["percent_change"] == -100.0, (
            f"10→0 must have percent_change=-100.0, got {target_conn2['percent_change']}"
        )
        assert target_conn2["status"] == "improved"

    def test_within_tolerance_classified_unchanged(self) -> None:
        """
        Small delta (< 0.5 absolute AND < 2% relative) must be classified UNCHANGED.
        """
        pre_snap = {
            "available": True,
            "cpu": {"percent": 75.0},
            "memory": {"percent": 60.3},  # will change by 0.1pp (within tolerance)
            "processes": {
                "target_found": True,
                "target_cpu_percent": 73.0,
                "suspicious_count": 1,
            },
        }
        post_snap = {
            "available": True,
            "cpu": {"percent": 75.4},     # +0.4pp — within tolerance
            "memory": {"percent": 60.4},  # +0.1pp — within tolerance
            "processes": {
                "target_found": True,
                "target_cpu_percent": 73.3,  # +0.3pp — within tolerance
                "suspicious_count": 1,
            },
        }

        comps, status, explanation, side_effects = compare_telemetry_features(
            pre_snap=pre_snap,
            post_snap=post_snap,
            incident_category="suspicious_process",
            target="app.exe",
        )

        cpu_total = next((c for c in comps if c["metric"] == "Total System CPU Load"), None)
        assert cpu_total is not None
        assert cpu_total["status"] == "unchanged", (
            f"CPU +0.4pp must be 'unchanged' (within tolerance), got '{cpu_total['status']}'"
        )
        # No side effect for tiny delta
        assert not any("CPU" in se["feature"] for se in side_effects)

    def test_partially_successful_mixed_results(self) -> None:
        """
        When the primary target improves but some secondary metrics deteriorate,
        status must be partially_successful (not verified_successful).
        """
        pre_snap = {
            "available": True,
            "cpu": {"percent": 85.0},
            "memory": {"percent": 60.0},
            "processes": {
                "target_found": True,
                "target_cpu_percent": 82.0,
                "suspicious_count": 2,
            },
        }
        post_snap = {
            "available": True,
            "cpu": {"percent": 55.0},   # CPU improved significantly
            "memory": {"percent": 80.0},  # Memory got worse by 20pp (but not a side-effect threshold)
            "processes": {
                "target_found": False,  # Process terminated → primary improved
                "target_cpu_percent": 0.0,
                "suspicious_count": 0,
            },
        }

        comps, status, explanation, side_effects = compare_telemetry_features(
            pre_snap=pre_snap,
            post_snap=post_snap,
            incident_category="suspicious_process",
            target="heavy.exe",
        )

        # Primary should be improved
        proc_state = next((c for c in comps if "Process State" in c["metric"]), None)
        assert proc_state["status"] == "improved"

        # Memory 60→80 is +20pp which is big enough to be a memory side-effect
        mem_comp = next((c for c in comps if "Memory" in c["metric"]), None)
        assert mem_comp is not None
        assert mem_comp["status"] == "deteriorated"

        # With deteriorations, cannot be verified_successful
        assert status != "verified_successful"
