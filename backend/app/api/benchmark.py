"""
backend/app/api/benchmark.py
============================
REST API endpoints for the Six-Model Anomaly Detection Comparison Study.

Provides:
- GET  /api/benchmark/results?dataset=windows10   (Cached or latest benchmark study)
- POST /api/benchmark/run                         (Trigger background benchmark execution)
- GET  /api/benchmark/status                      (Check live benchmark execution state)
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from database.session import async_session_factory, get_db
from database.models import ModelBenchmarkRecord, utc_now
from detection.benchmark.suite import BenchmarkSuite

logger = logging.getLogger("backend.api.benchmark")

router = APIRouter()

# Global background execution state
_BENCHMARK_STATE = {
    "is_running": False,
    "current_dataset": None,
    "progress": 0,
    "step": "idle",
    "message": "Ready to execute benchmark study",
    "started_at": None,
}


async def _run_benchmark_background_worker(dataset_name: str, seed: int = 42) -> None:
    """Asynchronously runs the 6-model benchmark suite without blocking the main event loop."""
    global _BENCHMARK_STATE
    _BENCHMARK_STATE["is_running"] = True
    _BENCHMARK_STATE["current_dataset"] = dataset_name
    _BENCHMARK_STATE["progress"] = 5
    _BENCHMARK_STATE["step"] = "initializing"
    _BENCHMARK_STATE["message"] = f"Initializing 6-model benchmark suite for {dataset_name}..."
    _BENCHMARK_STATE["started_at"] = utc_now().isoformat()

    try:
        from backend.app.api.ws import manager as ws_manager
        await ws_manager.broadcast("benchmark_progress", dict(_BENCHMARK_STATE))
    except Exception:
        pass

    def _sync_progress_callback(step: str, pct: int, msg: str) -> None:
        _BENCHMARK_STATE["progress"] = pct
        _BENCHMARK_STATE["step"] = step
        _BENCHMARK_STATE["message"] = msg
        logger.info(f"Benchmark [{pct}%] {step}: {msg}")

    try:
        suite = BenchmarkSuite(seed=seed)
        loop = asyncio.get_running_loop()

        # Run CPU/GPU heavy benchmark in a separate executor thread
        report = await loop.run_in_executor(
            None,
            lambda: suite.run_benchmark(
                dataset_name=dataset_name,
                progress_callback=_sync_progress_callback,
            ),
        )

        # Persist results to SQLite database
        async with async_session_factory() as session:
            for m in report.get("models", []):
                rec = ModelBenchmarkRecord(
                    dataset_name=dataset_name,
                    model_name=m.get("model_name", "Unknown"),
                    model_family=m.get("category", "machine_learning"),
                    evaluated_at=utc_now(),
                    accuracy=m.get("accuracy", 0.0),
                    precision=m.get("precision", 0.0),
                    recall=m.get("recall", 0.0),
                    f1_score=m.get("f1_score", 0.0),
                    roc_auc=m.get("roc_auc", 0.0),
                    pr_auc=m.get("pr_auc", 0.0),
                    false_positive_rate=m.get("false_positive_rate", 0.0),
                    threshold=m.get("threshold", 0.0),
                    training_time_seconds=m.get("training_time_seconds", 0.0),
                    inference_latency_ms=m.get("inference_latency_ms_per_1000", 0.0),
                    model_size_kb=m.get("model_size_kb", 0.0),
                    memory_mb=m.get("memory_mb", 0.0),
                    confusion_matrix=m.get("confusion_matrix", {}),
                    attack_breakdown=m.get("attack_breakdown", []),
                    hyperparameters={"description": m.get("description", "")},
                    metadata_info={"total_test_samples": m.get("total_test_samples", 0)},
                )
                session.add(rec)
            await session.commit()

        _BENCHMARK_STATE["is_running"] = False
        _BENCHMARK_STATE["progress"] = 100
        _BENCHMARK_STATE["step"] = "completed"
        _BENCHMARK_STATE["message"] = f"Benchmark study for {dataset_name} completed successfully."

        try:
            from backend.app.api.ws import manager as ws_manager
            await ws_manager.broadcast("benchmark_completed", {
                "dataset_name": dataset_name,
                "elapsed_seconds": report.get("elapsed_seconds"),
                "insights": report.get("insights"),
            })
        except Exception:
            pass

    except Exception as e:
        logger.error(f"Benchmark execution failed: {e}", exc_info=True)
        _BENCHMARK_STATE["is_running"] = False
        _BENCHMARK_STATE["step"] = "failed"
        _BENCHMARK_STATE["message"] = f"Benchmark run error: {str(e)}"
        try:
            from backend.app.api.ws import manager as ws_manager
            await ws_manager.broadcast("benchmark_failed", {"error": str(e)})
        except Exception:
            pass


@router.get("/status")
async def get_benchmark_status() -> Dict[str, Any]:
    """Return the live execution state of the benchmark runner."""
    return dict(_BENCHMARK_STATE)


@router.get("/results")
async def get_benchmark_results(
    dataset: str = Query("windows10", pattern="^(windows10|windows7)$"),
) -> Dict[str, Any]:
    """
    Retrieve stored benchmark study results for the specified dataset.
    Loads persistent report from disk.
    """
    report = BenchmarkSuite.load_results_from_file(dataset)
    if not report:
        raise HTTPException(
            status_code=404,
            detail=f"No benchmark results found for dataset '{dataset}'. Trigger a benchmark run via POST /api/benchmark/run."
        )
    return report


@router.post("/run")
async def start_benchmark(
    background_tasks: BackgroundTasks,
    dataset: str = Query("windows10", pattern="^(windows10|windows7)$"),
    seed: int = Query(default=42),
) -> Dict[str, Any]:
    """
    Trigger the Six-Model Anomaly Detection Comparison Study on the specified dataset.
    Runs asynchronously in a background worker without freezing the API or detection loop.
    """
    global _BENCHMARK_STATE
    if _BENCHMARK_STATE["is_running"]:
        return {
            "status": "already_running",
            "message": f"Benchmark is already in progress for '{_BENCHMARK_STATE['current_dataset']}'.",
            "state": dict(_BENCHMARK_STATE),
        }

    background_tasks.add_task(_run_benchmark_background_worker, dataset, seed)
    return {
        "status": "started",
        "dataset": dataset,
        "message": f"Benchmark study started for '{dataset}'. Progress will be streamed via WebSockets.",
    }
