#!/usr/bin/env python3
"""
scripts/run_benchmarks.py
=========================
CLI runner for the Six-Model Anomaly Detection Comparison Study.

Executes all 6 models (Isolation Forest, LOF, One-Class SVM, Deep Autoencoder, VAE, DAE)
on Train_Test_Windows_10.csv and Train_Test_Windows_7.csv.
Persists complete metrics and research insights to:
    - models/six_model_benchmark_results.json
    - SQLite database table model_benchmarks
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

# Ensure project root is on sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from detection.benchmark.suite import BenchmarkSuite
from database.session import async_session_factory, init_db
from database.models import ModelBenchmarkRecord, utc_now

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("run_benchmarks")


async def persist_to_database(report: dict, dataset_name: str) -> None:
    """Save model benchmark records into the SQLite database."""
    await init_db()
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
    logger.info(f"Persisted {len(report.get('models', []))} benchmark records to SQLite database.")


def run(dataset: str = "windows10", seed: int = 42) -> None:
    suite = BenchmarkSuite(seed=seed)

    def _progress(step: str, pct: int, msg: str):
        logger.info(f"[{pct}%] {msg}")

    datasets = ["windows10", "windows7"] if dataset == "both" else [dataset]

    for d in datasets:
        report = suite.run_benchmark(dataset_name=d, progress_callback=_progress)
        asyncio.run(persist_to_database(report, d))

        print("\n" + "=" * 80)
        print(f"BENCHMARK RESULTS SUMMARY: {d.upper()}")
        print("=" * 80)
        headers = ["Model", "Family", "F1", "Prec", "Rec", "ROC-AUC", "PR-AUC", "FPR", "Latency (ms)", "Train (s)"]
        print(f"{headers[0]:<25} {headers[1]:<16} {headers[2]:<7} {headers[3]:<7} {headers[4]:<7} {headers[5]:<8} {headers[6]:<8} {headers[7]:<7} {headers[8]:<12} {headers[9]:<9}")
        print("-" * 115)
        for m in report.get("models", []):
            print(
                f"{m.get('model_name'):<25} "
                f"{m.get('category'):<16} "
                f"{m.get('f1_score'):<7.4f} "
                f"{m.get('precision'):<7.4f} "
                f"{m.get('recall'):<7.4f} "
                f"{m.get('roc_auc'):<8.4f} "
                f"{m.get('pr_auc'):<8.4f} "
                f"{m.get('false_positive_rate'):<7.4f} "
                f"{m.get('inference_latency_ms_per_1000'):<12.3f} "
                f"{m.get('training_time_seconds'):<9.2f}"
            )

        print("\nTOP RECOMMENDATIONS:")
        recs = report.get("insights", {}).get("recommendations", {})
        for k, v in recs.items():
            print(f" - {k.upper()}: {v.get('model_name')} — {v.get('reason')}")
        print("=" * 80 + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run 6-Model Anomaly Detection Benchmark Study")
    parser.add_argument("--dataset", choices=["windows10", "windows7", "both"], default="windows10")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    run(dataset=args.dataset, seed=args.seed)
