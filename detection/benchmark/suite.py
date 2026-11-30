"""
detection/benchmark/suite.py
=============================
Orchestrates end-to-end execution of the 6-model anomaly detection benchmarking study.
Supports both Windows 10 and Windows 7 ToN_IoT datasets with strict train/val/test isolation.
"""
from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import numpy as np
import pandas as pd

from config.settings import settings
from data_pipeline.preprocessor import TelemetryPreprocessor
from detection.benchmark.evaluator import evaluate_model_predictions
from detection.benchmark.insights import generate_research_insights
from detection.benchmark.models import create_model_registry

logger = logging.getLogger("detection.benchmark.suite")

BENCHMARK_RESULTS_PATH = settings.models_dir / "six_model_benchmark_results.json"

DATASET_PATHS = {
    "windows10": settings.data_raw_dir / "train_test" / "Train_Test_Windows_10.csv",
    "windows7": settings.data_raw_dir / "train_test" / "Train_Test_Windows_7.csv",
}


class BenchmarkSuite:
    """Manages multi-model training, threshold calibration, and comparative evaluation."""

    def __init__(self, seed: int = 42) -> None:
        self.seed = seed

    def load_and_preprocess(
        self,
        dataset_name: str = "windows10",
        test_fraction: float = 0.20,
    ) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, List[str]]:
        """
        Loads raw dataset, performs stratified split, fits scaler ONLY on normal train data.
        Returns:
            X_train_normal: Scaled normal training samples
            X_val_normal: Scaled normal validation samples (for threshold calibration)
            X_test_scaled: Scaled test samples (contains both normal and anomalies)
            y_test: Ground-truth test labels (0=normal, 1=anomaly)
            attack_types_test: Attack category strings for test set
            feature_cols: List of selected feature names
        """
        path = DATASET_PATHS.get(dataset_name)
        if not path or not path.exists():
            raise FileNotFoundError(f"Dataset '{dataset_name}' not found at: {path}")

        logger.info(f"Loading benchmark dataset: {dataset_name} ({path})")
        df = pd.read_csv(path, low_memory=False)

        label_col = "label"
        type_col = "type" if "type" in df.columns else None

        preprocessor = TelemetryPreprocessor(scaler_type="minmax")
        X_train_norm_all, X_test_scaled, y_train_norm, y_test, feature_cols = preprocessor.fit_transform(
            df,
            label_col=label_col,
            type_col=type_col,
            train_normal_only=True,
            test_size=test_fraction,
            random_state=self.seed,
            auto_save=False,
        )

        # Split normal train into train (90%) and validation holdout (10%) for threshold calibration
        n_val = max(100, int(len(X_train_norm_all) * 0.10))
        rng = np.random.default_rng(self.seed)
        shuffled_idx = rng.permutation(len(X_train_norm_all))
        val_idx = shuffled_idx[:n_val]
        train_idx = shuffled_idx[n_val:]

        X_train_normal = X_train_norm_all[train_idx]
        X_val_normal = X_train_norm_all[val_idx]

        # Extract attack types aligned with test split
        attack_types_test = None
        if type_col and type_col in df.columns:
            from sklearn.model_selection import train_test_split as _skl_split
            _, test_df_raw = _skl_split(
                df,
                test_size=test_fraction,
                stratify=df[label_col],
                random_state=self.seed,
            )
            attack_types_test = test_df_raw[type_col].values

        logger.info(
            f"Preprocessed {dataset_name}: Train Normal={len(X_train_normal)}, "
            f"Val Normal={len(X_val_normal)}, Test={len(X_test_scaled)} ({int(y_test.sum())} attacks)"
        )
        return X_train_normal, X_val_normal, X_test_scaled, y_test, attack_types_test, feature_cols

    def run_benchmark(
        self,
        dataset_name: str = "windows10",
        progress_callback: Optional[Callable[[str, int, str], None]] = None,
    ) -> Dict[str, Any]:
        """
        Executes full benchmark suite across all six models on the specified dataset.
        """
        t_start = time.time()
        logger.info(f"Starting 6-Model Anomaly Detection Benchmark on {dataset_name}...")

        if progress_callback:
            progress_callback("loading_data", 10, f"Loading and preprocessing {dataset_name} dataset...")

        X_train, X_val, X_test, y_test, attack_types, feature_cols = self.load_and_preprocess(dataset_name)

        models = create_model_registry(seed=self.seed)
        total_models = len(models)
        results: List[Dict[str, Any]] = []

        for idx, model in enumerate(models):
            step_progress = int(15 + ((idx) / total_models) * 75)
            logger.info(f"[{idx+1}/{total_models}] Training and evaluating: {model.name}...")

            if progress_callback:
                progress_callback(
                    "evaluating_model",
                    step_progress,
                    f"Training and evaluating model {idx+1}/{total_models}: {model.name} ({model.category})...",
                )

            # 1. Fit on normal training data
            model.fit(X_train, val_data=X_val)

            # 2. Calibrate threshold on normal validation holdout (no test leakage)
            model.calibrate_threshold(X_val, percentile=95.0)

            # 3. Measure inference latency
            model.benchmark_latency(X_test, n_iterations=3)

            # 4. Score test set and compute metrics
            test_scores = model.score_samples(X_test)
            op_meta = model.get_operational_metadata()

            metrics = evaluate_model_predictions(
                model_name=model.name,
                category=model.category,
                y_true=y_test,
                scores=test_scores,
                threshold=model.threshold,
                attack_types=attack_types,
                operational_metadata=op_meta,
            )
            metrics["description"] = model.description
            results.append(metrics)

        # 5. Generate research insights and overall recommendations
        if progress_callback:
            progress_callback("generating_insights", 92, "Synthesizing research insights and production trade-offs...")

        insights = generate_research_insights(results, dataset_name=dataset_name)

        benchmark_report = {
            "dataset_name": dataset_name,
            "evaluated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "total_models": total_models,
            "feature_dim": len(feature_cols),
            "test_samples": len(y_test),
            "true_anomalies": int(y_test.sum()),
            "normal_samples": int((y_test == 0).sum()),
            "elapsed_seconds": round(time.time() - t_start, 2),
            "models": results,
            "insights": insights,
        }

        # 6. Persist to JSON file
        self.save_results_to_file(dataset_name, benchmark_report)

        if progress_callback:
            progress_callback("completed", 100, "Benchmarking study successfully completed.")

        logger.info(f"Benchmarking complete in {benchmark_report['elapsed_seconds']}s.")
        return benchmark_report

    @staticmethod
    def save_results_to_file(dataset_name: str, report: Dict[str, Any]) -> None:
        """Save results to models/six_model_benchmark_results.json."""
        existing: Dict[str, Any] = {}
        if BENCHMARK_RESULTS_PATH.exists():
            try:
                with open(BENCHMARK_RESULTS_PATH, "r", encoding="utf-8") as f:
                    existing = json.load(f)
            except Exception:
                existing = {}

        existing[dataset_name] = report
        with open(BENCHMARK_RESULTS_PATH, "w", encoding="utf-8") as f:
            json.dump(existing, f, indent=2)
        logger.info(f"Saved benchmark report to: {BENCHMARK_RESULTS_PATH}")

    @staticmethod
    def load_results_from_file(dataset_name: str = "windows10") -> Optional[Dict[str, Any]]:
        """Load previously executed benchmark report from JSON."""
        if not BENCHMARK_RESULTS_PATH.exists():
            return None
        try:
            with open(BENCHMARK_RESULTS_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data.get(dataset_name)
        except Exception as e:
            logger.warning(f"Failed to read benchmark results file: {e}")
            return None
