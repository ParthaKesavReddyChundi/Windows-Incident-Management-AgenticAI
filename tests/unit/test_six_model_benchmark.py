"""
tests/unit/test_six_model_benchmark.py
======================================
Comprehensive test suite for the Six-Model Anomaly Detection Comparison Study.
"""
from __future__ import annotations

import numpy as np
import pytest

from detection.benchmark.models import (
    BaseBenchmarkModel,
    IsolationForestBenchmark,
    LOFBenchmark,
    OneClassSVMBenchmark,
    AutoencoderBenchmark,
    VAEBenchmark,
    DAEBenchmark,
    create_model_registry,
)
from detection.benchmark.evaluator import evaluate_model_predictions
from detection.benchmark.insights import generate_research_insights
from detection.benchmark.suite import BenchmarkSuite


class TestSixModelRegistration:
    """Verifies model registry constraints: exactly 6 models, 3 ML, 3 DL."""

    def test_exactly_six_models_registered(self) -> None:
        models = create_model_registry(seed=42)
        assert len(models) == 6

    def test_three_ml_and_three_dl_models(self) -> None:
        models = create_model_registry(seed=42)
        ml_models = [m for m in models if m.category == "machine_learning"]
        dl_models = [m for m in models if m.category == "deep_learning"]

        assert len(ml_models) == 3
        assert len(dl_models) == 3

        ml_names = [m.name for m in ml_models]
        assert "Isolation Forest" in ml_names
        assert "Local Outlier Factor" in ml_names
        assert "One-Class SVM" in ml_names

        dl_names = [m.name for m in dl_models]
        assert "Deep Autoencoder" in dl_names
        assert "Variational Autoencoder" in dl_names
        assert "Denoising Autoencoder" in dl_names

    def test_all_models_inherit_base_interface(self) -> None:
        models = create_model_registry(seed=42)
        for m in models:
            assert isinstance(m, BaseBenchmarkModel)
            assert hasattr(m, "fit")
            assert hasattr(m, "score_samples")
            assert hasattr(m, "calibrate_threshold")
            assert hasattr(m, "predict")
            assert hasattr(m, "benchmark_latency")


class TestModelExecutionAndScoring:
    """Verifies that all 6 models can train, score, calibrate thresholds, and predict."""

    @pytest.fixture
    def synthetic_data(self):
        rng = np.random.default_rng(42)
        # Normal data: N(0.3, 0.05) bounded in [0, 1]
        X_train = np.clip(rng.normal(0.3, 0.05, size=(120, 8)), 0.0, 1.0)
        X_val = np.clip(rng.normal(0.3, 0.05, size=(30, 8)), 0.0, 1.0)
        # Test: 40 normal, 20 anomalies (shifted to 0.85)
        X_test_norm = np.clip(rng.normal(0.3, 0.05, size=(40, 8)), 0.0, 1.0)
        X_test_anom = np.clip(rng.normal(0.85, 0.05, size=(20, 8)), 0.0, 1.0)
        X_test = np.vstack([X_test_norm, X_test_anom])
        y_test = np.array([0] * 40 + [1] * 20)
        return X_train, X_val, X_test, y_test

    @pytest.mark.parametrize("model_cls", [
        IsolationForestBenchmark,
        LOFBenchmark,
        OneClassSVMBenchmark,
        lambda: AutoencoderBenchmark(input_dim=8, epochs=3),
        lambda: VAEBenchmark(input_dim=8, epochs=3),
        lambda: DAEBenchmark(input_dim=8, epochs=3),
    ])
    def test_model_lifecycle(self, model_cls, synthetic_data) -> None:
        X_train, X_val, X_test, y_test = synthetic_data
        model = model_cls() if callable(model_cls) else model_cls()

        # 1. Fit on normal train
        model.fit(X_train, val_data=X_val)
        assert model.is_fitted is True
        assert model.training_time_seconds > 0

        # 2. Threshold calibration on val
        threshold = model.calibrate_threshold(X_val, percentile=90.0)
        assert isinstance(threshold, float)

        # 3. Anomaly scores
        scores = model.score_samples(X_test)
        assert len(scores) == len(X_test)

        # Verify that anomaly samples score higher on average than normal samples
        normal_scores = scores[:40]
        anomaly_scores = scores[40:]
        assert np.mean(anomaly_scores) > np.mean(normal_scores)

        # 4. Latency benchmark
        latency = model.benchmark_latency(X_test, n_iterations=2)
        assert latency > 0


class TestEvaluationAndInsights:
    """Verifies evaluation metrics calculation and dynamic research insights generation."""

    def test_evaluator_metrics_computation(self) -> None:
        y_true = np.array([0, 0, 0, 0, 1, 1, 1, 1])
        scores = np.array([0.1, 0.2, 0.15, 0.25, 0.8, 0.85, 0.9, 0.95])
        threshold = 0.5
        attack_types = np.array(["normal", "normal", "normal", "normal", "ddos", "ddos", "dos", "dos"])

        metrics = evaluate_model_predictions(
            model_name="TestModel",
            category="machine_learning",
            y_true=y_true,
            scores=scores,
            threshold=threshold,
            attack_types=attack_types,
            operational_metadata={"training_time_seconds": 1.2, "inference_latency_ms_per_1000": 8.5},
        )

        assert metrics["accuracy"] == 1.0
        assert metrics["precision"] == 1.0
        assert metrics["recall"] == 1.0
        assert metrics["f1_score"] == 1.0
        assert metrics["roc_auc"] == 1.0
        assert metrics["pr_auc"] == 1.0
        assert metrics["false_positive_rate"] == 0.0
        assert len(metrics["attack_breakdown"]) == 3

    def test_generate_research_insights(self) -> None:
        mock_results = [
            {
                "model_name": "Isolation Forest",
                "category": "machine_learning",
                "f1_score": 0.85,
                "precision": 0.82,
                "recall": 0.88,
                "roc_auc": 0.92,
                "pr_auc": 0.90,
                "false_positive_rate": 0.08,
                "inference_latency_ms_per_1000": 15.0,
                "training_time_seconds": 0.5,
                "model_size_kb": 25.0,
                "memory_mb": 12.0,
            },
            {
                "model_name": "Deep Autoencoder",
                "category": "deep_learning",
                "f1_score": 0.96,
                "precision": 0.95,
                "recall": 0.97,
                "roc_auc": 0.99,
                "pr_auc": 0.98,
                "false_positive_rate": 0.04,
                "inference_latency_ms_per_1000": 10.0,
                "training_time_seconds": 12.0,
                "model_size_kb": 45.0,
                "memory_mb": 45.0,
            },
        ]

        insights = generate_research_insights(mock_results, dataset_name="windows10")
        assert "recommendations" in insights
        assert "best_overall" in insights["recommendations"]
        assert insights["recommendations"]["best_overall"]["model_name"] == "Deep Autoencoder"
        assert len(insights["scientific_findings"]) > 0


class TestPersistentBenchmarkReport:
    """Verifies that actual measured benchmark results exist and load correctly."""

    def test_load_windows10_benchmark_results(self) -> None:
        report = BenchmarkSuite.load_results_from_file("windows10")
        assert report is not None
        assert report["dataset_name"] == "windows10"
        assert report["total_models"] == 6
        assert len(report["models"]) == 6
        assert "insights" in report
        assert "recommendations" in report["insights"]

    def test_load_windows7_benchmark_results(self) -> None:
        report = BenchmarkSuite.load_results_from_file("windows7")
        assert report is not None
        assert report["dataset_name"] == "windows7"
        assert report["total_models"] == 6
        assert len(report["models"]) == 6
        assert "insights" in report
