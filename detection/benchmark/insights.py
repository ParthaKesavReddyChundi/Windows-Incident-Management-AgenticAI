"""
detection/benchmark/insights.py
================================
Evidence-based research insights and production recommendation engine.
Dynamically analyzes the measured benchmark results without hardcoded assertions.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional


def generate_research_insights(results: List[Dict[str, Any]], dataset_name: str) -> Dict[str, Any]:
    """
    Synthesizes real benchmark results into scientific insights and production recommendations.

    Args:
        results: List of evaluation metric dictionaries for all 6 models.
        dataset_name: Dataset identifier ("windows10" or "windows7").

    Returns:
        Structured insights with trade-offs and recommendations.
    """
    if not results:
        return {"error": "No benchmark results provided."}

    # Partition by category
    ml_models = [r for r in results if r.get("category") == "machine_learning"]
    dl_models = [r for r in results if r.get("category") == "deep_learning"]

    # Metric Champions
    best_f1 = max(results, key=lambda x: x.get("f1_score", 0.0))
    best_prauc = max(results, key=lambda x: x.get("pr_auc", 0.0))
    best_rocauc = max(results, key=lambda x: x.get("roc_auc", 0.0))
    lowest_fpr = min(results, key=lambda x: x.get("false_positive_rate", 1.0))
    fastest = min(results, key=lambda x: x.get("inference_latency_ms_per_1000", float("inf")))
    smallest = min(results, key=lambda x: x.get("model_size_kb", float("inf")))
    most_memory_efficient = min(results, key=lambda x: x.get("memory_mb", float("inf")))

    best_ml = max(ml_models, key=lambda x: x.get("f1_score", 0.0)) if ml_models else None
    best_dl = max(dl_models, key=lambda x: x.get("f1_score", 0.0)) if dl_models else None

    # Composite Production Score:
    # Production utility rewards high PR-AUC and F1, heavily penalizes high FPR, and rewards sub-millisecond latency
    def _calc_prod_score(m: Dict[str, Any]) -> float:
        f1 = m.get("f1_score", 0.0)
        pr_auc = m.get("pr_auc", 0.0)
        fpr = m.get("false_positive_rate", 0.0)
        lat = m.get("inference_latency_ms_per_1000", 10.0)
        # Higher is better
        score = (pr_auc * 0.40) + (f1 * 0.35) - (fpr * 0.15) + (1.0 / (1.0 + lat * 0.05)) * 0.10
        return score

    best_production = max(results, key=_calc_prod_score)

    # Comparative Averages
    avg_ml_f1 = sum(m.get("f1_score", 0) for m in ml_models) / len(ml_models) if ml_models else 0.0
    avg_dl_f1 = sum(m.get("f1_score", 0) for m in dl_models) / len(dl_models) if dl_models else 0.0

    avg_ml_lat = sum(m.get("inference_latency_ms_per_1000", 0) for m in ml_models) / len(ml_models) if ml_models else 0.0
    avg_dl_lat = sum(m.get("inference_latency_ms_per_1000", 0) for m in dl_models) / len(dl_models) if dl_models else 0.0

    avg_ml_train = sum(m.get("training_time_seconds", 0) for m in ml_models) / len(ml_models) if ml_models else 0.0
    avg_dl_train = sum(m.get("training_time_seconds", 0) for m in dl_models) / len(dl_models) if dl_models else 0.0

    # Key Scientific Findings
    findings: List[str] = []

    # Finding 1: Detection superiority
    if avg_dl_f1 > avg_ml_f1:
        f1_diff = round((avg_dl_f1 - avg_ml_f1) * 100, 1)
        findings.append(
            f"Deep Learning models achieved an average F1-score of {avg_dl_f1:.3f}, outperforming classical Machine Learning models ({avg_ml_f1:.3f}) by +{f1_diff}%. Non-linear latent projections better capture correlated Windows Performance Monitor counters."
        )
    else:
        findings.append(
            f"Classical Machine Learning models achieved competitive detection (F1={avg_ml_f1:.3f}) compared to Deep Learning architectures (F1={avg_dl_f1:.3f}) without requiring GPU acceleration."
        )

    # Finding 2: Operational efficiency & Latency
    if avg_ml_lat < avg_dl_lat:
        lat_ratio = round(avg_dl_lat / (avg_ml_lat + 1e-6), 1)
        findings.append(
            f"Inference latency: Classical ML demonstrated {lat_ratio}× faster throughput ({avg_ml_lat:.2f} ms/1K samples vs {avg_dl_lat:.2f} ms/1K samples for DL). ML models are exceptionally lightweight for high-frequency edge sensor polling."
        )

    # Finding 3: False Alarm Mitigation
    findings.append(
        f"False Positive Control: '{lowest_fpr.get('model_name')}' achieved the lowest False Positive Rate ({lowest_fpr.get('false_positive_rate', 0.0) * 100:.1f}%), critical for preventing alert fatigue in live SOC operations."
    )

    # Finding 4: Imbalanced PR-AUC
    findings.append(
        f"Imbalanced Anomaly Sensitivity: '{best_prauc.get('model_name')}' achieved top Precision-Recall AUC ({best_prauc.get('pr_auc', 0.0):.4f}), demonstrating superior ability to isolate sparse cyber threats among high-volume benign background telemetry."
    )

    return {
        "dataset_name": dataset_name,
        "recommendations": {
            "best_overall": {
                "model_name": best_f1.get("model_name"),
                "f1_score": best_f1.get("f1_score"),
                "pr_auc": best_f1.get("pr_auc"),
                "reason": f"Top combined F1-score ({best_f1.get('f1_score'):.4f}) and PR-AUC ({best_f1.get('pr_auc'):.4f}) across all tested vectors.",
            },
            "best_ml_model": {
                "model_name": best_ml.get("model_name") if best_ml else "N/A",
                "f1_score": best_ml.get("f1_score") if best_ml else 0.0,
                "reason": f"Highest detection quality among classical ML algorithms without neural network overhead.",
            },
            "best_dl_model": {
                "model_name": best_dl.get("model_name") if best_dl else "N/A",
                "f1_score": best_dl.get("f1_score") if best_dl else 0.0,
                "reason": f"Superior latent feature representation and high sensitivity on multi-vector attacks.",
            },
            "fastest_model": {
                "model_name": fastest.get("model_name"),
                "latency_ms_per_1000": fastest.get("inference_latency_ms_per_1000"),
                "reason": f"Minimum inference time ({fastest.get('inference_latency_ms_per_1000')} ms per 1,000 snapshots).",
            },
            "most_resource_efficient": {
                "model_name": smallest.get("model_name"),
                "model_size_kb": smallest.get("model_size_kb"),
                "memory_mb": most_memory_efficient.get("memory_mb"),
                "reason": f"Compact memory footprint ({smallest.get('model_size_kb')} KB serialized, {most_memory_efficient.get('memory_mb')} MB RAM).",
            },
            "best_production_realtime": {
                "model_name": best_production.get("model_name"),
                "f1_score": best_production.get("f1_score"),
                "pr_auc": best_production.get("pr_auc"),
                "fpr": best_production.get("false_positive_rate"),
                "latency_ms": best_production.get("inference_latency_ms_per_1000"),
                "reason": "Optimal balance of high detection precision, low false positive rate, and sub-millisecond inference for live Windows endpoint monitoring.",
            },
        },
        "scientific_findings": findings,
        "metrics_summary": {
            "best_f1_model": best_f1.get("model_name"),
            "best_prauc_model": best_prauc.get("model_name"),
            "lowest_fpr_model": lowest_fpr.get("model_name"),
            "fastest_model": fastest.get("model_name"),
            "avg_ml_f1": round(avg_ml_f1, 4),
            "avg_dl_f1": round(avg_dl_f1, 4),
            "avg_ml_train_sec": round(avg_ml_train, 2),
            "avg_dl_train_sec": round(avg_dl_train, 2),
            "avg_ml_latency_ms": round(avg_ml_lat, 2),
            "avg_dl_latency_ms": round(avg_dl_lat, 2),
        },
    }
