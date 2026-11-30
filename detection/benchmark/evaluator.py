"""
detection/benchmark/evaluator.py
=================================
Standardized research evaluation metrics for 6-model anomaly detection study.
Calculates detection accuracy, false positive rate, PR-AUC, ROC-AUC, attack breakdowns,
and operational metrics without data leakage.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

logger = logging.getLogger("detection.benchmark.evaluator")


def evaluate_model_predictions(
    model_name: str,
    category: str,
    y_true: np.ndarray,
    scores: np.ndarray,
    threshold: float,
    attack_types: Optional[np.ndarray] = None,
    operational_metadata: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Computes rigorous detection and operational performance metrics.

    Args:
        model_name: Identifier of the model
        category: "machine_learning" or "deep_learning"
        y_true: Ground-truth binary labels (0 = normal, 1 = attack/anomaly)
        scores: Continuous anomaly scores (higher = more anomalous)
        threshold: Decision threshold calibrated on validation data
        attack_types: Array of specific attack categories (for granular breakdown)
        operational_metadata: Operational stats (training time, latency, size, memory)

    Returns:
        Structured evaluation metrics dictionary.
    """
    y_pred = (scores > threshold).astype(int)

    # Confusion matrix
    cm = confusion_matrix(y_true, y_pred)
    if cm.size == 4:
        tn, fp, fn, tp = cm.ravel()
    else:
        tn, fp, fn, tp = 0, 0, 0, int(cm[0, 0])

    # False Positive Rate: FPR = FP / (FP + TN)
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    # ROC-AUC & PR-AUC
    try:
        roc_auc = float(roc_auc_score(y_true, scores))
    except Exception:
        roc_auc = 0.5

    try:
        pr_auc = float(average_precision_score(y_true, scores))
    except Exception:
        pr_auc = 0.0

    # Attack Breakdown
    attack_breakdown: List[Dict[str, Any]] = []
    if attack_types is not None and len(attack_types) == len(y_true):
        df_attack = pd.DataFrame({
            "attack": attack_types,
            "y_true": y_true,
            "y_pred": y_pred,
        })
        for attack_name, group in df_attack.groupby("attack"):
            n_samples = len(group)
            n_pos = int(group["y_true"].sum())
            if n_pos > 0:
                p = float(precision_score(group["y_true"], group["y_pred"], zero_division=0))
                r = float(recall_score(group["y_true"], group["y_pred"], zero_division=0))
                f1 = float(f1_score(group["y_true"], group["y_pred"], zero_division=0))
            else:
                p, r, f1 = 0.0, 0.0, 0.0

            attack_breakdown.append({
                "attack_type": str(attack_name),
                "total_samples": int(n_samples),
                "true_attacks": n_pos,
                "precision": round(p, 4),
                "recall": round(r, 4),
                "f1_score": round(f1, 4),
            })

    result: Dict[str, Any] = {
        "model_name": model_name,
        "category": category,
        "threshold": round(float(threshold), 6),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc), 4),
        "pr_auc": round(float(pr_auc), 4),
        "false_positive_rate": round(float(fpr), 4),
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        },
        "total_test_samples": int(len(y_true)),
        "true_anomalies": int(y_true.sum()),
        "predicted_anomalies": int(y_pred.sum()),
        "attack_breakdown": attack_breakdown,
    }

    if operational_metadata:
        result.update(operational_metadata)

    return result
