"""Evaluation module for ARGUS AI.

Provides synthetic evaluation datasets, adversarial variants, metrics calculation,
proxy overhead benchmarking, and end-to-end evaluation runner.
"""

from argus_ai.evaluation.dataset import EvaluationDataset, EvaluationItem, load_default_dataset
from argus_ai.evaluation.metrics import (
    ClassificationMetrics,
    EvaluationReport,
    LatencyMetrics,
    ProxyOverheadMetrics,
    calculate_classification_metrics,
    calculate_latency_metrics,
    calculate_proxy_overhead,
)
from argus_ai.evaluation.runner import EvaluationRunner

__all__ = [
    "ClassificationMetrics",
    "EvaluationDataset",
    "EvaluationItem",
    "EvaluationReport",
    "EvaluationRunner",
    "LatencyMetrics",
    "ProxyOverheadMetrics",
    "calculate_classification_metrics",
    "calculate_latency_metrics",
    "calculate_proxy_overhead",
    "load_default_dataset",
]
