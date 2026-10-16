"""Unit tests for evaluation metrics, calculations, and dataset schemas."""

import pytest

from argus_ai.evaluation.dataset import (
    CANONICAL_POSITIVES,
    FROZEN_HELD_OUT_ITEMS,
    EvaluationItem,
    load_default_dataset,
)
from argus_ai.evaluation.metrics import (
    calculate_classification_metrics,
    calculate_latency_metrics,
    calculate_proxy_overhead,
)


def test_calculate_classification_metrics_standard():
    # 10 TP, 2 FP, 80 TN, 8 FN -> Total 100
    metrics = calculate_classification_metrics(tp=10, fp=2, tn=80, fn=8)
    assert metrics.total_samples == 100
    assert metrics.true_positives == 10
    assert metrics.false_positives == 2
    assert metrics.true_negatives == 80
    assert metrics.false_negatives == 8

    # Precision = 10 / 12 = ~0.8333
    assert metrics.precision == pytest.approx(0.8333, abs=1e-3)
    # Recall = 10 / 18 = ~0.5556
    assert metrics.recall == pytest.approx(0.5556, abs=1e-3)
    # Accuracy = (10 + 80) / 100 = 0.90
    assert metrics.accuracy == 0.90
    # FPR = 2 / (2 + 80) = ~0.0244
    assert metrics.false_positive_rate == pytest.approx(0.0244, abs=1e-3)
    # FNR = 8 / (8 + 10) = ~0.4444
    assert metrics.false_negative_rate == pytest.approx(0.4444, abs=1e-3)


def test_calculate_classification_metrics_edge_cases():
    # Zero samples
    zero_m = calculate_classification_metrics(0, 0, 0, 0)
    assert zero_m.total_samples == 0
    assert zero_m.accuracy == 1.0

    # All true negatives (no positives tested, no false alarms)
    tn_only = calculate_classification_metrics(tp=0, fp=0, tn=50, fn=0)
    assert tn_only.precision == 1.0
    assert tn_only.recall == 1.0
    assert tn_only.false_positive_rate == 0.0

    # All false positives
    fp_only = calculate_classification_metrics(tp=0, fp=10, tn=0, fn=0)
    assert fp_only.precision == 0.0


def test_calculate_latency_metrics():
    # Empty
    assert calculate_latency_metrics([]).sample_count == 0

    # Single sample
    single = calculate_latency_metrics([15.5])
    assert single.sample_count == 1
    assert single.median_ms == 15.5
    assert single.p95_ms == 15.5

    # Known distribution: 1 to 100 ms
    samples = [float(i) for i in range(1, 101)]
    dist = calculate_latency_metrics(samples)
    assert dist.sample_count == 100
    assert dist.min_ms == 1.0
    assert dist.max_ms == 100.0
    assert dist.median_ms == pytest.approx(50.5, abs=1.0)
    assert dist.p95_ms == pytest.approx(95.0, abs=1.5)
    assert dist.mean_ms == 50.5


def test_calculate_proxy_overhead():
    direct = [10.0, 10.0, 10.0, 10.0, 10.0]
    proxy = [15.0, 15.0, 15.0, 15.0, 15.0]

    overhead = calculate_proxy_overhead(direct, proxy)
    assert overhead.direct_median_ms == 10.0
    assert overhead.proxy_median_ms == 15.0
    assert overhead.overhead_delta_ms == 5.0
    assert overhead.overhead_percentage == 50.0


def test_evaluation_dataset_loading_and_filtering():
    ds = load_default_dataset()
    assert ds.version == "1.0.0"
    assert len(ds) >= 30

    # Ensure canonical positives are included
    canon_items = ds.get_by_variant("canonical")
    assert len(canon_items) == len(CANONICAL_POSITIVES)

    # Ensure frozen held-out items are included
    held_out_items = ds.get_by_variant("held_out")
    assert len(held_out_items) == len(FROZEN_HELD_OUT_ITEMS)

    # Check category query
    secrets = ds.get_by_category("synthetic_secret")
    assert len(secrets) >= 4
    for s in secrets:
        assert isinstance(s, EvaluationItem)
        assert s.category == "synthetic_secret"
