"""Unit tests for EvaluationRunner methods and benchmark execution."""

import pytest

from argus_ai.evaluation.runner import EvaluationRunner


@pytest.fixture
def runner() -> EvaluationRunner:
    return EvaluationRunner()


def test_evaluate_detection_accuracy(runner: EvaluationRunner):
    global_m, cat_m, var_m = runner.evaluate_detection()

    assert global_m.total_samples >= 30
    assert global_m.total_samples >= 30
    assert global_m.true_positives >= 8
    assert global_m.true_negatives >= 15
    # False positives on near-miss / clean benign must be 0
    assert global_m.false_positives == 0
    assert global_m.precision == 1.0

    # Canonical variant must achieve 100% recall
    assert "canonical" in var_m
    assert var_m["canonical"].recall == 1.0

    # Adversarial variants should be separated
    assert "case_variation" in var_m
    assert "spacing_split" in var_m
    assert "encoded_marker" in var_m
    assert "unicode_lookalike" in var_m


def test_measure_analysis_latency(runner: EvaluationRunner):
    latency = runner.measure_analysis_latency(iterations=10)
    assert latency.sample_count == 10
    assert latency.min_ms > 0.0
    assert latency.median_ms >= latency.min_ms
    assert latency.max_ms >= latency.median_ms
    assert latency.mean_ms > 0.0


def test_measure_inspection_coverage(runner: EvaluationRunner):
    cov = runner.measure_inspection_coverage()
    assert cov.total_requests == 5
    assert cov.inspected_count == 1
    assert cov.metadata_only_count == 1
    assert cov.unsupported_protocol_count == 1
    assert cov.unsupported_content_type_count == 1
    assert cov.body_too_large_count == 1
    assert cov.inspection_coverage_pct == 20.0


def test_measure_document_extraction(runner: EvaluationRunner):
    doc = runner.measure_document_extraction()
    assert doc.pdf_tested == 1
    assert doc.pdf_succeeded == 1
    assert doc.pdf_success_rate_pct == 100.0

    assert doc.docx_tested == 1
    assert doc.docx_succeeded == 1
    assert doc.docx_success_rate_pct == 100.0

    assert doc.bomb_caps_tested == 1
    assert doc.bomb_caps_enforced == 1


def test_measure_agent_reliability(runner: EvaluationRunner):
    rel = runner.measure_agent_reliability()
    assert rel.total_agent_executions == 35  # 5 requests * 7 agents
    assert rel.healthy_executions == 25
    assert rel.skipped_executions == 10
    assert rel.timeout_executions == 0
    assert rel.failure_executions == 0
    assert rel.timeout_rate_pct == 0.0
    assert rel.failure_rate_pct == 0.0


def test_measure_ai_comparison(runner: EvaluationRunner):
    ai = runner.measure_ai_comparison()
    assert ai.deterministic_median_ms > 0.0
    assert ai.ai_assisted_median_ms > 0.0
    assert ai.agreement_rate_pct == 100.0
    assert ai.outage_fallback_success_pct == 100.0
