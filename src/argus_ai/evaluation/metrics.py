"""Evaluation metrics and calculations for ARGUS AI.

Computes precision, recall, F1, false positive/negative rates, latency percentiles,
proxy overhead, enforcement success, inspection coverage, and agent reliability.
"""

from typing import Any

from pydantic import BaseModel, Field


class ClassificationMetrics(BaseModel):
    """Confusion matrix and classification performance metrics."""

    total_samples: int = 0
    true_positives: int = 0
    false_positives: int = 0
    true_negatives: int = 0
    false_negatives: int = 0
    precision: float = 0.0
    recall: float = 0.0
    f1_score: float = 0.0
    false_positive_rate: float = 0.0
    false_negative_rate: float = 0.0
    accuracy: float = 0.0


class LatencyMetrics(BaseModel):
    """Analysis latency distributions in milliseconds."""

    sample_count: int = 0
    min_ms: float = 0.0
    median_ms: float = 0.0
    p95_ms: float = 0.0
    p99_ms: float = 0.0
    max_ms: float = 0.0
    mean_ms: float = 0.0


class ProxyOverheadMetrics(BaseModel):
    """Direct-to-destination vs proxy-routed latency comparison."""

    direct_median_ms: float = 0.0
    direct_p95_ms: float = 0.0
    proxy_median_ms: float = 0.0
    proxy_p95_ms: float = 0.0
    overhead_delta_ms: float = 0.0
    overhead_percentage: float = 0.0


class EnforcementMetrics(BaseModel):
    """Real proxy forwarding, blocking, and destination receipt verification."""

    safe_forwarded_count: int = 0
    safe_receipt_verified_count: int = 0
    prohibited_blocked_count: int = 0
    prohibited_absence_verified_count: int = 0
    enforcement_accuracy_pct: float = 0.0


class InspectionCoverageMetrics(BaseModel):
    """Tripartite inspection classification and coverage."""

    total_requests: int = 0
    inspected_count: int = 0
    metadata_only_count: int = 0
    unsupported_protocol_count: int = 0
    unsupported_content_type_count: int = 0
    body_too_large_count: int = 0
    inspection_coverage_pct: float = 0.0


class DocumentExtractionMetrics(BaseModel):
    """Document parsing success and bomb defenses."""

    pdf_tested: int = 0
    pdf_succeeded: int = 0
    pdf_success_rate_pct: float = 0.0
    docx_tested: int = 0
    docx_succeeded: int = 0
    docx_success_rate_pct: float = 0.0
    bomb_caps_tested: int = 0
    bomb_caps_enforced: int = 0


class AgentReliabilityMetrics(BaseModel):
    """Orchestration health, timeouts, and failures."""

    total_agent_executions: int = 0
    healthy_executions: int = 0
    timeout_executions: int = 0
    failure_executions: int = 0
    skipped_executions: int = 0
    completion_rate_pct: float = 0.0
    timeout_rate_pct: float = 0.0
    failure_rate_pct: float = 0.0


class AIComparisonMetrics(BaseModel):
    """Deterministic baseline vs supplemental AI mode."""

    deterministic_median_ms: float = 0.0
    ai_assisted_median_ms: float = 0.0
    agreement_rate_pct: float = 0.0
    semantic_lift_detected: int = 0
    outage_fallback_success_pct: float = 0.0


class EvaluationReport(BaseModel):
    """Complete consolidated evaluation report."""

    report_id: str
    timestamp_utc: str
    dataset_version: str
    environment: dict[str, Any]
    global_classification: ClassificationMetrics
    per_category_metrics: dict[str, ClassificationMetrics] = Field(default_factory=dict)
    per_variant_metrics: dict[str, ClassificationMetrics] = Field(default_factory=dict)
    analysis_latency: LatencyMetrics
    proxy_overhead: ProxyOverheadMetrics
    enforcement: EnforcementMetrics
    inspection_coverage: InspectionCoverageMetrics
    document_extraction: DocumentExtractionMetrics
    agent_reliability: AgentReliabilityMetrics
    ai_comparison: AIComparisonMetrics


def calculate_classification_metrics(tp: int, fp: int, tn: int, fn: int) -> ClassificationMetrics:
    """Calculate standard precision, recall, F1, FPR, FNR, and accuracy."""
    total = tp + fp + tn + fn
    precision = float(tp) / (tp + fp) if (tp + fp) > 0 else (1.0 if fp == 0 else 0.0)
    recall = float(tp) / (tp + fn) if (tp + fn) > 0 else (1.0 if fn == 0 else 0.0)
    f1 = (2.0 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    fpr = float(fp) / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = float(fn) / (fn + tp) if (fn + tp) > 0 else 0.0
    accuracy = float(tp + tn) / total if total > 0 else 1.0

    return ClassificationMetrics(
        total_samples=total,
        true_positives=tp,
        false_positives=fp,
        true_negatives=tn,
        false_negatives=fn,
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1_score=round(f1, 4),
        false_positive_rate=round(fpr, 4),
        false_negative_rate=round(fnr, 4),
        accuracy=round(accuracy, 4),
    )


def calculate_latency_metrics(samples_ms: list[float]) -> LatencyMetrics:
    """Compute distribution percentiles and mean from latency measurements."""
    if not samples_ms:
        return LatencyMetrics()

    sorted_samples = sorted(samples_ms)
    n = len(sorted_samples)

    def _percentile(p: float) -> float:
        if n == 1:
            return sorted_samples[0]
        rank = (p / 100.0) * (n - 1)
        low = int(rank)
        high = min(low + 1, n - 1)
        weight = rank - low
        return sorted_samples[low] * (1.0 - weight) + sorted_samples[high] * weight

    return LatencyMetrics(
        sample_count=n,
        min_ms=round(sorted_samples[0], 2),
        median_ms=round(_percentile(50.0), 2),
        p95_ms=round(_percentile(95.0), 2),
        p99_ms=round(_percentile(99.0), 2),
        max_ms=round(sorted_samples[-1], 2),
        mean_ms=round(sum(sorted_samples) / n, 2),
    )


def calculate_proxy_overhead(
    direct_samples_ms: list[float], proxy_samples_ms: list[float]
) -> ProxyOverheadMetrics:
    """Calculate latency overhead introduced by the proxy gateway."""
    direct_metrics = calculate_latency_metrics(direct_samples_ms)
    proxy_metrics = calculate_latency_metrics(proxy_samples_ms)

    overhead_delta = max(0.0, proxy_metrics.median_ms - direct_metrics.median_ms)
    overhead_pct = (
        (overhead_delta / direct_metrics.median_ms) * 100.0 if direct_metrics.median_ms > 0 else 0.0
    )

    return ProxyOverheadMetrics(
        direct_median_ms=direct_metrics.median_ms,
        direct_p95_ms=direct_metrics.p95_ms,
        proxy_median_ms=proxy_metrics.median_ms,
        proxy_p95_ms=proxy_metrics.p95_ms,
        overhead_delta_ms=round(overhead_delta, 2),
        overhead_percentage=round(overhead_pct, 2),
    )
