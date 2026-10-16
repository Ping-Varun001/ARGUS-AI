"""Standalone evaluation benchmark CLI for ARGUS AI.

Executes all evaluation benchmarks and prints formatted terminal summary tables.
Saves the full JSON evaluation report to data/evaluation/latest_evaluation_report.json.
"""

import sys
from pathlib import Path

# Ensure src is on sys.path
SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from argus_ai.evaluation.runner import EvaluationRunner  # noqa: E402


def main() -> int:
    print("=" * 80)
    print(" ARGUS AI — PHASE 20 EVALUATION AND HARDENING BENCHMARK")
    print("=" * 80)
    print("Initializing empirical benchmark runner...")

    runner = EvaluationRunner()
    print("Executing full evaluation suite (detection, latency, overhead, enforcement)...")
    report = runner.run_full_evaluation()

    print("\n" + "=" * 80)
    print(f" EVALUATION REPORT: {report.report_id}")
    print(f" Timestamp (UTC):   {report.timestamp_utc}")
    print(f" Dataset Version:   {report.dataset_version}")
    env = report.environment
    print(f" Environment:       Python {env['python_version']} on {env['os']} {env['os_release']}")
    print("=" * 80)

    # 1. Global Detection Metrics
    g = report.global_classification
    print("\n[1] GLOBAL DETECTION PERFORMANCE")
    print(f"  Total Samples:    {g.total_samples}")
    print(f"  True Positives:   {g.true_positives:<4} | False Positives: {g.false_positives}")
    print(f"  True Negatives:   {g.true_negatives:<4} | False Negatives: {g.false_negatives}")
    print(f"  Precision:        {g.precision:.4f} ({g.precision * 100:.1f}%)")
    print(f"  Recall:           {g.recall:.4f} ({g.recall * 100:.1f}%)")
    print(f"  F1 Score:         {g.f1_score:.4f}")
    print(f"  FPR:              {g.false_positive_rate:.4f} | FNR: {g.false_negative_rate:.4f}")
    print(f"  Overall Accuracy: {g.accuracy:.4f} ({g.accuracy * 100:.1f}%)")

    # 2. Per-Variant Detection Metrics
    print("\n[2] RESILIENCE ACROSS ADVERSARIAL VARIANTS")
    hdr = (
        f"  {'Variant':<20} | {'Samples':<7} | {'TP':<4} | {'FP':<4} | "
        f"{'TN':<4} | {'FN':<4} | {'Recall':<8} | {'Precision':<9}"
    )
    print(hdr)
    print("  " + "-" * 74)
    for var, m in sorted(report.per_variant_metrics.items()):
        row = (
            f"  {var:<20} | {m.total_samples:<7} | {m.true_positives:<4} | "
            f"{m.false_positives:<4} | {m.true_negatives:<4} | {m.false_negatives:<4} | "
            f"{m.recall:<8.2f} | {m.precision:<9.2f}"
        )
        print(row)

    # 3. Latency & Proxy Overhead
    lat = report.analysis_latency
    ov = report.proxy_overhead
    print("\n[3] LATENCY AND PROXY OVERHEAD BENCHMARKS")
    print(
        f"  Analysis Latency (ms):  p50={lat.median_ms}ms, p95={lat.p95_ms}ms, "
        f"p99={lat.p99_ms}ms, mean={lat.mean_ms}ms"
    )
    print(f"  Direct Roundtrip:       p50={ov.direct_median_ms}ms, p95={ov.direct_p95_ms}ms")
    print(f"  Proxy Roundtrip:        p50={ov.proxy_median_ms}ms, p95={ov.proxy_p95_ms}ms")
    print(
        f"  Gateway Delta:          +{ov.overhead_delta_ms}ms "
        f"({ov.overhead_percentage:.1f}% overhead)"
    )

    # 4. Enforcement & Receipts
    enf = report.enforcement
    print("\n[4] PROXY ENFORCEMENT & DESTINATION RECEIPT PROOFS")
    print(
        f"  Safe Forwarded:         {enf.safe_forwarded_count} "
        f"(Receipt verified: {enf.safe_receipt_verified_count})"
    )
    print(
        f"  Prohibited Blocked:     {enf.prohibited_blocked_count} "
        f"(Absence verified: {enf.prohibited_absence_verified_count})"
    )
    print(f"  Enforcement Accuracy:   {enf.enforcement_accuracy_pct:.1f}%")

    # 5. Inspection Coverage & Document Extraction
    cov = report.inspection_coverage
    doc = report.document_extraction
    print("\n[5] INSPECTION STATUS & EXTRACTION DEFENSES")
    unsupp = cov.unsupported_protocol_count + cov.unsupported_content_type_count
    print(
        f"  Inspection Coverage:    {cov.inspection_coverage_pct:.1f}% "
        f"(Inspected: {cov.inspected_count}, Metadata: {cov.metadata_only_count}, "
        f"Unsupported: {unsupp})"
    )
    print(
        f"  PDF Extraction:         {doc.pdf_success_rate_pct:.1f}% "
        f"({doc.pdf_succeeded}/{doc.pdf_tested})"
    )
    print(
        f"  DOCX Extraction:        {doc.docx_success_rate_pct:.1f}% "
        f"({doc.docx_succeeded}/{doc.docx_tested})"
    )
    print(
        f"  Bomb Cap Enforcement:   {doc.bomb_caps_enforced}/{doc.bomb_caps_tested} "
        "oversized payloads rejected"
    )

    # 6. AI Comparison
    ai = report.ai_comparison
    print("\n[6] AI-ASSISTED VS DETERMINISTIC BASELINE")
    print(f"  Deterministic p50:      {ai.deterministic_median_ms}ms")
    print(f"  AI-Assisted p50:        {ai.ai_assisted_median_ms}ms")
    print(f"  Decision Agreement:     {ai.agreement_rate_pct:.1f}%")
    print(
        f"  Outage Fallback:        {ai.outage_fallback_success_pct:.1f}% "
        "success under simulated provider outage"
    )

    # Save to disk
    out_path = Path("data/evaluation/latest_evaluation_report.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    print("\n" + "=" * 80)
    print(f" Full JSON report saved to: {out_path.resolve()}")
    print("=" * 80)
    return 0


if __name__ == "__main__":
    sys.exit(main())
