# Frozen Held-Out Evaluation Dataset (Phase 4 Freeze)

> [!WARNING]
> **FROZEN SPLIT INVARIANT**: This directory must NOT be inspected, parsed, or modified by coding agents while tuning detector regexes or heuristic rules in Phases 4 through 19.

This dataset will be loaded only during **Phase 20 (Final Evaluation and Project Freeze)** to assess:
1. True out-of-sample precision and recall.
2. Resilience against adversarial perturbations (e.g. casing changes, URL-encoding, base64 fragments).
3. Near-miss false-positive resistance (benign strings that closely resemble patterns).
