# ARGUS AI — Evaluation Dataset Skeleton

This directory establishes the evaluation dataset layout for detector and security analysis benchmarking, created in **Phase 4** and frozen for the comprehensive final evaluation in **Phase 20**.

---

## 1. Directory Structure

```
data/evaluation/
├── README.md                  # This specification
├── train_dev/                 # Training, unit testing, and dev tuning samples
│   ├── synthetic_secrets.json
│   ├── synthetic_identifiers.json
│   ├── emails.json
│   ├── test_markers.json
│   └── benign_samples.json
└── frozen_held_out/           # FROZEN evaluation split
    ├── README.md              # Invariant rules for frozen split
    └── held_out_evaluation.json
```

---

## 2. Invariants & Rules

1. **Synthetic Only**: All data in this directory is strictly synthetic. No live credentials, production tokens, or real human PII may ever be placed here.
2. **Frozen Held-Out Isolation**: The `frozen_held_out/` directory is an immutable, blind evaluation set. Coding agents and detector authors tuning detectors in Phases 4 through 19 must NOT tune pattern rules specifically to overfit against the held-out split.
3. **Phase 20 Benchmark**: In Phase 20, the full benchmark suite will execute all detectors and analysis agents against both `train_dev` and `frozen_held_out` to measure true precision, recall, false-positive rate, and robustness against adversarial variants (obfuscated, split, and near-miss strings).
