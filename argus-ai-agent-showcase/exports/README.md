# ARGUS AI — Workflow Diagram Exports

This directory contains standalone vector SVG diagrams for all 8 agent workflows in **ARGUS AI**.

These files can be directly embedded into:
- LaTeX research papers and final-year project documentation
- Microsoft PowerPoint and Google Slides presentations
- Technical report appendices and design reviews

---

## Included Workflow Diagrams

| File | Title | Description |
| :--- | :--- | :--- |
| [`system-overview.svg`](./system-overview.svg) | **System Overview** | High-level pipeline connecting Ingress, Stage 1 parallel agents, Stage 2 policy, Stage 3 risk, Stage 4 decision engine, Stage 5 explanation, and enforcement. |
| [`workflow-content.svg`](./workflow-content.svg) | **1. Content Inspection Agent** | In-memory text normalization, sensitive entity detection (PII, secrets), evidence classification, and metadata-only branch. |
| [`workflow-destination.svg`](./workflow-destination.svg) | **2. Destination Trust Agent** | Target normalization, Punycode/homoglyph spoofing defense, local catalog matching, and missing metadata branch. |
| [`workflow-behavior.svg`](./workflow-behavior.svg) | **3. Behavior / Insider-Risk Agent** | Session privacy filter, 1-hour sliding-window pattern analysis, burst/hopping detection, and +0 to +30 pts severity assessment. |
| [`workflow-policy.svg`](./workflow-policy.svg) | **4. Policy Evaluation Agent** | Stage 1 context consolidation, declarative rule matching, and MANDATORY vs ADVISORY violation assessment. |
| [`workflow-risk.svg`](./workflow-risk.svg) | **5. Risk Assessment Agent** | Parallel signal channels (content, destination, behavior), factor aggregation, incomplete evidence branch, and 0–100 rubric mapping. |
| [`workflow-decision.svg`](./workflow-decision.svg) | **6. Deterministic Decision Engine** | Non-AI deterministic logic evaluating the 7-row Decision Precedence Table with 4 distinct outcome branches (`ALLOW`, `WARN`, `BLOCK`, `ESCALATE`). |
| [`workflow-explanation.svg`](./workflow-explanation.svg) | **7. Explanation Agent** | Approved evidence collection, context slots, template/LLM generation, secret leak safety check, and human-readable audit text output. |

---

## Live Interactive Showcase

For interactive exploration with pan, zoom, node selection, and schema inspection:
1. Open [`../index.html`](../index.html) directly in any web browser.
2. Use the top toolbar to export custom views or click **Export PNG** for bitmap graphics.
