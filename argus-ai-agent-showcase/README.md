# ARGUS AI — Multi-Agent Security Workflow Showcase

An interactive, n8n-inspired workflow visualization designed for **ARGUS AI final-year project reviews, professor presentations, and technical viva examinations**.

It illustrates the internal conceptual processing steps of each agent and component as connected workflow nodes, highlighting how the **Deterministic Decision Engine** retains exclusive, final authority over security decisions.

> **ARCHITECTURE SHOWCASE — NOT LIVE EXECUTION**  
> This application is a visualization-only demonstration. It does not execute actual AI agents, process live user data, query external APIs, or alter network traffic. All schemas, flows, and metrics are illustrative and synthetic.

---

## 1. Directory Structure

```text
argus-ai-agent-showcase/
├── index.html                    # Main HTML application entry point
├── css/
│   └── styles.css                # n8n editor light theme, dotted mesh, cards, and properties styles
├── js/
│   ├── app.js                    # Canvas controller (SVG Bezier curves, pan/zoom, node selection, exports)
│   ├── workflows.js              # Complete graph definitions (nodes, ports, edges, and coordinates)
│   ├── node-details.js           # Comprehensive node specs (purpose, inputs, logic, outputs, schemas)
│   └── generate-exports.js       # Node utility to pre-generate standalone SVG diagrams
├── assets/
│   └── icons/                    # Category and workflow iconography
├── exports/
│   ├── README.md                 # Documentation for pre-generated diagrams
│   ├── system-overview.svg       # Standalone vector SVG for System Overview
│   ├── workflow-content.svg      # Standalone vector SVG for Content Inspection Agent
│   ├── workflow-destination.svg  # Standalone vector SVG for Destination Trust Agent
│   ├── workflow-behavior.svg     # Standalone vector SVG for Behavior Risk Agent
│   ├── workflow-policy.svg       # Standalone vector SVG for Policy Evaluation Agent
│   ├── workflow-risk.svg         # Standalone vector SVG for Risk Assessment Agent
│   ├── workflow-decision.svg     # Standalone vector SVG for Deterministic Decision Engine
│   └── workflow-explanation.svg  # Standalone vector SVG for Explanation Agent
└── README.md                     # This file
```

---

## 2. The 8 Visualized Workflows

1. **System Overview (Default on Load)**:
   - High-level multi-agent pipeline showing the relationship between Ingress, Stage 1 parallel evidence agents (Content, Destination, Behavior), Stage 2 policy evaluation, Stage 3 risk scoring, Stage 4 deterministic decision authority, Stage 5 explanation, and network enforcement.
2. **Workflow 1 — Content Inspection Agent**:
   - In-memory stream ingestion (1 MB cap), content availability branch (inspectable text vs. metadata-only tunnel), text normalization, linear-time regex detection (PII, synthetic secrets), evidence classification, and pre-redacted finding output.
3. **Workflow 2 — Destination Trust Agent**:
   - Target metadata ingestion, domain normalization, Punycode & Unicode homoglyph lookalike defense, completeness check (valid host vs. missing host branch), local enterprise catalog matching, trust indicator evaluation, and trust finding output.
4. **Workflow 3 — Behavior / Insider-Risk Signal Agent**:
   - Activity event ingestion, session ID pseudonymization & PII rejection filter, 1-hour sliding-window pattern analysis, anomaly identification (burst velocity, destination hopping, off-hours), signal severity assessment (+0 to +30 pts max), and behavior findings output.
5. **Workflow 4 — Policy Evaluation Agent**:
   - Stage 1 consolidated evidence collection, context normalization, active versioned enterprise policy selection, declarative condition matching (`equals`, `in`, `gte`), MANDATORY vs ADVISORY violation assessment, and policy evaluation output.
6. **Workflow 5 — Risk Assessment Agent**:
   - Parallel multi-channel signal ingestion (content points 0–75, destination points 0–50, behavior points 0–30), completeness check, factor aggregation (additive formula), risk category mapping (LOW, MEDIUM, HIGH, CRITICAL), and calibrated score output.
7. **Workflow 6 — Deterministic Decision Engine (NON-AI AUTHORITY)**:
   - Decision context ingestion, declarative policy evaluation, mandatory rule gate (Rows 1–3), risk rubric evaluation (Row 6), 7-row Decision Precedence Table resolution, and final decision output fanning out into **4 distinct outcome branches**:
     - `ALLOW` (Clean Forward • Destination Receipt Logged)
     - `WARN` (Forwarded with Injected `X-ARGUS-Warning` Header)
     - `BLOCK` (Dropped with HTTP 403 Forbidden • 0 Bytes Sent)
     - `ESCALATE` (Quarantined for SOC Analyst Triage)
8. **Workflow 7 — Explanation Agent**:
   - Immutable decision ingestion, approved evidence collection, context slots preparation (Reason, Rule, Evidence, Next Steps), template/safe paraphrase generation, secret leak safety check, and human-readable audit justification output.

---

## 3. How to Open and Run the Showcase

### Option A: Direct Browser File (Zero Setup)
Because the showcase is written in standard **HTML5, CSS3, and vanilla JavaScript**, you can run it without any package installations, node servers, or build tools:

Simply double-click:
```text
argus-ai-agent-showcase/index.html
```
or open it directly in Google Chrome, Microsoft Edge, Mozilla Firefox, or Safari.

### Option B: Local HTTP Server (Python or Node)
If you prefer running via a local server:
```bash
# Using Python built-in server:
cd argus-ai-agent-showcase
python -m http.server 5174

# Then open in your browser:
# http://127.0.0.1:5174/
```
or:
```bash
# Using Node npx serve:
npx -y serve argus-ai-agent-showcase -l 5174
```

---

## 4. How to Operate the Interactive Showcase

- **Switching Workflows**: Click any item in the left **Workflow Navigator** sidebar. The selected workflow renders immediately on the canvas and automatically centers and scales.
- **Inspecting Node Properties**: Click on any node box in the canvas. The right-side **Properties Panel** displays:
  - Component name and source file path in ARGUS AI
  - Purpose and architectural context
  - Inputs consumed
  - Processing and algorithmic logic
  - Outputs produced
  - Security invariants and privacy boundaries
  - Illustrative Pydantic JSON schema snippet (with a **Copy JSON** button)
- **Panning Canvas**: Click and drag on the dotted canvas mesh.
- **Zooming**: Use your mouse wheel or the **Zoom In (+)** and **Zoom Out (-)** buttons in the top toolbar.
- **Fit to Screen**: Click **Fit to Screen** to automatically frame all nodes within your monitor or projector viewport.
- **Reset View**: Click **Reset** to return to 100% zoom and center position.
- **Exporting Diagrams**:
  - Click **Export SVG** to download the active workflow as an editable vector graphic.
  - Click **Export PNG** to export a high-resolution bitmap image suitable for slide decks.
  - Pre-generated static vector files are also stored in [`exports/`](./exports/).

---

## 5. Architectural & Academic Invariants

When presenting to evaluators, note these three fundamental invariants:
1. **Deterministic Decision Authority**: The Deterministic Decision Engine is **NOT an AI agent**. It enforces the strict 7-row Decision Precedence Table. Mandatory security policies cannot be overridden by risk scores, agent opinions, or LLM-generated explanations.
2. **Transient In-Memory Content**: Request bodies exist in RAM only during inspection; raw content is never written to disk, databases, or UI state. Plaintext credentials are permanently pre-redacted.
3. **Empirical Enforcement Proof**: Upstream delivery is verified by the independent destination simulator's SHA-256 receipt log; blocking is proven by absence of receipt after positive reachability verification.
