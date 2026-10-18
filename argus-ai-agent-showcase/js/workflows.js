/**
 * ARGUS AI — Workflow Graph Definitions
 * Defines the nodes, coordinates, ports, and connections for all 8 workflows.
 */

const WORKFLOWS = {
  // ==========================================
  // SYSTEM OVERVIEW WORKFLOW
  // ==========================================
  "system-overview": {
    id: "system-overview",
    name: "System Overview",
    subtitle: "High-Level Architecture & Component Relationships",
    description: "Illustrates how an intercepted request flows through parallel evidence gathering (Stage 1), declarative policy synthesis (Stage 2), composite risk calibration (Stage 3), the deterministic decision engine (Stage 4), and grounded audit explanation (Stage 5).",
    bannerTag: "MULTI-AGENT PIPELINE OVERVIEW",
    nodes: [
      {
        id: "sys-ingress",
        label: "Incoming Request Ingress",
        sublabel: "mitmproxy Gateway (:8082)",
        category: "Ingress",
        badge: "INTERCEPTOR",
        icon: "globe",
        x: 40,
        y: 260,
        detailsKey: "sys-ingress"
      },
      {
        id: "sys-content",
        label: "Content Inspection Agent",
        sublabel: "Transient In-Memory Regex",
        category: "Evidence",
        badge: "STAGE 1 • PARALLEL",
        icon: "file-search",
        x: 380,
        y: 80,
        detailsKey: "sys-content"
      },
      {
        id: "sys-destination",
        label: "Destination Trust Agent",
        sublabel: "Local Trust Catalog & Homoglyphs",
        category: "Evidence",
        badge: "STAGE 1 • PARALLEL",
        icon: "globe-2",
        x: 380,
        y: 260,
        detailsKey: "sys-destination"
      },
      {
        id: "sys-behavior",
        label: "Behavior / Insider-Risk Agent",
        sublabel: "1-Hour Sliding Window Velocity",
        category: "Evidence",
        badge: "STAGE 1 • PARALLEL",
        icon: "activity",
        x: 380,
        y: 440,
        detailsKey: "sys-behavior"
      },
      {
        id: "sys-policy",
        label: "Policy Evaluation Agent",
        sublabel: "Declarative Rule Matching",
        category: "Evaluation",
        badge: "STAGE 2 • SYNTHESIS",
        icon: "file-check",
        x: 740,
        y: 160,
        detailsKey: "sys-policy"
      },
      {
        id: "sys-risk",
        label: "Risk Assessment Agent",
        sublabel: "Calibrated 0-100 Additive Score",
        category: "Scoring",
        badge: "STAGE 3 • SCORING",
        icon: "gauge",
        x: 740,
        y: 380,
        detailsKey: "sys-risk"
      },
      {
        id: "sys-decision",
        label: "Deterministic Decision Engine",
        sublabel: "Row 1-7 Precedence Switch",
        category: "Authority",
        badge: "STAGE 4 • SOLE FINAL AUTHORITY",
        icon: "lock",
        isDecisionAuthority: true,
        x: 1100,
        y: 260,
        detailsKey: "sys-decision"
      },
      {
        id: "sys-explanation",
        label: "Explanation Agent",
        sublabel: "Rule-Grounded Audit Log",
        category: "Explanation",
        badge: "STAGE 5 • AUDIT",
        icon: "file-code",
        x: 1480,
        y: 140,
        detailsKey: "sys-explanation"
      },
      {
        id: "sys-enforcement",
        label: "Network Enforcement Action",
        sublabel: "mitmproxy & Receipt Proof",
        category: "Action",
        badge: "ENFORCEMENT GATE",
        icon: "server",
        x: 1480,
        y: 380,
        detailsKey: "sys-enforcement"
      }
    ],
    edges: [
      { from: "sys-ingress", to: "sys-content", label: "Inspectable Body (1MB)" },
      { from: "sys-ingress", to: "sys-destination", label: "Host & SNI" },
      { from: "sys-ingress", to: "sys-behavior", label: "Session ID & Time" },
      { from: "sys-content", to: "sys-policy", label: "Sensitive Findings" },
      { from: "sys-destination", to: "sys-policy", label: "Trust Tier" },
      { from: "sys-behavior", to: "sys-policy", label: "Behavioral Flags" },
      { from: "sys-content", to: "sys-risk", label: "Severity Pts" },
      { from: "sys-destination", to: "sys-risk", label: "Host Pts" },
      { from: "sys-behavior", to: "sys-risk", label: "Velocity Pts" },
      { from: "sys-policy", to: "sys-decision", label: "Mandatory Violations" },
      { from: "sys-risk", to: "sys-decision", label: "Composite Score (0-100)" },
      { from: "sys-decision", to: "sys-explanation", label: "Authoritative Decision" },
      { from: "sys-decision", to: "sys-enforcement", label: "ALLOW / WARN / BLOCK" }
    ]
  },

  // ==========================================
  // WORKFLOW 1: CONTENT INSPECTION AGENT
  // ==========================================
  "workflow-content": {
    id: "workflow-content",
    name: "1. Content Inspection Agent",
    subtitle: "Transient In-Memory Payload & Sensitive Token Scanner",
    description: "Examines outbound HTTP request payloads for sensitive data (PII, credentials, confidential markers). Demonstrates normalization, linear-time regex scanning, and pre-redaction with zero raw content persistence.",
    bannerTag: "AGENT WORKFLOW • CONTENT INSPECTION",
    nodes: [
      {
        id: "cnt-input",
        label: "Request Content Input",
        sublabel: "In-Memory Stream (1 MB Cap)",
        category: "Ingress",
        badge: "STEP 1",
        icon: "file-text",
        x: 60,
        y: 200,
        detailsKey: "cnt-input"
      },
      {
        id: "cnt-check",
        label: "Content Availability Check",
        sublabel: "MIME Type & Body Presence",
        category: "Evaluation",
        badge: "STEP 2 • BRANCH",
        icon: "git-branch",
        x: 360,
        y: 200,
        detailsKey: "cnt-check"
      },
      {
        id: "cnt-unavail",
        label: "Inspection Unavailable / Metadata Only",
        sublabel: "Non-Inspectable Stream or Body Too Large",
        category: "Warning",
        badge: "ALT EXIT",
        icon: "alert-triangle",
        x: 680,
        y: 60,
        detailsKey: "cnt-unavail"
      },
      {
        id: "cnt-norm",
        label: "Content Normalization",
        sublabel: "UTF-8 & URL Decoding",
        category: "Evidence",
        badge: "STEP 3",
        icon: "cpu",
        x: 680,
        y: 280,
        detailsKey: "cnt-norm"
      },
      {
        id: "cnt-detect",
        label: "Sensitive Information Detection",
        sublabel: "Linear-Time Regex & Token Match",
        category: "Evidence",
        badge: "STEP 4",
        icon: "file-search",
        x: 1000,
        y: 280,
        detailsKey: "cnt-detect"
      },
      {
        id: "cnt-classify",
        label: "Evidence Classification & Redaction",
        sublabel: "Severity Ranking & Masking",
        category: "Evidence",
        badge: "STEP 5",
        icon: "shield",
        x: 1320,
        y: 280,
        detailsKey: "cnt-classify"
      },
      {
        id: "cnt-output",
        label: "Inspection Findings Output",
        sublabel: "Pydantic Schema Finding Payload",
        category: "Action",
        badge: "STEP 6 • OUTPUT",
        icon: "check-circle",
        x: 1640,
        y: 280,
        detailsKey: "cnt-output"
      }
    ],
    edges: [
      { from: "cnt-input", to: "cnt-check", label: "Payload Buffer" },
      { from: "cnt-check", to: "cnt-norm", label: "Content Available" },
      { from: "cnt-check", to: "cnt-unavail", label: "No Body / Tunnel Only", style: "dashed" },
      { from: "cnt-norm", to: "cnt-detect", label: "Normalized Text" },
      { from: "cnt-detect", to: "cnt-classify", label: "Detector Hits" },
      { from: "cnt-classify", to: "cnt-output", label: "Redacted Findings" }
    ]
  },

  // ==========================================
  // WORKFLOW 2: DESTINATION TRUST AGENT
  // ==========================================
  "workflow-destination": {
    id: "workflow-destination",
    name: "2. Destination Trust Agent",
    subtitle: "Destination Assessment, Catalog Matching & Lookalike Defense",
    description: "Evaluates destination hostnames and IPs against local enterprise trust tiers (approved, restricted, prohibited, unknown). Defends against Punycode and Unicode homoglyphs with zero external DNS leakage.",
    bannerTag: "AGENT WORKFLOW • DESTINATION TRUST",
    nodes: [
      {
        id: "dst-input",
        label: "Destination Metadata Input",
        sublabel: "Target Host, Port & Protocol",
        category: "Ingress",
        badge: "STEP 1",
        icon: "globe",
        x: 60,
        y: 200,
        detailsKey: "dst-input"
      },
      {
        id: "dst-norm",
        label: "Domain Normalization & Homoglyph Defense",
        sublabel: "Punycode & Unicode Confusables",
        category: "Evidence",
        badge: "STEP 2",
        icon: "cpu",
        x: 360,
        y: 200,
        detailsKey: "dst-norm"
      },
      {
        id: "dst-check",
        label: "Metadata Completeness Check",
        sublabel: "Valid Hostname Resolution",
        category: "Evaluation",
        badge: "STEP 3 • BRANCH",
        icon: "git-branch",
        x: 680,
        y: 200,
        detailsKey: "dst-check"
      },
      {
        id: "dst-unavail",
        label: "Insufficient Destination Metadata",
        sublabel: "Missing or Unparsable Host Header",
        category: "Warning",
        badge: "ALT EXIT",
        icon: "alert-triangle",
        x: 1000,
        y: 60,
        detailsKey: "dst-unavail"
      },
      {
        id: "dst-classify",
        label: "Destination Classification",
        sublabel: "Local Enterprise Catalog Match",
        category: "Evidence",
        badge: "STEP 4",
        icon: "database",
        x: 1000,
        y: 280,
        detailsKey: "dst-classify"
      },
      {
        id: "dst-eval",
        label: "Trust Indicator Evaluation",
        sublabel: "Port & Category Risk Indicators",
        category: "Evidence",
        badge: "STEP 5",
        icon: "shield",
        x: 1320,
        y: 280,
        detailsKey: "dst-eval"
      },
      {
        id: "dst-output",
        label: "Destination Findings Output",
        sublabel: "Pydantic Schema Trust Classification",
        category: "Action",
        badge: "STEP 6 • OUTPUT",
        icon: "check-circle",
        x: 1640,
        y: 280,
        detailsKey: "dst-output"
      }
    ],
    edges: [
      { from: "dst-input", to: "dst-norm", label: "Raw Host Token" },
      { from: "dst-norm", to: "dst-check", label: "Canonical Host" },
      { from: "dst-check", to: "dst-classify", label: "Valid Hostname" },
      { from: "dst-check", to: "dst-unavail", label: "Missing Host Header", style: "dashed" },
      { from: "dst-classify", to: "dst-eval", label: "Trust Tier" },
      { from: "dst-eval", to: "dst-output", label: "Classification & Flags" }
    ]
  },

  // ==========================================
  // WORKFLOW 3: BEHAVIOR / INSIDER-RISK AGENT
  // ==========================================
  "workflow-behavior": {
    id: "workflow-behavior",
    name: "3. Behavior / Insider-Risk Signal Agent",
    subtitle: "Traffic Velocity, Rapid Destination Hopping & Burst Detection",
    description: "Evaluates historical traffic patterns for authorized pseudonymous sessions over a sliding 1-hour window. Emits additive risk signals (+0 to +30 pts) without independently blocking traffic.",
    bannerTag: "AGENT WORKFLOW • BEHAVIOR & INSIDER RISK",
    nodes: [
      {
        id: "beh-input",
        label: "Activity Event Input",
        sublabel: "X-ARGUS-Session-ID & Timestamp",
        category: "Ingress",
        badge: "STEP 1",
        icon: "activity",
        x: 60,
        y: 200,
        detailsKey: "beh-input"
      },
      {
        id: "beh-norm",
        label: "Event Normalization & Privacy Filter",
        sublabel: "Pseudonym Hashing & PII Rejection",
        category: "Evidence",
        badge: "STEP 2",
        icon: "lock",
        x: 360,
        y: 200,
        detailsKey: "beh-norm"
      },
      {
        id: "beh-pattern",
        label: "Activity Pattern Analysis",
        sublabel: "1-Hour Sliding Memory Window",
        category: "Evidence",
        badge: "STEP 3",
        icon: "clock",
        x: 680,
        y: 200,
        detailsKey: "beh-pattern"
      },
      {
        id: "beh-signals",
        label: "Suspicious Signal Identification",
        sublabel: "Burst Velocity, Hopping, Off-Hours",
        category: "Evaluation",
        badge: "STEP 4",
        icon: "alert-triangle",
        x: 1000,
        y: 200,
        detailsKey: "beh-signals"
      },
      {
        id: "beh-severity",
        label: "Signal Severity Assessment",
        sublabel: "Additive Rubric (+0 to +30 pts)",
        category: "Scoring",
        badge: "STEP 5",
        icon: "gauge",
        x: 1320,
        y: 200,
        detailsKey: "beh-severity"
      },
      {
        id: "beh-output",
        label: "Behavior Findings Output",
        sublabel: "Pydantic Schema Anomaly Signals",
        category: "Action",
        badge: "STEP 6 • OUTPUT",
        icon: "check-circle",
        x: 1640,
        y: 200,
        detailsKey: "beh-output"
      }
    ],
    edges: [
      { from: "beh-input", to: "beh-norm", label: "Session Token" },
      { from: "beh-norm", to: "beh-pattern", label: "Pseudonym Hash" },
      { from: "beh-pattern", to: "beh-signals", label: "Velocity & Frequency" },
      { from: "beh-signals", to: "beh-severity", label: "Anomalies Triggered" },
      { from: "beh-severity", to: "beh-output", label: "Risk Score Contribution" }
    ]
  },

  // ==========================================
  // WORKFLOW 4: POLICY EVALUATION AGENT
  // ==========================================
  "workflow-policy": {
    id: "workflow-policy",
    name: "4. Policy Evaluation Agent",
    subtitle: "Declarative Security Rule Evaluation & Enforcement Tiering",
    description: "Evaluates consolidated Stage 1 findings against active enterprise policies. Distinguishes mandatory policies from advisory warnings, confirming that mandatory restrictions cannot be overridden.",
    bannerTag: "AGENT WORKFLOW • POLICY EVALUATION",
    nodes: [
      {
        id: "pol-input",
        label: "Policy Evaluation Input",
        sublabel: "Consolidated Stage 1 Findings",
        category: "Ingress",
        badge: "STEP 1",
        icon: "layers",
        x: 60,
        y: 200,
        detailsKey: "pol-input"
      },
      {
        id: "pol-context",
        label: "Evidence & Context Collection",
        sublabel: "Attribute Extraction & Normalization",
        category: "Evidence",
        badge: "STEP 2",
        icon: "cpu",
        x: 360,
        y: 200,
        detailsKey: "pol-context"
      },
      {
        id: "pol-select",
        label: "Applicable Policy Selection",
        sublabel: "Active Enterprise Version Catalog",
        category: "Evidence",
        badge: "STEP 3",
        icon: "database",
        x: 680,
        y: 200,
        detailsKey: "pol-select"
      },
      {
        id: "pol-match",
        label: "Policy Rule Matching",
        sublabel: "Declarative Predicates (equals, in, gte)",
        category: "Evaluation",
        badge: "STEP 4",
        icon: "file-check",
        x: 1000,
        y: 200,
        detailsKey: "pol-match"
      },
      {
        id: "pol-assess",
        label: "Policy Violation Assessment",
        sublabel: "MANDATORY vs ADVISORY Tiering",
        category: "Evaluation",
        badge: "STEP 5",
        icon: "shield",
        x: 1320,
        y: 200,
        detailsKey: "pol-assess"
      },
      {
        id: "pol-output",
        label: "Policy Evaluation Output",
        sublabel: "Pydantic Schema Matched Rules & Action",
        category: "Action",
        badge: "STEP 6 • OUTPUT",
        icon: "check-circle",
        x: 1640,
        y: 200,
        detailsKey: "pol-output"
      }
    ],
    edges: [
      { from: "pol-input", to: "pol-context", label: "Merged Findings" },
      { from: "pol-context", to: "pol-select", label: "Evaluation Context" },
      { from: "pol-select", to: "pol-match", label: "Active Ruleset" },
      { from: "pol-match", to: "pol-assess", label: "Rule Matches" },
      { from: "pol-assess", to: "pol-output", label: "Recommended Actions" }
    ]
  },

  // ==========================================
  // WORKFLOW 5: RISK ASSESSMENT AGENT
  // ==========================================
  "workflow-risk": {
    id: "workflow-risk",
    name: "5. Risk Assessment Agent",
    subtitle: "Calibrated 0–100 Composite Additive Risk Rubric",
    description: "Computes a reproducible, calibrated composite score across content severity, destination classification, and behavioral velocity. Confirms the invariant: high risk scores alone never trigger network BLOCK.",
    bannerTag: "AGENT WORKFLOW • RISK ASSESSMENT",
    nodes: [
      {
        id: "rsk-input",
        label: "Risk Assessment Input",
        sublabel: "Parallel Stage 1 Findings Ingestion",
        category: "Ingress",
        badge: "STEP 1",
        icon: "layers",
        x: 60,
        y: 240,
        detailsKey: "rsk-input"
      },
      {
        id: "rsk-content",
        label: "Content Risk Signals",
        sublabel: "Entity Severity Points (0–75)",
        category: "Scoring",
        badge: "CHANNEL 1",
        icon: "file-search",
        x: 360,
        y: 80,
        detailsKey: "rsk-content"
      },
      {
        id: "rsk-destination",
        label: "Destination Risk Signals",
        sublabel: "Host Trust Points (0–50)",
        category: "Scoring",
        badge: "CHANNEL 2",
        icon: "globe",
        x: 360,
        y: 240,
        detailsKey: "rsk-destination"
      },
      {
        id: "rsk-behavior",
        label: "Behavior Risk Signals",
        sublabel: "Velocity Signal Points (0–30)",
        category: "Scoring",
        badge: "CHANNEL 3",
        icon: "activity",
        x: 360,
        y: 400,
        detailsKey: "rsk-behavior"
      },
      {
        id: "rsk-check",
        label: "Evidence Completeness Check",
        sublabel: "Verification of Inspection Channels",
        category: "Evaluation",
        badge: "BRANCH",
        icon: "git-branch",
        x: 680,
        y: 240,
        detailsKey: "rsk-check"
      },
      {
        id: "rsk-incomp",
        label: "Incomplete Evidence Assessment",
        sublabel: "Partial / Metadata-Only Warning",
        category: "Warning",
        badge: "ALT EXIT",
        icon: "alert-triangle",
        x: 1000,
        y: 80,
        detailsKey: "rsk-incomp"
      },
      {
        id: "rsk-aggregate",
        label: "Risk Factor Aggregation",
        sublabel: "Additive Formula Summation",
        category: "Scoring",
        badge: "STEP 4",
        icon: "cpu",
        x: 1000,
        y: 320,
        detailsKey: "rsk-aggregate"
      },
      {
        id: "rsk-category",
        label: "Risk Score & Category Mapping",
        sublabel: "LOW / MEDIUM / HIGH / CRITICAL",
        category: "Scoring",
        badge: "STEP 5",
        icon: "gauge",
        x: 1320,
        y: 320,
        detailsKey: "rsk-category"
      },
      {
        id: "rsk-output",
        label: "Risk Assessment Output",
        sublabel: "Pydantic Schema Calibrated Score",
        category: "Action",
        badge: "STEP 6 • OUTPUT",
        icon: "check-circle",
        x: 1640,
        y: 320,
        detailsKey: "rsk-output"
      }
    ],
    edges: [
      { from: "rsk-input", to: "rsk-content", label: "Content Findings" },
      { from: "rsk-input", to: "rsk-destination", label: "Trust Tier" },
      { from: "rsk-input", to: "rsk-behavior", label: "Velocity Flags" },
      { from: "rsk-content", to: "rsk-check", label: "Points (0-75)" },
      { from: "rsk-destination", to: "rsk-check", label: "Points (0-50)" },
      { from: "rsk-behavior", to: "rsk-check", label: "Points (0-30)" },
      { from: "rsk-check", to: "rsk-aggregate", label: "Complete Evidence" },
      { from: "rsk-check", to: "rsk-incomp", label: "Partial Evidence", style: "dashed" },
      { from: "rsk-aggregate", to: "rsk-category", label: "0-100 Score" },
      { from: "rsk-category", to: "rsk-output", label: "Calibrated Assessment" }
    ]
  },

  // ==========================================
  // WORKFLOW 6: DETERMINISTIC DECISION ENGINE
  // ==========================================
  "workflow-decision": {
    id: "workflow-decision",
    name: "6. Deterministic Decision Engine",
    subtitle: "7-Row Decision Precedence Table & Sole Policy Authority",
    description: "The sole final authority over ALLOW, WARN, BLOCK, and ESCALATE. Visually distinguished as deterministic non-AI logic enforcing mandatory precedence over risk scores and LLM opinions.",
    bannerTag: "DETERMINISTIC COMPONENT • NOT AN AI AGENT",
    nodes: [
      {
        id: "dec-input",
        label: "Decision Request Input",
        sublabel: "Policy, Risk & Inspection Context",
        category: "Ingress",
        badge: "STEP 1",
        icon: "layers",
        x: 40,
        y: 280,
        detailsKey: "dec-input"
      },
      {
        id: "dec-policy",
        label: "Policy Result Evaluation",
        sublabel: "Rule Violation Extraction",
        category: "Evaluation",
        badge: "STEP 2",
        icon: "file-check",
        x: 340,
        y: 280,
        detailsKey: "dec-policy"
      },
      {
        id: "dec-mand-check",
        label: "Mandatory Rule Check (Rows 1–3)",
        sublabel: "Secret Leak, Prohibited Host, Hard Policy",
        category: "Authority",
        badge: "STEP 3 • PRECEDENCE GATE",
        icon: "shield",
        x: 640,
        y: 280,
        detailsKey: "dec-mand-check"
      },
      {
        id: "dec-risk-eval",
        label: "Risk Assessment Evaluation (Row 6)",
        sublabel: "Threshold Score >= 70 Triage",
        category: "Scoring",
        badge: "STEP 4",
        icon: "gauge",
        x: 940,
        y: 280,
        detailsKey: "dec-risk-eval"
      },
      {
        id: "dec-precedence",
        label: "Decision Precedence Resolution",
        sublabel: "7-Row Top-to-Bottom Evaluation",
        category: "Authority",
        badge: "STEP 5 • TABLE RESOLVER",
        icon: "lock",
        isDecisionAuthority: true,
        x: 1240,
        y: 280,
        detailsKey: "dec-precedence"
      },
      {
        id: "dec-output",
        label: "Final Decision Output",
        sublabel: "Authoritative Policy Switch",
        category: "Authority",
        badge: "STEP 6 • ROUTER",
        icon: "git-branch",
        x: 1540,
        y: 280,
        detailsKey: "dec-output"
      },
      {
        id: "dec-branch-allow",
        label: "ALLOW (Clean Forward)",
        sublabel: "HTTP 200 • Destination Receipt Verified",
        category: "Action",
        badge: "OUTCOME: ALLOW",
        icon: "check-circle",
        x: 1880,
        y: 70,
        detailsKey: "dec-branch-allow"
      },
      {
        id: "dec-branch-warn",
        label: "WARN (Inject Header)",
        sublabel: "HTTP 200 • Injected X-ARGUS-Warning",
        category: "Action",
        badge: "OUTCOME: WARN",
        icon: "alert-triangle",
        x: 1880,
        y: 210,
        detailsKey: "dec-branch-warn"
      },
      {
        id: "dec-branch-block",
        label: "BLOCK (Connection Dropped)",
        sublabel: "HTTP 403 • Zero Bytes Reached Server",
        category: "Action",
        badge: "OUTCOME: BLOCK",
        icon: "shield-alert",
        x: 1880,
        y: 350,
        detailsKey: "dec-branch-block"
      },
      {
        id: "dec-branch-escalate",
        label: "ESCALATE (Quarantined)",
        sublabel: "Queued for SOC Analyst Triage",
        category: "Action",
        badge: "OUTCOME: ESCALATE",
        icon: "clock",
        x: 1880,
        y: 490,
        detailsKey: "dec-branch-escalate"
      }
    ],
    edges: [
      { from: "dec-input", to: "dec-policy", label: "Merged Signals" },
      { from: "dec-policy", to: "dec-mand-check", label: "Violations List" },
      { from: "dec-mand-check", to: "dec-risk-eval", label: "No Mandatory Block" },
      { from: "dec-risk-eval", to: "dec-precedence", label: "Risk Tiers" },
      { from: "dec-precedence", to: "dec-output", label: "Winning Row Outcome" },
      { from: "dec-output", to: "dec-branch-allow", label: "Row 7: Fallback ALLOW" },
      { from: "dec-output", to: "dec-branch-warn", label: "Row 6: Score >= 70 WARN" },
      { from: "dec-output", to: "dec-branch-block", label: "Row 1-3: Mandatory BLOCK" },
      { from: "dec-output", to: "dec-branch-escalate", label: "Row 4-5: Failure ESCALATE" }
    ]
  },

  // ==========================================
  // WORKFLOW 7: EXPLANATION AGENT
  // ==========================================
  "workflow-explanation": {
    id: "workflow-explanation",
    name: "7. Explanation Agent",
    subtitle: "Rule-Grounded Transparency & Human-Readable Audit Text",
    description: "Constructs transparent audit justifications citing exact rule IDs, findings, and risk levels. Documents the security decision without possessing the authority to make or alter it.",
    bannerTag: "AGENT WORKFLOW • GROUNDED EXPLANATION",
    nodes: [
      {
        id: "exp-input",
        label: "Final Decision Input",
        sublabel: "Immutable Authoritative Decision",
        category: "Ingress",
        badge: "STEP 1",
        icon: "lock",
        x: 60,
        y: 200,
        detailsKey: "exp-input"
      },
      {
        id: "exp-evidence",
        label: "Approved Evidence Collection",
        sublabel: "Pre-Redacted Findings & Rule IDs",
        category: "Evidence",
        badge: "STEP 2",
        icon: "shield",
        x: 360,
        y: 200,
        detailsKey: "exp-evidence"
      },
      {
        id: "exp-context",
        label: "Decision Context Preparation",
        sublabel: "Reason, Rule, Evidence & Next Steps",
        category: "Evidence",
        badge: "STEP 3",
        icon: "cpu",
        x: 680,
        y: 200,
        detailsKey: "exp-context"
      },
      {
        id: "exp-generate",
        label: "Explanation Generation",
        sublabel: "Deterministic Templates & Safe Paraphrase",
        category: "Explanation",
        badge: "STEP 4",
        icon: "file-code",
        x: 1000,
        y: 200,
        detailsKey: "exp-generate"
      },
      {
        id: "exp-safety",
        label: "Explanation Safety Check",
        sublabel: "Secret Leak & Hallucination Filter",
        category: "Evaluation",
        badge: "STEP 5",
        icon: "shield-alert",
        x: 1320,
        y: 200,
        detailsKey: "exp-safety"
      },
      {
        id: "exp-output",
        label: "Human-Readable Explanation Output",
        sublabel: "Audit Database & Header Payload",
        category: "Action",
        badge: "STEP 6 • OUTPUT",
        icon: "check-circle",
        x: 1640,
        y: 200,
        detailsKey: "exp-output"
      }
    ],
    edges: [
      { from: "exp-input", to: "exp-evidence", label: "Decision Record" },
      { from: "exp-evidence", to: "exp-context", label: "Sanitized Citations" },
      { from: "exp-context", to: "exp-generate", label: "Context Slots" },
      { from: "exp-generate", to: "exp-safety", label: "Draft Justification" },
      { from: "exp-safety", to: "exp-output", label: "Verified Audit Text" }
    ]
  }
};
