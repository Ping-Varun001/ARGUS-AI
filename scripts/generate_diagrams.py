"""
ARGUS AI — Diagram Generator
Generates high-resolution PNG (300 DPI) and SVG diagrams for:
1. Class Diagram
2. State Diagram
3. Activity Diagram
4. Object Diagram
"""

import os
from pathlib import Path
import matplotlib.pyplot as plt
import matplotlib.patches as patches
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Rectangle, Circle, Polygon

OUTPUT_DIR = Path(__file__).resolve().parent.parent / "docs" / "diagrams"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

# -------------------------------------------------------------
# Color Palette & Styling Constants
# -------------------------------------------------------------
BG_COLOR = "#F8FAFC"       # Slate 50
TEXT_MAIN = "#0F172A"      # Slate 900
TEXT_MUTED = "#475569"     # Slate 600
TEXT_CODE = "#1E293B"      # Slate 800
BORDER_COLOR = "#94A3B8"   # Slate 400

# Subsystem Card Header Colors
C_CORE = "#1E40AF"         # Blue 800 (Data Contracts)
C_CORE_BG = "#EFF6FF"      # Blue 50
C_PROXY = "#0F766E"        # Teal 700 (Proxy Security Gateway)
C_PROXY_BG = "#F0FDFA"     # Teal 50
C_ORCH = "#0369A1"         # Sky 700 (Orchestration & Decision)
C_ORCH_BG = "#F0F9FF"      # Sky 50
C_AGENT = "#4338CA"        # Indigo 700 (Analysis Agents)
C_AGENT_BG = "#EEF2FF"     # Indigo 50
C_DECISION = "#B45309"     # Amber 700 (Deterministic Engine)
C_DECISION_BG = "#FFFBEB"  # Amber 50
C_ENFORCE = "#BE123C"      # Rose 700 (Enforcement & Audit)
C_ENFORCE_BG = "#FFF1F2"   # Rose 50

FONT_FAMILY = "sans-serif"

def draw_uml_class(ax, x, y, width, height, title, stereo=None, attributes=None, methods=None, header_bg="#1E3A8A", body_bg="#FFFFFF", border_color="#64748B"):
    """Draws a standard 3-compartment UML Class box with modern card styling."""
    # Main outer rounded card
    card = FancyBboxPatch((x, y - height), width, height,
                          boxstyle="round,pad=0.0,rounding_size=0.15",
                          linewidth=1.2, edgecolor=border_color, facecolor=body_bg, zorder=2)
    ax.add_patch(card)
    
    # Header compartment height
    header_h = 0.6 if stereo else 0.45
    # Header background rect (clipped visually inside card)
    header_box = FancyBboxPatch((x, y - header_h), width, header_h,
                                boxstyle="round,pad=0.0,rounding_size=0.15",
                                linewidth=1.2, edgecolor=border_color, facecolor=header_bg, zorder=3)
    ax.add_patch(header_box)
    
    # Title & stereotype text
    if stereo:
        ax.text(x + width / 2, y - 0.2, f"«{stereo}»", color="#FFFFFF", fontsize=8.5,
                fontweight="normal", ha="center", va="center", family=FONT_FAMILY, zorder=4)
        ax.text(x + width / 2, y - 0.45, title, color="#FFFFFF", fontsize=10.5,
                fontweight="bold", ha="center", va="center", family=FONT_FAMILY, zorder=4)
    else:
        ax.text(x + width / 2, y - header_h / 2, title, color="#FFFFFF", fontsize=10.5,
                fontweight="bold", ha="center", va="center", family=FONT_FAMILY, zorder=4)
        
    curr_y = y - header_h - 0.12
    
    # Attributes compartment
    if attributes:
        for attr in attributes:
            ax.text(x + 0.15, curr_y, attr, color=TEXT_CODE, fontsize=8.0,
                    va="center", family="monospace", zorder=4)
            curr_y -= 0.22
            
    # Divider between attributes and methods
    if attributes and methods:
        curr_y -= 0.05
        ax.plot([x, x + width], [curr_y, curr_y], color="#CBD5E1", linewidth=0.8, zorder=3)
        curr_y -= 0.12
        
    # Methods compartment
    if methods:
        for m in methods:
            ax.text(x + 0.15, curr_y, m, color=TEXT_CODE, fontsize=8.0,
                    va="center", family="monospace", zorder=4)
            curr_y -= 0.22

def draw_arrow(ax, start, end, label="", style="->", color="#334155", lw=1.2, label_pos=0.5, label_offset=(0, 0.15), dashed=False):
    """Draws a clean directional association or dependency line."""
    linestyle = "--" if dashed else "-"
    arrow = FancyArrowPatch(start, end, arrowstyle=style, color=color,
                            linewidth=lw, linestyle=linestyle, mutation_scale=12, zorder=5)
    ax.add_patch(arrow)
    if label:
        lx = start[0] + (end[0] - start[0]) * label_pos + label_offset[0]
        ly = start[1] + (end[1] - start[1]) * label_pos + label_offset[1]
        ax.text(lx, ly, label, color=TEXT_MUTED, fontsize=8.0, fontweight="bold",
                ha="center", va="center", family=FONT_FAMILY, zorder=6,
                bbox=dict(boxstyle="round,pad=0.2", facecolor="#FFFFFF", edgecolor="#E2E8F0", lw=0.6))

def save_diagram(fig, name):
    png_path = OUTPUT_DIR / f"{name}.png"
    svg_path = OUTPUT_DIR / f"{name}.svg"
    fig.savefig(png_path, dpi=300, bbox_inches="tight", facecolor=fig.get_facecolor(), edgecolor="none")
    fig.savefig(svg_path, format="svg", bbox_inches="tight", facecolor=fig.get_facecolor(), edgecolor="none")
    plt.close(fig)
    print(f"✓ Saved {name}.png and {name}.svg in {OUTPUT_DIR}")


# =============================================================
# 1. CLASS DIAGRAM
# =============================================================
def generate_class_diagram():
    fig, ax = plt.subplots(figsize=(24, 15), facecolor=BG_COLOR)
    ax.set_facecolor(BG_COLOR)
    ax.set_xlim(0, 24)
    ax.set_ylim(0, 15)
    ax.axis("off")
    
    # Title Banner
    ax.text(12, 14.5, "ARGUS AI — Comprehensive Architecture Class Diagram",
            color=TEXT_MAIN, fontsize=18, fontweight="bold", ha="center", family=FONT_FAMILY)
    ax.text(12, 14.15, "Static Structure of Gateway, Core Contracts, Multi-Agent Pipeline & Decision Authority",
            color=TEXT_MUTED, fontsize=11, ha="center", family=FONT_FAMILY)
    
    # Subsystem Boundaries (Watermark background frames)
    # 1. Proxy Gateway Package
    ax.add_patch(FancyBboxPatch((0.5, 7.8), 6.8, 5.8, boxstyle="round,pad=0.2",
                                facecolor=C_PROXY_BG, edgecolor=C_PROXY, linewidth=1, linestyle=":", alpha=0.7))
    ax.text(0.8, 13.3, "Package: argus_ai.proxy (mitmproxy gateway)", color=C_PROXY, fontsize=10, fontweight="bold")
    
    # 2. Core Contracts Package
    ax.add_patch(FancyBboxPatch((7.8, 7.8), 9.0, 5.8, boxstyle="round,pad=0.2",
                                facecolor=C_CORE_BG, edgecolor=C_CORE, linewidth=1, linestyle=":", alpha=0.7))
    ax.text(8.1, 13.3, "Package: argus_ai.core (Pydantic Data Contracts & Tripartite Schemas)", color=C_CORE, fontsize=10, fontweight="bold")
    
    # 3. Decision Engine & Orchestration
    ax.add_patch(FancyBboxPatch((17.3, 7.8), 6.2, 5.8, boxstyle="round,pad=0.2",
                                facecolor=C_ORCH_BG, edgecolor=C_ORCH, linewidth=1, linestyle=":", alpha=0.7))
    ax.text(17.6, 13.3, "Package: argus_ai.orchestrator & policy", color=C_ORCH, fontsize=10, fontweight="bold")
    
    # 4. Multi-Agent Cluster Package
    ax.add_patch(FancyBboxPatch((0.5, 0.6), 23.0, 6.6, boxstyle="round,pad=0.2",
                                facecolor=C_AGENT_BG, edgecolor=C_AGENT, linewidth=1, linestyle=":", alpha=0.7))
    ax.text(0.8, 6.9, "Package: argus_ai.agents (Specialized Evidence-Only Inspection Hierarchy)", color=C_AGENT, fontsize=10, fontweight="bold")

    # --- Classes in Proxy Gateway ---
    draw_uml_class(ax, 0.8, 12.8, 3.0, 2.2, "ArgusProxyAddon", stereo="mitmproxy addon",
                   attributes=["- config: ArgusConfig", "- client: httpx.Client", "- logger: EnforcementLogger"],
                   methods=["+ request(flow: HTTPFlow): void", "+ response(flow: HTTPFlow): void", "+ error(flow: HTTPFlow): void"],
                   header_bg=C_PROXY, border_color=C_PROXY)
    
    draw_uml_class(ax, 4.2, 12.8, 2.8, 2.2, "HttpNormalizer", stereo="normalizer",
                   attributes=["- max_body_bytes: int", "- supported_types: list[str]"],
                   methods=["+ normalize(flow): NormalizedEvent", "+ extract_body(flow): str", "+ check_limits(flow): Status"],
                   header_bg=C_PROXY, border_color=C_PROXY)
    
    draw_uml_class(ax, 0.8, 10.1, 3.0, 1.8, "EnforcementLogger", stereo="auditor",
                   attributes=["- db_session: Session", "- file_sink: Path"],
                   methods=["+ log_enforcement(res): void", "+ emit_audit_event(e): void"],
                   header_bg=C_PROXY, border_color=C_PROXY)

    # --- Classes in Core ---
    draw_uml_class(ax, 8.1, 12.8, 4.0, 2.8, "NormalizedEvent", stereo="Pydantic Model",
                   attributes=["+ event_id: UUID", "+ correlation_id: UUID", "+ timestamp_utc: datetime",
                               "+ method: str", "+ destination_host: str", "+ destination_port: int",
                               "+ content_type: str", "+ inspection_status: InspectionStatus",
                               "+ inspectable_content: Optional[str]  # transient", "+ metadata: dict"],
                   methods=["+ to_log_dict(): dict", "+ get_transient_body(): str"],
                   header_bg=C_CORE, border_color=C_CORE)
    
    draw_uml_class(ax, 12.5, 12.8, 4.0, 2.2, "AnalysisResponse", stereo="Pydantic Model",
                   attributes=["+ event_id: UUID", "+ correlation_id: UUID",
                               "+ policy_decision: PolicyDecision", "+ risk_score: Optional[int]",
                               "+ risk_level: RiskLevel", "+ agent_results: dict[str, AgentResult]",
                               "+ explanation: Optional[str]"],
                   methods=["+ is_blocking(): bool", "+ to_proxy_headers(): dict"],
                   header_bg=C_CORE, border_color=C_CORE)
    
    draw_uml_class(ax, 8.1, 9.5, 4.0, 1.4, "Finding", stereo="Pydantic Model",
                   attributes=["+ finding_id: str", "+ detector_name: str", "+ category: str",
                               "+ confidence: float", "+ severity: SeverityEnum", "+ redacted_evidence: str"],
                   methods=[], header_bg=C_CORE, border_color=C_CORE)
    
    draw_uml_class(ax, 12.5, 10.1, 4.0, 1.9, "AgentResult", stereo="Pydantic Model",
                   attributes=["+ agent_name: str", "+ status: AgentStatus", "+ latency_ms: float",
                               "+ findings: list[Finding]", "+ reason_codes: list[str]", "+ limitations: list[str]"],
                   methods=["+ has_critical_findings(): bool"],
                   header_bg=C_CORE, border_color=C_CORE)

    # --- Classes in Orchestrator & Policy ---
    draw_uml_class(ax, 17.6, 12.8, 3.4, 2.4, "AnalysisOrchestrator", stereo="FastAPI Service",
                   attributes=["- registry: AgentRegistry", "- decision_engine: DecisionEngine"],
                   methods=["+ analyze(event): AnalysisResponse", "- run_stage1_parallel(): dict",
                            "- run_stage2_policy(): dict", "- run_stage3_decision(): dict",
                            "- run_stage4_explanation(): dict"],
                   header_bg=C_ORCH, border_color=C_ORCH)
    
    draw_uml_class(ax, 17.6, 9.9, 3.4, 1.8, "DeterministicDecisionEngine", stereo="Authority",
                   attributes=["- policy_rules: list[PolicyRule]", "- invariant_enforcer: Invariant"],
                   methods=["+ evaluate(event, results): PolicyDecision", "+ resolve_conflict(): Decision"],
                   header_bg=C_DECISION, border_color=C_DECISION)

    # --- Classes in Agents Hierarchy ---
    draw_uml_class(ax, 10.2, 6.3, 3.6, 1.8, "BaseAgent", stereo="«abstract» ABC",
                   attributes=["+ name: str", "+ timeout_ms: int", "- enabled: bool"],
                   methods=["+ analyze(event, ctx): AgentResult  {abstract}", "+ validate_findings(): void"],
                   header_bg=C_AGENT, border_color=C_AGENT)
    
    # Concrete Agents
    draw_uml_class(ax, 0.8, 3.9, 3.3, 2.2, "ContentInspectionAgent", stereo="Stage 1: Concurrent",
                   attributes=["- regex_detectors: list", "- entropy_detector: Shannon", "- doc_extractors: dict"],
                   methods=["+ analyze(event, ctx): AgentResult", "- scan_patterns(text): list[Finding]"],
                   header_bg=C_AGENT, border_color=C_AGENT)
    
    draw_uml_class(ax, 4.5, 3.9, 3.3, 2.2, "DestinationTrustAgent", stereo="Stage 1: Concurrent",
                   attributes=["- domain_db: DomainReputation", "- tls_validator: TLSVerifier"],
                   methods=["+ analyze(event, ctx): AgentResult", "- categorize_domain(host): str"],
                   header_bg=C_AGENT, border_color=C_AGENT)
    
    draw_uml_class(ax, 8.2, 3.9, 3.3, 2.2, "BehaviorRiskAgent", stereo="Stage 1: Concurrent",
                   attributes=["- velocity_tracker: VelocityDB", "- user_baseline: BaselineModel"],
                   methods=["+ analyze(event, ctx): AgentResult", "- detect_anomaly(event): float"],
                   header_bg=C_AGENT, border_color=C_AGENT)
    
    draw_uml_class(ax, 11.9, 3.9, 3.4, 2.2, "PolicyEvaluationAgent", stereo="Stage 2: Dependent",
                   attributes=["- active_policies: list", "- rule_evaluator: RuleMatcher"],
                   methods=["+ analyze(event, ctx): AgentResult", "- match_policy_rules(findings): list"],
                   header_bg=C_AGENT, border_color=C_AGENT)
    
    draw_uml_class(ax, 15.7, 3.9, 3.4, 2.2, "RiskAssessmentAgent", stereo="Stage 3: Dependent",
                   attributes=["- rubric_evaluator: Rubric", "- calibrator: ScoreCalibrator"],
                   methods=["+ analyze(event, ctx): AgentResult", "- compute_risk_score(ctx): int"],
                   header_bg=C_AGENT, border_color=C_AGENT)
    
    draw_uml_class(ax, 19.5, 3.9, 3.6, 2.2, "ExplanationAgent", stereo="Stage 4: Post-Decision",
                   attributes=["- template_engine: Jinja2", "- llm_provider: Optional[LLM]"],
                   methods=["+ analyze(event, ctx): AgentResult", "- generate_justification(ctx): str"],
                   header_bg=C_AGENT, border_color=C_AGENT)

    # --- Relationships & Arrows ---
    # Addon -> Normalizer (Dependency)
    draw_arrow(ax, (3.8, 11.7), (4.2, 11.7), label="uses", style="->", color=C_PROXY)
    # Normalizer -> NormalizedEvent (creates)
    draw_arrow(ax, (7.0, 11.7), (8.1, 11.7), label="creates", style="->", color=C_PROXY, dashed=True)
    # Addon -> AnalysisOrchestrator (HTTP POST /analyze)
    draw_arrow(ax, (3.8, 12.5), (17.6, 12.5), label="POST /analyze (X-ARGUS-API-Key)", style="->", color="#475569", lw=1.5)
    # Orchestrator -> NormalizedEvent (reads)
    draw_arrow(ax, (17.6, 11.5), (12.1, 11.5), label="reads", style="->", color=C_ORCH)
    # Orchestrator -> DeterministicDecisionEngine (delegates authority)
    draw_arrow(ax, (19.3, 10.4), (19.3, 9.9), label="authoritative eval", style="->", color=C_DECISION, lw=1.5)
    # DeterministicDecisionEngine -> AnalysisResponse (populates decision)
    draw_arrow(ax, (17.6, 9.5), (16.5, 11.2), label="sets policy_decision", style="->", color=C_DECISION)
    # AnalysisResponse -> AgentResult (composition 1..*)
    draw_arrow(ax, (14.5, 10.6), (14.5, 10.1), label="1..*", style="->", color=C_CORE)
    # AgentResult -> Finding (composition 0..*)
    draw_arrow(ax, (12.5, 9.2), (12.1, 9.2), label="0..*", style="->", color=C_CORE)
    
    # Inheritance from BaseAgent (Generalization)
    for concrete_x in [2.4, 6.1, 9.8, 13.6, 17.4, 21.3]:
        draw_arrow(ax, (concrete_x, 3.9), (concrete_x, 4.3), style="-", color=C_AGENT)
    # Horizontal bus for inheritance
    ax.plot([2.4, 21.3], [4.3, 4.3], color=C_AGENT, linewidth=1.2)
    # Arrow to BaseAgent
    draw_arrow(ax, (11.9, 4.3), (11.9, 4.5), style="-|>", color=C_AGENT, lw=1.4)
    ax.text(12.3, 4.4, "inherits", color=C_AGENT, fontsize=8, fontweight="bold")
    
    # Orchestrator orchestrates BaseAgent
    draw_arrow(ax, (18.5, 7.8), (13.8, 5.5), label="dispatches stages", style="->", color=C_ORCH, dashed=True)
    
    # Addon -> EnforcementLogger
    draw_arrow(ax, (2.3, 10.6), (2.3, 10.1), label="audits", style="->", color=C_PROXY)

    # Legend
    leg_x, leg_y = 0.8, 0.4
    ax.text(leg_x, leg_y, "UML Notation:  ──► Association   ─ - -► Dependency / Creation   ──▷ Generalization / Inheritance   ◆── Composition",
            color=TEXT_MUTED, fontsize=8.5, family=FONT_FAMILY)

    save_diagram(fig, "class_diagram")


# =============================================================
# 2. STATE DIAGRAM
# =============================================================
def generate_state_diagram():
    fig, ax = plt.subplots(figsize=(22, 14), facecolor=BG_COLOR)
    ax.set_facecolor(BG_COLOR)
    ax.set_xlim(0, 22)
    ax.set_ylim(0, 14)
    ax.axis("off")
    
    # Header Banner
    ax.text(11, 13.5, "ARGUS AI — Tripartite State Machine Diagram",
            color=TEXT_MAIN, fontsize=18, fontweight="bold", ha="center", family=FONT_FAMILY)
    ax.text(11, 13.15, "Lifecycle of Network Flow: Policy Decision, Inspection Visibility & Proxy Enforcement States",
            color=TEXT_MUTED, fontsize=11, ha="center", family=FONT_FAMILY)

    def draw_state(x, y, w, h, name, subtext=None, fill="#FFFFFF", border="#3B82F6"):
        box = FancyBboxPatch((x, y - h), w, h, boxstyle="round,pad=0.0,rounding_size=0.15",
                             facecolor=fill, edgecolor=border, linewidth=1.5, zorder=2)
        ax.add_patch(box)
        if subtext:
            ax.text(x + w/2, y - h*0.35, name, color=TEXT_MAIN, fontsize=9.5, fontweight="bold",
                    ha="center", va="center", family=FONT_FAMILY, zorder=3)
            ax.text(x + w/2, y - h*0.7, subtext, color=TEXT_MUTED, fontsize=8.0,
                    ha="center", va="center", family="monospace", zorder=3)
        else:
            ax.text(x + w/2, y - h/2, name, color=TEXT_MAIN, fontsize=10, fontweight="bold",
                    ha="center", va="center", family=FONT_FAMILY, zorder=3)

    # Initial State Node
    init_circle = Circle((1.5, 11.5), 0.25, facecolor="#0F172A", edgecolor="#0F172A", zorder=4)
    ax.add_patch(init_circle)
    ax.text(1.5, 12.0, "Start / Connect", color=TEXT_MUTED, fontsize=8.5, ha="center", fontweight="bold")
    
    # State 1: Intercepted
    draw_state(3.2, 12.2, 3.2, 1.4, "Connection Intercepted", "Assign X-ARGUS-Request-ID\nExtract SNI & Headers", fill="#F0FDF4", border="#16A34A")
    draw_arrow(ax, (1.8, 11.5), (3.2, 11.5), label="TCP / TLS Flow", style="->", color="#16A34A")

    # State 2: Inspection Feasibility Resolution
    draw_state(7.8, 12.2, 3.4, 1.4, "Payload Inspection Check", "Evaluate MIME, Size\n& Protocol Compatibility", fill=C_CORE_BG, border=C_CORE)
    draw_arrow(ax, (6.4, 11.5), (7.8, 11.5), label="flow.request", style="->", color=C_CORE)

    # Inspection Status Branches (States)
    draw_state(13.2, 13.0, 3.6, 1.1, "unsupported_protocol", "HTTP/3, QUIC, WebSocket", fill="#FEF2F2", border="#EF4444")
    draw_state(13.2, 11.7, 3.6, 1.1, "body_too_large", "size > max_body_bytes", fill="#FFFBEB", border="#F59E0B")
    draw_state(13.2, 10.4, 3.6, 1.1, "inspected", "Full in-memory transient extraction", fill="#ECFDF5", border="#10B981")
    draw_state(13.2, 9.1, 3.6, 1.1, "metadata_only", "HTTPS Tunnel without MITM", fill="#F1F5F9", border="#64748B")
    draw_state(13.2, 7.8, 3.6, 1.1, "extraction_failed", "Decompress / Parse error", fill="#FEF2F2", border="#EF4444")

    # Arrows to status branches
    draw_arrow(ax, (11.2, 11.8), (13.2, 12.5), style="->", color="#EF4444")
    draw_arrow(ax, (11.2, 11.6), (13.2, 11.2), style="->", color="#F59E0B")
    draw_arrow(ax, (11.2, 11.4), (13.2, 10.0), style="->", color="#10B981")
    draw_arrow(ax, (11.2, 11.2), (13.2, 8.7), style="->", color="#64748B")
    draw_arrow(ax, (11.2, 11.0), (13.2, 7.4), style="->", color="#EF4444")

    # Composite State: Orchestrated Analysis Pipeline
    ax.add_patch(FancyBboxPatch((18.0, 7.0), 3.6, 6.4, boxstyle="round,pad=0.2",
                                facecolor="#F8FAFC", edgecolor=C_ORCH, linewidth=1.5, linestyle="--"))
    ax.text(19.8, 13.1, "Orchestrated Pipeline", color=C_ORCH, fontsize=10, fontweight="bold", ha="center")
    
    draw_state(18.3, 12.4, 3.0, 0.9, "Stage 1: Concurrent Agents", "Content, Dest, Behavior", fill=C_AGENT_BG, border=C_AGENT)
    draw_state(18.3, 11.1, 3.0, 0.9, "Stage 2: Policy Evaluation", "Deterministic Rule Matching", fill=C_AGENT_BG, border=C_AGENT)
    draw_state(18.3, 9.8, 3.0, 0.9, "Stage 3: Decision Engine", "Deterministic Authority", fill=C_DECISION_BG, border=C_DECISION)
    draw_state(18.3, 8.5, 3.0, 0.9, "Stage 4: Explanation", "Grounded Audit Reasons", fill=C_AGENT_BG, border=C_AGENT)

    draw_arrow(ax, (19.8, 11.5), (19.8, 11.1), style="->", color=C_AGENT)
    draw_arrow(ax, (19.8, 10.2), (19.8, 9.8), style="->", color=C_DECISION)
    draw_arrow(ax, (19.8, 8.9), (19.8, 8.5), style="->", color=C_AGENT)

    # Connect branches to Pipeline
    for y_pos in [12.5, 11.2, 10.0, 8.7, 7.4]:
        draw_arrow(ax, (16.8, y_pos), (18.0, 10.5), style="->", color="#475569")

    # Policy Decision Resolution States (Stage 3 outcome)
    ax.text(11, 6.2, "Deterministic Policy Authority Outcomes", color=TEXT_MAIN, fontsize=12, fontweight="bold", ha="center")
    
    draw_state(1.5, 5.6, 4.0, 1.4, "policy_decision: BLOCK", "Immediate abort of socket\nNo upstream contact", fill="#FEF2F2", border="#DC2626")
    draw_state(6.5, 5.6, 4.0, 1.4, "policy_decision: WARN", "Header flagged with warning\nPermitted upstream", fill="#FFFBEB", border="#D97706")
    draw_state(11.5, 5.6, 4.0, 1.4, "policy_decision: ESCALATE", "Quarantined for operator review\nSuspended execution", fill="#F3E8FF", border="#9333EA")
    draw_state(16.5, 5.6, 4.0, 1.4, "policy_decision: ALLOW", "Validated safe & compliant\nDirect forward", fill="#ECFDF5", border="#059669")

    # Connect pipeline to decisions
    draw_arrow(ax, (18.3, 8.0), (18.5, 5.6), label="ALLOW", style="->", color="#059669")
    draw_arrow(ax, (18.3, 8.0), (13.5, 5.6), label="ESCALATE", style="->", color="#9333EA")
    draw_arrow(ax, (18.3, 8.0), (8.5, 5.6), label="WARN", style="->", color="#D97706")
    draw_arrow(ax, (18.3, 8.0), (3.5, 5.6), label="BLOCK", style="->", color="#DC2626")

    # Proxy Enforcement States
    draw_state(1.5, 3.2, 4.0, 1.3, "enforcement: blocked", "HTTP 403 Forbidden sent\nZero upstream receipt", fill="#FEF2F2", border="#DC2626")
    draw_state(6.5, 3.2, 4.0, 1.3, "enforcement: forwarded_with_warn", "Injected X-ARGUS-Warning\nForwarded to destination", fill="#FFFBEB", border="#D97706")
    draw_state(11.5, 3.2, 4.0, 1.3, "enforcement: escalated", "Event held in queue\nClient receives 423 / hold", fill="#F3E8FF", border="#9333EA")
    draw_state(16.5, 3.2, 4.0, 1.3, "enforcement: forwarded", "Clean payload forwarded\nReceipt logged upstream", fill="#ECFDF5", border="#059669")

    draw_arrow(ax, (3.5, 4.2), (3.5, 3.2), style="->", color="#DC2626")
    draw_arrow(ax, (8.5, 4.2), (8.5, 3.2), style="->", color="#D97706")
    draw_arrow(ax, (13.5, 4.2), (13.5, 3.2), style="->", color="#9333EA")
    draw_arrow(ax, (18.5, 4.2), (18.5, 3.2), style="->", color="#059669")

    # Final State: Audit Persistence & Memory Purge
    draw_state(7.5, 1.2, 7.0, 1.0, "Audit Recorded & In-Memory Body Purged", "Correlation UUID indexed | Zero transient body retention", fill="#F8FAFC", border="#475569")
    
    for px in [3.5, 8.5, 13.5, 18.5]:
        draw_arrow(ax, (px, 1.9), (11.0, 1.2), style="->", color="#475569")

    # Terminal Node
    term_outer = Circle((18.5, 0.7), 0.25, facecolor="none", edgecolor="#0F172A", linewidth=1.5, zorder=4)
    term_inner = Circle((18.5, 0.7), 0.15, facecolor="#0F172A", edgecolor="#0F172A", zorder=5)
    ax.add_patch(term_outer)
    ax.add_patch(term_inner)
    draw_arrow(ax, (14.5, 0.7), (18.2, 0.7), style="->", color="#0F172A")
    ax.text(18.5, 0.25, "End / Closed", color=TEXT_MUTED, fontsize=8.5, ha="center", fontweight="bold")

    save_diagram(fig, "state_diagram")


# =============================================================
# 3. ACTIVITY DIAGRAM
# =============================================================
def generate_activity_diagram():
    fig, ax = plt.subplots(figsize=(24, 16), facecolor=BG_COLOR)
    ax.set_facecolor(BG_COLOR)
    ax.set_xlim(0, 24)
    ax.set_ylim(0, 16)
    ax.axis("off")
    
    # Title
    ax.text(12, 15.5, "ARGUS AI — End-to-End Activity Workflow Diagram",
            color=TEXT_MAIN, fontsize=18, fontweight="bold", ha="center", family=FONT_FAMILY)
    ax.text(12, 15.15, "Concurrent Swimlane Process: Interception, Extraction, Multi-Agent Evals, Deterministic Enforcement & Audit",
            color=TEXT_MUTED, fontsize=11, ha="center", family=FONT_FAMILY)

    # Swimlanes definition
    swimlanes = [
        ("Client", 0.5, 3.2, "#F1F5F9"),
        ("Proxy Gateway (mitmproxy)", 3.7, 4.4, C_PROXY_BG),
        ("Analysis API / Orchestrator", 8.1, 4.4, C_ORCH_BG),
        ("Agent Cluster (Stages 1-4)", 12.5, 4.4, C_AGENT_BG),
        ("Deterministic Engine", 16.9, 3.4, C_DECISION_BG),
        ("Upstream / Destination", 20.3, 3.2, "#ECFDF5")
    ]
    
    # Draw swimlane columns
    for name, sx, sw, sbg in swimlanes:
        lane = FancyBboxPatch((sx, 0.5), sw, 14.2, boxstyle="round,pad=0.0,rounding_size=0.1",
                              facecolor=sbg, edgecolor="#CBD5E1", linewidth=1.0, zorder=1)
        ax.add_patch(lane)
        header = FancyBboxPatch((sx, 14.1), sw, 0.6, boxstyle="round,pad=0.0,rounding_size=0.1",
                                facecolor="#FFFFFF", edgecolor="#CBD5E1", linewidth=1.0, zorder=2)
        ax.add_patch(header)
        ax.text(sx + sw/2, 14.4, name, color=TEXT_MAIN, fontsize=9.5, fontweight="bold",
                ha="center", va="center", family=FONT_FAMILY, zorder=3)

    def draw_act(x, y, w, h, text, fill="#FFFFFF", border="#3B82F6", fontsize=8.0):
        b = FancyBboxPatch((x, y - h), w, h, boxstyle="round,pad=0.0,rounding_size=0.12",
                           facecolor=fill, edgecolor=border, linewidth=1.2, zorder=3)
        ax.add_patch(b)
        ax.text(x + w/2, y - h/2, text, color=TEXT_MAIN, fontsize=fontsize,
                ha="center", va="center", family=FONT_FAMILY, zorder=4)

    # Initial Activity Node
    init_c = Circle((2.1, 13.5), 0.2, facecolor="#0F172A", zorder=5)
    ax.add_patch(init_c)
    draw_arrow(ax, (2.1, 13.3), (2.1, 12.8), style="->", color="#0F172A")
    
    # 1. Client initiates HTTP/HTTPS request
    draw_act(0.8, 12.8, 2.6, 0.8, "Initiate HTTP / HTTPS\nRequest to Target", border="#64748B")
    draw_arrow(ax, (3.4, 12.4), (4.0, 12.4), label="Transmitted", style="->", color="#64748B")

    # 2. Proxy Intercepts
    draw_act(4.0, 12.8, 3.8, 0.9, "Intercept Flow in request()\nAssign Correlation ID (UUID)", border=C_PROXY)
    draw_arrow(ax, (5.9, 11.9), (5.9, 11.3), style="->", color=C_PROXY)

    # 3. Payload Normalization
    draw_act(4.0, 11.3, 3.8, 0.9, "Extract Transient Body &\nSet inspection_status", border=C_PROXY)
    draw_arrow(ax, (7.8, 10.85), (8.4, 10.85), label="POST /analyze\n(X-ARGUS-API-Key)", style="->", color=C_ORCH)

    # 4. Orchestrator Receives
    draw_act(8.4, 11.3, 3.8, 0.9, "Validate Envelope Schema\n& Trigger Stage Pipeline", border=C_ORCH)
    draw_arrow(ax, (10.3, 10.4), (10.3, 9.8), style="->", color=C_ORCH)

    # Fork Bar for Concurrent Stage 1 Agents
    ax.plot([12.7, 16.5], [9.8, 9.8], color="#1E293B", linewidth=4.0, zorder=5)
    draw_arrow(ax, (10.3, 9.8), (12.7, 9.8), style="->", color=C_ORCH)

    # Concurrent Agents in Cluster
    draw_act(12.7, 9.4, 3.8, 0.7, "Content Agent (Regex, Entropy, Doc)", border=C_AGENT)
    draw_act(12.7, 8.4, 3.8, 0.7, "Destination Trust Agent (SNI, Rep)", border=C_AGENT)
    draw_act(12.7, 7.4, 3.8, 0.7, "Behavior Risk Agent (Velocity, User)", border=C_AGENT)

    draw_arrow(ax, (13.3, 9.8), (13.3, 9.4), style="->", color=C_AGENT)
    draw_arrow(ax, (14.6, 9.8), (14.6, 8.4), style="->", color=C_AGENT)
    draw_arrow(ax, (15.9, 9.8), (15.9, 7.4), style="->", color=C_AGENT)

    # Join Bar
    ax.plot([12.7, 16.5], [6.3, 6.3], color="#1E293B", linewidth=4.0, zorder=5)
    draw_arrow(ax, (13.3, 8.7), (13.3, 6.3), style="->", color=C_AGENT)
    draw_arrow(ax, (14.6, 7.7), (14.6, 6.3), style="->", color=C_AGENT)
    draw_arrow(ax, (15.9, 6.7), (15.9, 6.3), style="->", color=C_AGENT)

    # Stage 2: Policy Evaluation Agent
    draw_act(12.7, 5.9, 3.8, 0.7, "Stage 2: Policy Evaluation Agent\nMap Findings to Policy Rules", border=C_AGENT)
    draw_arrow(ax, (14.6, 6.3), (14.6, 5.9), style="->", color=C_AGENT)

    # Stage 3: Risk Assessment
    draw_act(12.7, 4.9, 3.8, 0.7, "Stage 3: Risk Assessment Agent\nCalibrate 0-100 Risk Score", border=C_AGENT)
    draw_arrow(ax, (14.6, 5.2), (14.6, 4.9), style="->", color=C_AGENT)

    # Deterministic Decision Engine Authority
    draw_act(17.1, 4.9, 3.0, 1.2, "Deterministic Decision Engine\n[AUTHORITY INVARIANT]\nStrict Policy Evaluation\nALLOW / WARN / BLOCK",
             fill=C_DECISION_BG, border=C_DECISION, fontsize=7.5)
    draw_arrow(ax, (16.5, 4.5), (17.1, 4.5), label="Findings & Score", style="->", color=C_DECISION)

    # Stage 4: Explanation Agent
    draw_act(12.7, 3.6, 3.8, 0.7, "Stage 4: Explanation Agent\nGround Human-Readable Audit Reason", border=C_AGENT)
    draw_arrow(ax, (18.6, 3.7), (16.5, 3.7), label="Decision Outcome", style="->", color=C_AGENT)

    # Return AnalysisResponse to Gateway
    draw_act(8.4, 3.6, 3.8, 0.8, "Assemble AnalysisResponse\n(Tripartite Status Envelope)", border=C_ORCH)
    draw_arrow(ax, (12.7, 3.25), (12.2, 3.25), style="->", color=C_ORCH)
    draw_arrow(ax, (8.4, 3.25), (7.8, 3.25), label="HTTP 200 JSON", style="->", color=C_PROXY)

    # Gateway Decision Diamond
    diamond_pts = [[5.9, 2.5], [6.6, 2.0], [5.9, 1.5], [5.2, 2.0]]
    diamond = Polygon(diamond_pts, closed=True, facecolor="#FFFBEB", edgecolor="#D97706", linewidth=1.5, zorder=5)
    ax.add_patch(diamond)
    ax.text(5.9, 2.0, "Decision ==\nBLOCK?", color=TEXT_MAIN, fontsize=7.5, fontweight="bold",
            ha="center", va="center", family=FONT_FAMILY, zorder=6)
    draw_arrow(ax, (5.9, 2.8), (5.9, 2.5), style="->", color=C_PROXY)

    # Decision Branch: YES (BLOCK)
    draw_act(0.8, 2.4, 2.6, 0.8, "Return HTTP 403\nCustom Security Page", border="#DC2626")
    draw_arrow(ax, (5.2, 2.0), (3.4, 2.0), label="YES [BLOCK]", style="->", color="#DC2626")

    # Decision Branch: NO (ALLOW / WARN)
    draw_act(20.5, 2.4, 2.8, 0.8, "Forward to Upstream\nDestination Server", border="#16A34A")
    draw_arrow(ax, (6.6, 2.0), (20.5, 2.0), label="NO [ALLOW / WARN]", style="->", color="#16A34A")

    # Final Audit & Purge
    draw_act(4.0, 0.9, 3.8, 0.6, "EnforcementLogger writes audit log\nPurge transient body from RAM", border="#475569")
    draw_arrow(ax, (2.1, 1.6), (4.0, 0.7), style="->", color="#64748B")
    draw_arrow(ax, (21.9, 1.6), (7.8, 0.7), style="->", color="#64748B")

    save_diagram(fig, "activity_diagram")


# =============================================================
# 4. OBJECT DIAGRAM
# =============================================================
def generate_object_diagram():
    fig, ax = plt.subplots(figsize=(22, 14), facecolor=BG_COLOR)
    ax.set_facecolor(BG_COLOR)
    ax.set_xlim(0, 22)
    ax.set_ylim(0, 14)
    ax.axis("off")
    
    # Title
    ax.text(11, 13.5, "ARGUS AI — Concrete Runtime Object Instance Diagram",
            color=TEXT_MAIN, fontsize=18, fontweight="bold", ha="center", family=FONT_FAMILY)
    ax.text(11, 13.15, "Snapshot of Live Memory State During a Blocked PCI & Secret Key Leak Event",
            color=TEXT_MUTED, fontsize=11, ha="center", family=FONT_FAMILY)

    def draw_uml_object(x, y, w, h, inst_name, class_name, slots, header_bg="#1E3A8A", border="#64748B"):
        """Draws an object instance with underlined title: name : Class."""
        card = FancyBboxPatch((x, y - h), w, h, boxstyle="round,pad=0.0,rounding_size=0.15",
                              facecolor="#FFFFFF", edgecolor=border, linewidth=1.2, zorder=2)
        ax.add_patch(card)
        
        header_h = 0.5
        header_box = FancyBboxPatch((x, y - header_h), w, header_h, boxstyle="round,pad=0.0,rounding_size=0.15",
                                    facecolor=header_bg, edgecolor=border, linewidth=1.2, zorder=3)
        ax.add_patch(header_box)
        
        full_title = f"{inst_name} : {class_name}"
        ax.text(x + w/2, y - header_h/2, full_title, color="#FFFFFF", fontsize=9.5,
                fontweight="bold", ha="center", va="center", family=FONT_FAMILY, zorder=4)
        
        curr_y = y - header_h - 0.15
        for s in slots:
            ax.text(x + 0.15, curr_y, s, color=TEXT_CODE, fontsize=7.8,
                    va="center", family="monospace", zorder=4)
            curr_y -= 0.22

    # 1. Client Instance
    draw_uml_object(0.8, 12.5, 3.4, 2.0, "client_conn", "TestClientConnection",
                    ["client_ip = \"192.168.1.105\"",
                     "port = 54822",
                     "user_agent = \"DataSync-Agent/3.1\"",
                     "session_id = \"sess-corp-8821\""],
                    header_bg="#334155", border="#334155")

    # 2. NormalizedEvent Instance
    draw_uml_object(5.0, 12.5, 4.8, 2.8, "event_norm", "NormalizedEvent",
                    ["event_id = \"3f91a240-8b1e-42aa-b8ef-1011\"",
                     "correlation_id = \"corr-2026-9921-prod\"",
                     "method = \"POST\"",
                     "destination_host = \"api.untrusted-storage.io\"",
                     "destination_port = 443",
                     "sanitized_path = \"/v1/customer_records\"",
                     "content_type = \"application/json\"",
                     "inspection_status = InspectionStatus.inspected",
                     "inspectable_content = \"[TRANSIENT_IN_MEMORY]\""],
                    header_bg=C_CORE, border=C_CORE)

    # 3. Agent Result: Content Inspection
    draw_uml_object(10.8, 12.5, 4.4, 2.0, "content_res", "AgentResult",
                    ["agent_name = \"content_inspection\"",
                     "status = AgentStatus.completed",
                     "latency_ms = 14.8",
                     "reason_codes = [\"PCI_FOUND\", \"SECRET_KEY\"]",
                     "limitations = []"],
                    header_bg=C_AGENT, border=C_AGENT)

    # 4. Discrete Findings
    draw_uml_object(16.0, 12.5, 5.2, 2.3, "find_pci", "Finding",
                    ["finding_id = \"fnd-pci-881\"",
                     "detector_name = \"credit_card_detector\"",
                     "category = \"PCI_DSS\"",
                     "severity = SeverityEnum.CRITICAL",
                     "confidence = 0.99",
                     "redacted_evidence = \"4111-XXXX-XXXX-1111\"",
                     "start_offset = 142, end_offset = 158"],
                    header_bg=C_ENFORCE, border=C_ENFORCE)

    draw_uml_object(16.0, 9.8, 5.2, 2.3, "find_secret", "Finding",
                    ["finding_id = \"fnd-sec-904\"",
                     "detector_name = \"aws_secret_key_detector\"",
                     "category = \"CREDENTIAL_SECRET\"",
                     "severity = SeverityEnum.HIGH",
                     "confidence = 0.96",
                     "redacted_evidence = \"AKIA****************\"",
                     "start_offset = 210, end_offset = 230"],
                    header_bg=C_ENFORCE, border=C_ENFORCE)

    # 5. Agent Result: Destination Trust
    draw_uml_object(10.8, 10.1, 4.4, 1.8, "dest_res", "AgentResult",
                    ["agent_name = \"destination_trust\"",
                     "status = AgentStatus.completed",
                     "latency_ms = 6.2",
                     "reason_codes = [\"UNTRUSTED_EXTERNAL\"]"],
                    header_bg=C_AGENT, border=C_AGENT)

    # 6. Agent Result: Behavior Risk
    draw_uml_object(10.8, 7.9, 4.4, 1.8, "behavior_res", "AgentResult",
                    ["agent_name = \"behavior_risk\"",
                     "status = AgentStatus.completed",
                     "latency_ms = 11.5",
                     "reason_codes = [\"OFF_HOURS_BURST\"]"],
                    header_bg=C_AGENT, border=C_AGENT)

    # 7. Agent Result: Policy Evaluation
    draw_uml_object(5.0, 7.9, 4.8, 1.8, "policy_res", "AgentResult",
                    ["agent_name = \"policy_evaluation\"",
                     "status = AgentStatus.completed",
                     "matched_rules = [\"DENY_EXTERNAL_PCI\"]"],
                    header_bg=C_AGENT, border=C_AGENT)

    # 8. Deterministic Decision Engine Instance
    draw_uml_object(0.8, 7.9, 3.8, 2.0, "decision_eng", "DeterministicDecisionEngine",
                    ["policy_version = \"enterprise_strict_v2\"",
                     "active_block_rules = 42",
                     "override_allowed = False  # Invariant",
                     "evaluated_decision = PolicyDecision.BLOCK"],
                    header_bg=C_DECISION, border=C_DECISION)

    # 9. AnalysisResponse Instance
    draw_uml_object(0.8, 5.2, 5.2, 2.4, "resp_obj", "AnalysisResponse",
                    ["event_id = \"3f91a240-8b1e-42aa-b8ef-1011\"",
                     "correlation_id = \"corr-2026-9921-prod\"",
                     "policy_decision = PolicyDecision.BLOCK",
                     "risk_score = 98",
                     "risk_level = RiskLevel.CRITICAL",
                     "explanation = \"Blocked: Unmasked PCI card & AWS",
                     "               secret to untrusted cloud destination.\""],
                    header_bg=C_CORE, border=C_CORE)

    # 10. Enforcement Log Instance
    draw_uml_object(7.0, 5.2, 5.2, 2.2, "enforce_log", "EnforcementLogRecord",
                    ["correlation_id = \"corr-2026-9921-prod\"",
                     "policy_decision = PolicyDecision.BLOCK",
                     "inspection_status = InspectionStatus.inspected",
                     "enforcement_status = EnforcementStatus.blocked",
                     "http_status_returned = 403",
                     "upstream_transmitted = False"],
                    header_bg=C_PROXY, border=C_PROXY)

    # --- Instance Links ---
    # client_conn -> event_norm
    draw_arrow(ax, (4.2, 11.5), (5.0, 11.5), label="originates", style="->", color="#334155")
    # event_norm -> content_res
    draw_arrow(ax, (9.8, 11.5), (10.8, 11.5), label="evaluated by", style="->", color=C_CORE)
    # content_res -> findings
    draw_arrow(ax, (15.2, 11.8), (16.0, 11.8), label="findings[0]", style="->", color=C_AGENT)
    draw_arrow(ax, (15.2, 11.0), (16.0, 10.0), label="findings[1]", style="->", color=C_AGENT)
    # event_norm -> dest_res, behavior_res
    draw_arrow(ax, (7.4, 9.7), (10.8, 9.2), style="->", color=C_CORE)
    draw_arrow(ax, (7.4, 9.7), (10.8, 7.2), style="->", color=C_CORE)
    # Agents -> policy_res
    draw_arrow(ax, (10.8, 8.5), (9.8, 7.3), label="feeds", style="->", color=C_AGENT)
    # policy_res -> decision_eng
    draw_arrow(ax, (5.0, 7.0), (4.6, 7.0), label="enforces", style="->", color=C_DECISION)
    # decision_eng -> resp_obj
    draw_arrow(ax, (2.7, 5.9), (2.7, 5.2), label="produces", style="->", color=C_CORE)
    # resp_obj -> enforce_log
    draw_arrow(ax, (6.0, 4.0), (7.0, 4.0), label="audits", style="->", color=C_PROXY)

    save_diagram(fig, "object_diagram")


if __name__ == "__main__":
    print("Generating ARGUS AI Architectural Diagrams...")
    generate_class_diagram()
    generate_state_diagram()
    generate_activity_diagram()
    generate_object_diagram()
    print("All 4 diagrams generated successfully!")
