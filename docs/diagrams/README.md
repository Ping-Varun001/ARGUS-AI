# ARGUS AI — System Architectural Diagrams

This document contains the visual UML diagrams for **ARGUS AI**, generated from the authoritative architecture specification (`docs/blueprint.md` and `docs/architecture.md`). Both high-resolution rendered PNG images (300 DPI) and interactive diagrams are provided below.

---

## 1. Class Diagram

The Class Diagram captures the static structure of ARGUS AI across four core packages:
1. **`argus_ai.proxy`**: The inline `mitmproxy` interceptor, payload normalizer, and enforcement logger.
2. **`argus_ai.core`**: Immutable data contracts (`NormalizedEvent`, `Finding`, `AgentResult`, `AnalysisResponse`) and tripartite status enumerations.
3. **`argus_ai.orchestrator`**: The FastAPI analysis coordinator and the authoritative `DeterministicDecisionEngine`.
4. **`argus_ai.agents`**: The evidence-only inspection hierarchy inheriting from `BaseAgent` across four pipelined stages.

![Class Diagram](C:/Users/Lenovo/.gemini/antigravity/brain/30bf9c84-ea89-4f54-9bc4-45dff2ab56df/class_diagram.png)

*High-resolution vector files:*
- PNG: [class_diagram.png](file:///D:/ARGUS%20AI/docs/diagrams/class_diagram.png)
- SVG: [class_diagram.svg](file:///D:/ARGUS%20AI/docs/diagrams/class_diagram.svg)

### Class Diagram (Mermaid Specification)
```mermaid
classDiagram
    direction TB

    class ArgusProxyAddon {
        -ArgusConfig config
        -httpx.Client client
        -EnforcementLogger logger
        +request(flow) void
        +response(flow) void
        +error(flow) void
    }

    class HttpNormalizer {
        -int max_body_bytes
        -list supported_types
        +normalize(flow) NormalizedEvent
        +extract_body(flow) str
    }

    class EnforcementLogger {
        -Session db_session
        +log_enforcement(record) void
    }

    class NormalizedEvent {
        +UUID event_id
        +UUID correlation_id
        +datetime timestamp_utc
        +str method
        +str destination_host
        +int destination_port
        +str content_type
        +InspectionStatus inspection_status
        +str inspectable_content
        +to_log_dict() dict
        +get_transient_body() str
    }

    class Finding {
        +str finding_id
        +str detector_name
        +str category
        +float confidence
        +SeverityEnum severity
        +str redacted_evidence
        +int start_offset
        +int end_offset
    }

    class AgentResult {
        +str agent_name
        +AgentStatus status
        +float latency_ms
        +list~Finding~ findings
        +list~str~ reason_codes
        +list~str~ limitations
        +has_critical_findings() bool
    }

    class AnalysisResponse {
        +UUID event_id
        +UUID correlation_id
        +PolicyDecision policy_decision
        +int risk_score
        +RiskLevel risk_level
        +dict agent_results
        +str explanation
        +is_blocking() bool
    }

    class AnalysisOrchestrator {
        -AgentRegistry registry
        -DeterministicDecisionEngine decision_engine
        +analyze(event) AnalysisResponse
        -run_stage1_parallel() dict
        -run_stage2_policy() dict
        -run_stage3_decision() dict
        -run_stage4_explanation() dict
    }

    class DeterministicDecisionEngine {
        -list policy_rules
        +evaluate(event, results) PolicyDecision
    }

    class BaseAgent {
        <<abstract>>
        +str name
        +int timeout_ms
        +analyze(event, ctx)* AgentResult
    }

    class ContentInspectionAgent {
        -list regex_detectors
        -Shannon entropy_detector
        +analyze(event, ctx) AgentResult
    }

    class DestinationTrustAgent {
        -DomainReputation domain_db
        +analyze(event, ctx) AgentResult
    }

    class BehaviorRiskAgent {
        -VelocityDB velocity_tracker
        +analyze(event, ctx) AgentResult
    }

    class PolicyEvaluationAgent {
        -list active_policies
        +analyze(event, ctx) AgentResult
    }

    class RiskAssessmentAgent {
        -Rubric rubric
        +analyze(event, ctx) AgentResult
    }

    class ExplanationAgent {
        -Jinja2 template_engine
        +analyze(event, ctx) AgentResult
    }

    ArgusProxyAddon ..> HttpNormalizer : uses
    ArgusProxyAddon ..> EnforcementLogger : records
    HttpNormalizer ..> NormalizedEvent : creates
    ArgusProxyAddon ..> AnalysisOrchestrator : HTTP POST /analyze
    AnalysisOrchestrator ..> NormalizedEvent : consumes
    AnalysisOrchestrator --> DeterministicDecisionEngine : delegates authority
    DeterministicDecisionEngine ..> AnalysisResponse : sets policy_decision
    AnalysisResponse *-- AgentResult : 1..*
    AgentResult *-- Finding : 0..*
    BaseAgent <|-- ContentInspectionAgent
    BaseAgent <|-- DestinationTrustAgent
    BaseAgent <|-- BehaviorRiskAgent
    BaseAgent <|-- PolicyEvaluationAgent
    BaseAgent <|-- RiskAssessmentAgent
    BaseAgent <|-- ExplanationAgent
    AnalysisOrchestrator o-- BaseAgent : manages
```

---

## 2. State Diagram

The State Diagram illustrates the complete lifecycle of a network transaction through ARGUS AI's **tripartite status model**:
1. `inspection_status`: Factual visibility of payload content (`inspected`, `metadata_only`, `unsupported_protocol`, `body_too_large`, `extraction_failed`, `not_attempted`).
2. `policy_decision`: Authoritative outcome evaluated exclusively by the Deterministic Engine (`ALLOW`, `WARN`, `BLOCK`, `ESCALATE`).
3. `enforcement_status`: Actual network action taken at the proxy socket (`forwarded`, `blocked`, `forwarded_with_warning`, `escalated`, `enforcement_failed`).

![State Diagram](C:/Users/Lenovo/.gemini/antigravity/brain/30bf9c84-ea89-4f54-9bc4-45dff2ab56df/state_diagram.png)

*High-resolution vector files:*
- PNG: [state_diagram.png](file:///D:/ARGUS%20AI/docs/diagrams/state_diagram.png)
- SVG: [state_diagram.svg](file:///D:/ARGUS%20AI/docs/diagrams/state_diagram.svg)

### State Diagram (Mermaid Specification)
```mermaid
stateDiagram-v2
    [*] --> Intercepted : TCP/TLS Connect

    state Intercepted {
        [*] --> ExtractMetadata : Ingress Hook
        ExtractMetadata --> CheckInspectionFeasibility : Generate X-ARGUS-Request-ID
        
        state CheckInspectionFeasibility <<choice>>
        CheckInspectionFeasibility --> UnsupportedProtocol : HTTP/3 / QUIC
        CheckInspectionFeasibility --> BodyTooLarge : size > max_body_bytes
        CheckInspectionFeasibility --> MetadataOnly : CONNECT tunnel without MITM
        CheckInspectionFeasibility --> ExtractionFailed : Corrupt Archive / Malformed
        CheckInspectionFeasibility --> Inspected : Supported MIME parsed
    }

    state "Orchestrated Analysis Pipeline" as Pipeline {
        [*] --> Stage1_Parallel : POST /analyze
        state Stage1_Parallel {
            Content_Agents
            Destination_Agents
            Behavior_Agents
        }
        Stage1_Parallel --> Stage2_PolicyEval : Synchronize Results
        Stage2_PolicyEval --> Stage3_DeterministicAuthority : Matched Rules
        Stage3_DeterministicAuthority --> Stage4_GroundedExplanation : Final Decision
    }

    Intercepted --> Pipeline : NormalizedEvent Envelope

    state PolicyDecisionChoice <<choice>>
    Pipeline --> PolicyDecisionChoice : Decision Resolution

    PolicyDecisionChoice --> Blocked : decision == BLOCK
    PolicyDecisionChoice --> Warned : decision == WARN
    PolicyDecisionChoice --> Escalated : decision == ESCALATE
    PolicyDecisionChoice --> Allowed : decision == ALLOW

    state Blocked {
        enforcement_blocked : Emit HTTP 403 Forbidden\nZero Upstream Contact
    }

    state Warned {
        enforcement_warned : Inject X-ARGUS-Warning Header\nForward Upstream
    }

    state Escalated {
        enforcement_escalated : Hold Flow for Review\nEmit Security Incident
    }

    state Allowed {
        enforcement_forwarded : Clean Forward to Destination
    }

    Blocked --> AuditAndPurge : Socket Closed
    Warned --> AuditAndPurge : Upstream Replied
    Escalated --> AuditAndPurge : Incident Recorded
    Allowed --> AuditAndPurge : Upstream Replied

    state AuditAndPurge {
        AuditRecorded : Persist Correlation ID & Decision to DB
        MemoryPurged : Invariant: Transient Payload Wiped from RAM
    }

    AuditAndPurge --> [*] : Flow Complete
```

---

## 3. Activity Diagram

The Activity Diagram portrays the concurrent end-to-end execution path across six swimlanes:
- **Client**: Originating HTTP/HTTPS user agent or test harness.
- **Proxy Gateway**: The `mitmproxy` gateway capturing requests and enforcing decisions.
- **Analysis API / Orchestrator**: Local authenticated API managing execution stages.
- **Agent Cluster**: Concurrent and pipelined evidence generators (Stages 1–4).
- **Deterministic Decision Engine**: Authoritative policy evaluator that guarantees hard security boundaries.
- **Upstream Destination & Audit DB**: Target service receipt and persistent compliance audit.

![Activity Diagram](C:/Users/Lenovo/.gemini/antigravity/brain/30bf9c84-ea89-4f54-9bc4-45dff2ab56df/activity_diagram.png)

*High-resolution vector files:*
- PNG: [activity_diagram.png](file:///D:/ARGUS%20AI/docs/diagrams/activity_diagram.png)
- SVG: [activity_diagram.svg](file:///D:/ARGUS%20AI/docs/diagrams/activity_diagram.svg)

### Activity Flowchart (Mermaid Specification)
```mermaid
flowchart TD
    subgraph Client["Client"]
        C1(["Start"]) --> C2["Initiate HTTP/HTTPS Request"]
    end

    subgraph Proxy["Proxy Gateway (mitmproxy)"]
        C2 --> P1["Intercept in request(flow)"]
        P1 --> P2["Assign Correlation ID (UUID) & Extract Headers"]
        P2 --> P3["Extract Transient Body & Evaluate Protocol Limits"]
        P3 --> P4["Construct NormalizedEvent Envelope"]
    end

    subgraph Orchestrator["Analysis API & Orchestrator"]
        P4 -->|POST /analyze with X-ARGUS-API-Key| O1["Validate Auth & Schema"]
        O1 --> O2{"Fork Stage 1 Concurrent"}
    end

    subgraph Agents["Inspection Agent Cluster"]
        O2 --> A1["Content Inspection Agent\n(Regex, Entropy, Doc Extract)"]
        O2 --> A2["Destination Trust Agent\n(SNI, Reputation, TLS)"]
        O2 --> A3["Behavior Risk Agent\n(Velocity, User Context)"]
        
        A1 --> J1{"Join Stage 1"}
        A2 --> J1
        A3 --> J1

        J1 --> A4["Stage 2: Policy Evaluation Agent\n(Map Findings to Org Rules)"]
        A4 --> A5["Stage 3: Risk Assessment Agent\n(Compute Calibrated 0-100 Score)"]
    end

    subgraph DecisionEngine["Deterministic Decision Engine"]
        A5 --> D1["Deterministic Policy Evaluation\n(Hard Rules Override Risk/LLM)"]
        D1 --> D2["Assign policy_decision:\nALLOW | WARN | BLOCK | ESCALATE"]
    end

    subgraph Explanation["Stage 4: Post-Decision"]
        D2 --> E1["Explanation Agent\n(Synthesize Grounded Audit Reason)"]
        E1 --> O3["Assemble AnalysisResponse"]
    end

    O3 -->|HTTP 200 AnalysisResponse| P5{"policy_decision == BLOCK?"}

    subgraph Enforcement["Proxy Socket Enforcement"]
        P5 -- Yes --> P6["Abort Upstream Connection\nReturn HTTP 403 to Client"]
        P5 -- No / WARN --> P7["Inject X-ARGUS-Warning\nForward Upstream"]
        P5 -- No / ALLOW --> P8["Forward Request to Target"]
    end

    subgraph Destination["Upstream Destination"]
        P7 --> U1["Process Request"]
        P8 --> U1
        U1 --> U2["Return Response"]
    end

    U2 --> P9["Relay Response to Client"]
    P6 --> P10["EnforcementLogger persists audit record\nPurge transient body from RAM"]
    P9 --> P10
    P10 --> C3(["End Activity"])
```

---

## 4. Object Diagram

The Object Diagram illustrates a concrete runtime memory snapshot during an active transaction where an outbound request violates enterprise DLP policy (attempted transmission of unmasked credit cards and AWS credentials to an untrusted external host).

![Object Diagram](C:/Users/Lenovo/.gemini/antigravity/brain/30bf9c84-ea89-4f54-9bc4-45dff2ab56df/object_diagram.png)

*High-resolution vector files:*
- PNG: [object_diagram.png](file:///D:/ARGUS%20AI/docs/diagrams/object_diagram.png)
- SVG: [object_diagram.svg](file:///D:/ARGUS%20AI/docs/diagrams/object_diagram.svg)

### Object Relationships (Mermaid Specification)
```mermaid
graph TD
    subgraph Instances["Live Runtime Instance Topology"]
        CLI["client_conn : TestClientConnection\n------------------------------------\nclient_ip = '192.168.1.105'\nport = 54822\nuser_agent = 'DataSync-Agent/3.1'\nsession_id = 'sess-corp-8821'"]

        EVT["event_norm : NormalizedEvent\n------------------------------------\nevent_id = '3f91a240-8b1e-42aa'\ncorrelation_id = 'corr-2026-9921-prod'\nmethod = 'POST'\ndestination_host = 'api.untrusted-storage.io'\ninspection_status = inspected\ninspectable_content = '[TRANSIENT_MEMORY]'"]

        RES_C["content_res : AgentResult\n------------------------------------\nagent_name = 'content_inspection'\nstatus = completed\nlatency_ms = 14.8\nreason_codes = ['PCI_FOUND', 'SECRET_KEY']"]

        RES_D["dest_res : AgentResult\n------------------------------------\nagent_name = 'destination_trust'\nstatus = completed\nlatency_ms = 6.2\nreason_codes = ['UNTRUSTED_EXTERNAL']"]

        RES_B["behavior_res : AgentResult\n------------------------------------\nagent_name = 'behavior_risk'\nstatus = completed\nlatency_ms = 11.5\nreason_codes = ['OFF_HOURS_BURST']"]

        F_PCI["find_pci : Finding\n------------------------------------\nfinding_id = 'fnd-pci-881'\ndetector_name = 'credit_card_detector'\ncategory = 'PCI_DSS'\nseverity = CRITICAL\nconfidence = 0.99\nredacted_evidence = '4111-XXXX-XXXX-1111'"]

        F_SEC["find_sec : Finding\n------------------------------------\nfinding_id = 'fnd-sec-904'\ndetector_name = 'aws_secret_key_detector'\ncategory = 'CREDENTIAL_SECRET'\nseverity = HIGH\nconfidence = 0.96\nredacted_evidence = 'AKIA****************'"]

        RES_POL["policy_res : AgentResult\n------------------------------------\nagent_name = 'policy_evaluation'\nstatus = completed\nmatched_rules = ['DENY_EXTERNAL_PCI']"]

        ENG["decision_eng : DeterministicDecisionEngine\n------------------------------------\npolicy_version = 'enterprise_strict_v2'\nactive_block_rules = 42\noverride_allowed = False\nevaluated_decision = BLOCK"]

        RESP["resp_obj : AnalysisResponse\n------------------------------------\nevent_id = '3f91a240-8b1e-42aa'\ncorrelation_id = 'corr-2026-9921-prod'\npolicy_decision = BLOCK\nrisk_score = 98\nrisk_level = CRITICAL\nexplanation = 'Blocked: PCI card and AWS secret leak'"]

        LOG["enforce_log : EnforcementLogRecord\n------------------------------------\ncorrelation_id = 'corr-2026-9921-prod'\npolicy_decision = BLOCK\ninspection_status = inspected\nenforcement_status = blocked\nhttp_status_returned = 403\nupstream_transmitted = False"]
    end

    CLI -->|transmits| EVT
    EVT -->|evaluated by| RES_C
    EVT -->|evaluated by| RES_D
    EVT -->|evaluated by| RES_B
    RES_C -->|findings[0]| F_PCI
    RES_C -->|findings[1]| F_SEC
    RES_C -->|feeds| RES_POL
    RES_D -->|feeds| RES_POL
    RES_B -->|feeds| RES_POL
    RES_POL -->|enforces| ENG
    ENG -->|produces| RESP
    RESP -->|audited by| LOG
```
