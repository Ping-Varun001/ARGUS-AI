# ARGUS AI — Testing and Verification Guide

## 1. Testing Philosophy and Security Invariants
- **100% Offline Testing**: Unit, API, integration, and security tests run entirely offline with mock providers. No external LLMs, remote APIs, or live internet connections are permitted during automated test runs.
- **Strict Evidence Standards**: Real commands must be executed and their real terminal outputs reported. Test passes or metrics must never be invented.
- **Secret Redaction by Design**: Tests explicitly verify that credentials, bearer tokens, API keys, passwords, and cookies are masked across object representations (`repr`), string conversions (`str`), and logger streams.
- **Environment Isolation**: The shared fixture `reset_environment_and_caches` in `tests/conftest.py` clears cached settings (`get_settings.cache_clear()`) and resets the correlation context before and after each test case.

---

## 2. Test Execution Commands

### Running the Full Test Suite
```bash
pytest -v
```

### Running Specific Test Categories
```bash
# Run unit tests only
pytest -v -m unit

# Run security and secret-redaction tests only
pytest -v -m security

# Run a specific test module
pytest -v tests/unit/test_config.py
pytest -v tests/unit/test_logging.py
```

### Code Quality and Linting
```bash
# Check code with Ruff
ruff check .

# Automatically apply safe fixes
ruff check --fix .

# Verify formatting without modifying files
ruff format --check .

# Apply formatting
ruff format .
```

---

## 3. Test Suites Added in Phase 1

### A. Configuration Validation (`tests/unit/test_config.py`)
- `test_default_settings`: Asserts default values for ports, timeouts, body sizes, failure policy, and log level.
- `test_environment_variable_override`: Asserts environment variables prefixed with `ARGUS_` override defaults cleanly.
- `test_secret_redaction_in_repr_and_str`: Asserts `api_key` and `admin_api_key` are masked in `str()`, `repr()`, and `repr(settings)`. Plaintext is accessible only via `get_secret_value()`.
- `test_invalid_ports`: Asserts ports `< 1` or `> 65535` raise `ValidationError`.
- `test_invalid_body_bytes`: Asserts non-positive body byte limits raise `ValidationError`.
- `test_invalid_timeout`: Asserts non-positive timeouts raise `ValidationError`.
- `test_invalid_failure_policy`: Asserts invalid failure policy strings raise `ValidationError`.
- `test_empty_api_key`: Asserts empty API keys raise `ValidationError`.
- `test_get_settings_cached`: Asserts `get_settings()` returns a cached singleton.

### B. Logging and Redaction (`tests/unit/test_logging.py`)
- `test_redact_bearer_token`: Verifies Bearer tokens in headers/messages are replaced with `[REDACTED]`.
- `test_redact_basic_auth`: Verifies Base64 Basic auth credentials are replaced with `[REDACTED]`.
- `test_redact_cookie`: Verifies session cookies in headers/messages are replaced with `[REDACTED]`.
- `test_redact_api_key_and_password`: Verifies key-value secrets (`api_key=...`, `password=...`) are masked.
- `test_redact_common_token_prefixes`: Verifies standard API tokens (`sk-...`, `ghp_...`) are masked.
- `test_non_sensitive_text_remains_unchanged`: Verifies non-sensitive operational log lines are preserved without corruption.
- `test_redaction_filter_in_logger`: Verifies `RedactionFilter` attached to a `logging.Logger` stream handler intercepts and sanitizes log lines in real time.
- `test_request_id_filter_context`: Verifies `RequestIdFilter` injects correlation request ID from `ContextVar`, defaulting to `"-"` when unset.
- `test_configure_logging_integration`: Verifies root and `argus_ai` loggers initialize cleanly with UTC formatter and stream handler.

### C. Destination Simulator & Enforcement Proof (`tests/unit/test_destination_simulator.py`)
- `test_health_check`: Asserts destination health endpoint returns 200 and healthy status.
- `test_direct_receipt_success`: Asserts synthetic request with `X-ARGUS-Request-ID` is stored with SHA256 and retrievable via lookup.
- `test_missing_request_id_returns_400`: Asserts request lacking the header is rejected with HTTP 400.
- `test_lookup_unknown_id_returns_404`: Asserts querying an unknown request ID returns HTTP 404.
- `test_raw_payload_not_stored`: Asserts raw sensitive body text never appears in receipt models, repr, or strings (only SHA256 and size exist).
- `test_sensitive_headers_redacted_in_receipt`: Asserts Authorization, Cookie, and API tokens in incoming headers are scrubbed before storage.
- `test_duplicate_request_id_updates_receipt`: Asserts repeated request IDs update stored records cleanly.
- `test_reset_store_permitted_in_test_mode`: Asserts store reset succeeds when test mode is enabled.
- `test_reset_store_forbidden_outside_test_mode`: Asserts store reset returns HTTP 403 Forbidden outside test mode.
- `test_positive_control_confirmed_absent`: Asserts `verify_absence_with_positive_control()` returns `CONFIRMED_ABSENT` after positive control ping arrives and settle polling elapses.
- `test_positive_control_detects_received_request`: Asserts helper returns `RECEIVED` if target request arrived at destination.
- `test_positive_control_inconclusive_when_destination_dead`: Asserts helper returns `INCONCLUSIVE` (never `CONFIRMED_ABSENT`) when destination is unreachable or down.

### D. Schemas, Contracts & Analysis API (`tests/unit/test_schemas_and_api.py`)
- `test_enum_immutability_and_values`: Asserts tripartite enums (`PolicyDecision`, `InspectionStatus`, `EnforcementStatus`, `AgentStatus`) contain exact required values.
- `test_finding_and_agent_result_contract`: Asserts `Finding` and `AgentResult` validate confidence ranges and field types.
- `test_enforcement_result_contract`: Asserts `EnforcementResult` validates all enforcement tracking attributes.
- `test_transient_inspectable_content_privacy_invariants`: Asserts `inspectable_content` is strictly absent from `__repr__`, `__str__`, `model_dump()`, `model_dump_json()`, and `to_persistence_model()`.
- `test_api_health_and_readiness`: Asserts `/health` and `/health/ready` return 200 OK.
- `test_analysis_endpoint_requires_auth`: Asserts `/api/v1/analyze` rejects missing and invalid `X-ARGUS-API-Key` with HTTP 401.
- `test_analysis_endpoint_placeholder_response`: Asserts successful `/api/v1/analyze` returns clearly marked placeholder (`is_placeholder=True`).
- `test_analysis_endpoint_payload_size_limits`: Asserts payloads exceeding configured limits return HTTP 413.
- `test_analysis_endpoint_validation_error_sanitization`: Asserts schema validation errors return clean HTTP 422 without raw input leakage.

### E. Detectors & Policy Configuration (`tests/unit/test_detectors_and_policy.py`)
- `test_synthetic_secrets_detector_positives_and_redaction`: Matches `RULE-SYN-SEC-001`, `RULE-SYN-SEC-002`, `RULE-SYN-SEC-003`; asserts proper redaction and offsets.
- `test_synthetic_identifiers_detector_positives_and_redaction`: Matches synthetic SSN, PCI card, employee IDs; verifies masked evidence.
- `test_email_detector_positives_and_redaction`: Matches email addresses; verifies username redaction.
- `test_test_markers_detector_positives`: Matches explicit test trigger markers (`TEST_POLICY_TRIGGER_BLOCK`, `TEST_POLICY_TRIGGER_WARN`, etc.).
- `test_benign_negatives_and_false_positive_resistance`: Evaluates benign code, documentation, and prose; asserts zero false-positive findings.
- `test_detector_input_cap_and_truncation`: Verifies 64 KB per-detector input capping and limitation recording.
- `test_redos_and_adversarial_timing_all_patterns`: Executes 100,000-character adversarial probes; verifies all detectors finish in <150 ms.
- `test_detectors_on_dev_and_held_out_examples`: Validates detector performance on evaluation dataset dev samples.
- `test_default_policy_loads_and_validates`: Validates default policy schema, 32-entry D2 inspection matrix, and D3 failure policy.
- `test_policy_incomplete_inspection_matrix_fails_loudly`: Asserts missing statuses or destination classes raise loud validation errors.
- `test_policy_conflicting_destinations_fails_loudly`: Asserts overlapping hosts in allow/restrict/deny lists fail loudly.
- `test_policy_host_classification`: Tests classification into approved, restricted, prohibited, or unknown.
- `test_policy_mandatory_block_cannot_be_overridden`: Verifies mandatory rules cannot be downgraded by advisory rules or scores.
- `test_policy_json_file_roundtrip`: Verifies JSON serialization, file saving, and file loading roundtrips.
- `test_redaction_utilities_safety`: Verifies string boundary preservation and middle masking.

### F. Content Inspection Agent (`tests/unit/test_content_agent.py`)
- `test_content_agent_synthetic_secrets_detected`: Validates detection of synthetic API keys and model provider tokens.
- `test_content_agent_benign_text_no_findings`: Asserts zero findings and `CONTENT_INSPECTION_NO_FINDINGS` on benign text.
- `test_content_agent_empty_and_none_content`: Asserts completed status with `CONTENT_EMPTY` on empty/None input.
- `test_content_agent_unavailable_inspection_status_skipped`: Parametrized test across 7 uninspected statuses asserting `AgentStatus.SKIPPED`, limitation recording, and never labeling uninspected traffic clean.
- `test_content_agent_output_findings_capped`: Asserts findings count is capped at configured maximum with truncation notices.
- `test_content_agent_timeout_handling`: Asserts execution exceeding per-agent timeout returns `AgentStatus.TIMED_OUT` with sanitized error code.
- `test_content_agent_exception_boundary_handling`: Asserts unhandled detector errors return `AgentStatus.FAILED` without leaking input payloads.
- `test_content_agent_privacy_raw_content_never_logged_or_exposed`: Asserts raw secrets are absent from `AgentResult`, logs, and string representations.
- `test_content_agent_untrusted_instruction_text_does_not_affect_detection`: Proves prompt-injection instructions inside content are treated as passive data.
- `test_content_agent_oversized_content_truncates_safely`: Asserts oversized content > 64KB truncates cleanly with limitations recorded.
- `test_content_agent_malformed_content_handles_gracefully`: Asserts control characters and malformed bytes are handled gracefully.

### G. Destination Trust and Policy Agents (`tests/unit/test_destination_and_policy_agents.py`)
- `test_normalize_host_schemes_and_paths`: Verifies stripping of schemes (`https://`), URL paths, query parameters, and fragments.
- `test_normalize_host_ports`: Verifies port extraction and stripping for hostnames, IPv4, and bracketed IPv6.
- `test_normalize_host_trailing_dot_and_case`: Verifies FQDN trailing dot stripping and lowercase normalization.
- `test_normalize_host_lookalike_punycode_resistance`: Proves Unicode homoglyph lookalikes (Cyrillic homoglyphs) are converted to Punycode, preventing spoofing of allowed domains.
- `test_normalize_host_missing_and_empty`: Asserts missing/empty destination yields None with limitation.
- `test_destination_agent_approved`: Verifies approved destination classification with LOW severity and `DESTINATION_APPROVED` reason code.
- `test_destination_agent_restricted`: Verifies restricted destination classification with MEDIUM severity and `DESTINATION_RESTRICTED` reason code.
- `test_destination_agent_prohibited`: Verifies prohibited destination classification with HIGH severity and `DESTINATION_PROHIBITED` reason code.
- `test_destination_agent_unknown`: Verifies unknown destination classification without malicious reputation claims.
- `test_destination_agent_missing_host`: Verifies missing host handling yields unknown with limitation.
- `test_destination_agent_homoglyph_spoof_fails_to_unknown`: Verifies spoofed lookalike domain fails allow-list check and falls through to unknown.
- `test_policy_agent_mandatory_secret_block`: Verifies mandatory secret match produces `MANDATORY_ACTION_BLOCK` and CRITICAL finding.
- `test_policy_agent_mandatory_prohibited_destination_block`: Verifies destination-only mandatory rule produces `MANDATORY_ACTION_BLOCK`.
- `test_policy_agent_combined_rule_match_pii_to_unknown`: Verifies combined rule `POL-MAND-PII-RESTRICT` matches synthetic PII to unknown destination.
- `test_policy_agent_combined_rule_non_match_pii_to_approved`: Verifies combined rule does NOT match when destination is approved.
- `test_policy_agent_advisory_email_warning`: Verifies advisory rule `POL-ADV-WARN-EMAIL` produces advisory WARN action.
- `test_policy_agent_test_trigger_markers`: Verifies explicit test markers trigger BLOCK, WARN, and ESCALATE actions.
- `test_policy_agent_clean_event_no_rules_matched`: Verifies benign event against approved destination produces zero findings and `POLICY_NO_RULES_MATCHED`.
- `test_policy_agent_detects_invalid_configuration`: Verifies invalid policy structure triggers `AgentStatus.FAILED` (`INVALID_POLICY_CONFIGURATION`), never silently disabling controls.
- `test_policy_agent_session_attribute_handling`: Verifies authorized session ID in event metadata is acknowledged in agent limitations.
- `test_policy_agent_does_not_mutate_or_enforce`: Verifies agent returns evidence only and does not execute network enforcement.
- `test_agents_timeout_enforcement`: Verifies both agents honor deadline budget and return `AgentStatus.TIMED_OUT`.

### H. Risk Assessment and Explanation Agents (`tests/unit/test_risk_and_explanation_agents.py`)
- `test_score_to_risk_level_cutoffs`: Asserts exact cutoff thresholds for LOW, MEDIUM, HIGH, and CRITICAL per rubric.
- `test_risk_agent_clean_traffic_zero_score`: Asserts clean event to approved destination scores 0.0 (LOW).
- `test_risk_agent_single_finding_and_caps`: Asserts individual finding score additions and category caps (secrets capped at 60.0).
- `test_risk_agent_additive_combination_and_critical_level`: Asserts secret (capped at 60.0) + prohibited destination (40.0) hits 100.0 (CRITICAL).
- `test_risk_agent_unsupported_or_blindspot_inspection_adds_risk`: Asserts uninspected blindspots (`metadata_only`, `unsupported_content_type`, etc.) add score penalty (+10 to +25) and transparent limitations.
- `test_risk_agent_analysis_unavailable_yields_null_score`: Asserts `ANALYSIS_UNAVAILABLE` yields `score=None` (never fake 0.0) with `AgentStatus.FAILED`.
- `test_risk_agent_deadline_timeout`: Asserts expired deadline budget yields `AgentStatus.TIMED_OUT`.
- `test_risk_agent_low_score_vs_mandatory_policy_separation`: Proves low risk score does not negate mandatory policy match.
- `test_risk_agent_conflicting_signals`: Asserts handling of conflicting signals (benign findings vs prohibited destination) yields balanced bounded score.
- `test_explanation_agent_grounding_matched_rules_and_reasons`: Asserts explanation summary, key reasons, and recommendation ground strictly in matched rule IDs and signals without hallucination.
- `test_explanation_agent_uninspected_traffic_honest_grounding`: Asserts uninspected traffic explanation honestly states inspection status and limitations.
- `test_explanation_agent_redacts_secrets_in_text`: Asserts API keys, credentials, and bearer tokens are masked before inclusion in explanation.
- `test_explanation_agent_internal_error_invokes_fallback`: Asserts internal exception during explanation generation gracefully triggers deterministic fallback template (`EXP-FALLBACK-001`).
- `test_explanation_agent_timeout`: Asserts expired deadline budget yields `AgentStatus.TIMED_OUT`.
- `test_explanation_agent_recommendations_per_decision`: Asserts tailored, safe recommendations for BLOCK, ESCALATE, WARN, and ALLOW decisions.

### I. Orchestrator and Deterministic Decision Engine (`tests/unit/test_orchestrator_and_decision_engine.py`)
- `test_precedence_row_1_internal_error_triggers_failure_policy`: Asserts internal error triggers failure policy (`BLOCK`), deciding row = 1.
- `test_precedence_row_1_invalid_policy_fails_closed`: Asserts missing/invalid policy defaults to fail-closed `BLOCK`, deciding row = 1.
- `test_precedence_row_2_mandatory_block_rule_matched`: Asserts mandatory BLOCK rule matched unconditionally produces `BLOCK`, deciding row = 2.
- `test_precedence_row_3_advisory_rule_produces_warn`: Asserts advisory rule match produces `WARN`, deciding row = 3.
- `test_precedence_row_3_strictest_explicit_rule_wins`: Asserts strictest explicit action wins when multiple rules match (`ESCALATE` > `WARN`).
- `test_precedence_row_4_inspection_status_matrix`: Parametrized test across all status x destination class combinations verifying D2 matrix outcomes.
- `test_precedence_row_5_incomplete_analysis_failure_policy`: Asserts `analysis_complete=False` applies incomplete analysis failure policy (`ESCALATE`), deciding row = 5.
- `test_precedence_row_6_risk_score_thresholds`: Asserts risk scores raise outcome to WARN or ESCALATE (never BLOCK even at 99.0).
- `test_precedence_row_6_risk_score_null_conservative_policy`: Asserts null risk score skips thresholds, records limitations, and applies conservative setting.
- `test_precedence_row_7_clean_traffic_default_allow`: Asserts clean event to approved destination produces `ALLOW`, deciding row = 7.
- `test_interaction_mandatory_block_supersedes_failed_agent`: Proves mandatory BLOCK (Row 2) stands even if downstream agents fail (Row 5).
- `test_interaction_mandatory_block_supersedes_low_risk_score`: Proves mandatory BLOCK (Row 2) stands even if composite risk score is 0.0 (Row 6).
- `test_interaction_metadata_only_unknown_supersedes_advisory_warn`: Proves Row 4 ESCALATE supersedes Row 3 WARN.
- `test_interaction_row4_warn_raised_by_row6_high_score`: Proves Row 4 WARN is raised to ESCALATE by Row 6 high score (strictness monotonicity).
- `test_fixed_agent_registry_count_and_optional_agents`: Verifies fixed 7-agent registry; optional agents (`behavior_risk_agent`, `llm_assisted_agent`) return explicit `SKIPPED` with `AGENT_NOT_CONFIGURED`.
- `test_orchestrator_clean_traffic_full_pipeline`: Verifies complete 5-stage pipeline produces structured `AnalysisResponse` with all 7 agents recorded.
- `test_orchestrator_slow_agent_timeout_enforced`: Proves CPU-bound/sleeping slow agent is aborted by worker thread timeout budget, setting `AgentStatus.TIMED_OUT` and `analysis_complete=False`.
- `test_orchestrator_crashing_agent_handled_visibly`: Proves agent exceptions are caught cleanly, marked `AgentStatus.FAILED`, and trigger Row 5 failure policy.
- `test_orchestrator_output_bounding_enforced`: Proves agent findings exceeding `max_agent_findings` (50) are safely truncated with limitation recorded.
- `test_orchestrator_mandatory_policy_block_cannot_be_overridden`: Proves request with synthetic secret triggers mandatory policy BLOCK regardless of destination or scores.
- `test_orchestrator_malformed_agent_output_sanitized`: Proves malformed non-Pydantic agent output is safely handled as `AgentStatus.FAILED` without crashing pipeline.
- `test_orchestrator_explanation_after_decision`: Proves Stage 5 explanation agent executes post-decision and grounds explanation in the actual decision from Stage 4.

### J. Analysis API End-to-End Tests (`tests/integration/test_analysis_api_e2e.py`)
- `test_api_safe_event`: Asserts clean event against approved destination produces `ALLOW`, `risk_score=0.0`, all 7 agents recorded, and `is_placeholder=False`.
- `test_api_prohibited_destination_event`: Asserts prohibited destination produces unconditional mandatory `BLOCK` (`POL-MAND-PROHIB-001`) with row 2 decision.
- `test_api_mandatory_policy_secret_detection`: Asserts synthetic secret in inspectable content produces unconditional mandatory `BLOCK` (`POL-MAND-SEC-001`).
- `test_api_ambiguous_advisory_policy_event`: Asserts advisory email detection triggers advisory `WARN` (`POL-ADV-WARN-EMAIL`).
- `test_api_unknown_destination_metadata_only`: Asserts uninspected metadata-only request to unlisted host produces `ESCALATE` per D2 inspection matrix row 4.
- `test_api_uninspectable_event`: Asserts unsupported content-type produces `WARN` and non-zero risk score with limitation.
- `test_api_unsupported_inspection_statuses`: Parametrized across `body_too_large`, `extraction_failed`, and `analysis_unavailable` across multiple destinations verifying D2 matrix outcomes.
- `test_api_malformed_requests`: Asserts malformed JSON, missing required fields, and oversized payloads return RFC-compliant 400/413/422 errors with sanitized bodies.
- `test_api_missing_and_invalid_auth`: Asserts missing or invalid `X-ARGUS-API-Key` returns 401 Unauthorized.
- `test_api_agent_timeout_handling`: Asserts slow agent times out within budget, marked `TIMED_OUT`, and row 5 failure policy (`ESCALATE`) is applied.
- `test_api_agent_failure_handling`: Asserts agent runtime crash is caught cleanly, marked `FAILED`, and row 5 failure policy is applied.
- `test_api_missing_provider_optional_agents`: Asserts unconfigured optional agents (`behavior_risk_agent`, `llm_assisted_agent`) return explicit `SKIPPED` with `AGENT_NOT_CONFIGURED`.
- `test_api_top_level_analysis_failure_fail_closed`: Asserts catastrophic top-level pipeline exception fails closed returning HTTP 200 with `BLOCK`/`ESCALATE` and `analysis_complete=False`.
- `test_api_transient_content_privacy_and_no_raw_leaks`: Asserts raw synthetic secrets never leak into response JSON, logs, or agent findings.
- `test_api_response_makes_no_proxy_blocking_claims`: Asserts API decision strictly reflects analytical judgment without making proxy network enforcement claims.

### K. Proxy Adapter Unit Tests (`tests/unit/test_proxy_adapter.py`)
- `test_addon_lifecycle_running_and_done`: Verifies running and done lifecycle hooks update `is_running` flag and lifecycle statistics.
- `test_addon_request_preserves_existing_correlation_id`: Verifies client-supplied `X-ARGUS-Request-ID` is preserved unchanged without modification or duplicate headers.
- `test_addon_request_generates_correlation_id_when_missing`: Verifies proxy generates fallback correlation ID when client omits it.
- `test_addon_request_ignores_unrelated_traffic`: Verifies flows outside configured intercept scope are ignored (`argus_in_scope=False`).
- `test_addon_response_lifecycle_tracking`: Verifies response forwarding metrics are tracked for in-scope flows.
- `test_addon_error_handling_generates_502_bad_gateway`: Verifies upstream connection errors return structured HTTP 502 Bad Gateway response.
- `test_addon_custom_intercept_hosts_filtering`: Verifies custom `intercept_hosts` list accurately filters scoped traffic.

### L. Proxy Forwarding Integration Tests (`tests/integration/test_proxy_forwarding.py`)
- `test_safe_request_forwarded_and_appears_in_destination_receipts`: Verifies end-to-end safe forwarding through proxy to destination simulator and confirms receipt recording.
- `test_proxy_passes_request_id_unchanged_no_second_copy`: Verifies exact client request ID passes through without duplication.
- `test_proxy_lifecycle_start_and_stop_cleanly`: Verifies background ProxyServer starts up and shuts down cleanly without hanging threads.
- `test_bypass_detection_requires_proxy_log_entry`: Proves distinction between proxied traffic and direct bypassed traffic using proxy `seen_request_ids`.
- `test_unrelated_traffic_not_intercepted`: Proves traffic to unscoped destinations passes through without ARGUS tracking.
- `test_upstream_error_handling_structured_502`: Proves connection failure to dead destination port returns 502 Bad Gateway.
- `test_no_sensitive_headers_or_tokens_logged`: Proves Bearer tokens and cookies in transit are sanitized by RedactionFilter.

### M. Proxy Normalizer Unit Tests (`tests/unit/test_proxy_normalizer.py`)
- `test_normalizer_basic_fields_and_path_sanitization`: Verifies extraction of allowlisted fields and query string stripping from sanitized_path.
- `test_normalizer_session_id_extraction_and_absence`: Verifies pseudonymous session ID extracted only from `X-ARGUS-Session-ID`; absent header yields `None`.
- `test_normalizer_correlation_id_preservation`: Verifies client-supplied `X-ARGUS-Request-ID` is preserved unchanged.
- `test_normalizer_correlation_id_generation_when_absent`: Verifies deterministic correlation ID generated when header is missing.
- `test_normalizer_hard_body_size_cap`: Verifies payload exceeding `max_request_body_bytes` is marked `BODY_TOO_LARGE` without buffering.
- `test_normalizer_empty_body_metadata_only`: Verifies zero-length body is marked `METADATA_ONLY`.
- `test_normalizer_unsupported_binary_content_type`: Verifies binary content is marked `UNSUPPORTED_CONTENT_TYPE`.
- `test_normalizer_extraction_failed_on_malformed_utf8`: Verifies decoding errors are classified as `EXTRACTION_FAILED`.
- `test_normalizer_metadata_hygiene_and_secret_redaction`: Verifies sensitive headers (Authorization, Cookie, API keys) never leak into metadata.
- `test_event_to_api_payload_structure`: Verifies JSON payload serialization for the Analysis API includes transient inspectable content.

### N. Enforcement Logger Unit Tests (`tests/unit/test_enforcement_logger.py`)
- `test_logger_write_and_read_single_entry`: Verifies writing and reading back sanitized JSONL enforcement records.
- `test_logger_requires_correlation_id`: Verifies empty correlation ID raises `ValueError`.
- `test_logger_failure_policy_recording`: Verifies failure-policy actions record `is_failure_policy: true` and descriptive failure reasons.
- `test_logger_privacy_invariants_no_content_stored`: Verifies raw payloads, credentials, and passwords never appear in log files.
- `test_logger_concurrent_writes`: Verifies multi-threaded concurrent log appends do not interleave or corrupt JSON lines.

### O. Proxy Enforcement Unit Tests (`tests/unit/test_proxy_enforcement.py`)
- `test_enforcement_allow_forwards`: Verifies ALLOW decision permits flow to proceed upstream.
- `test_enforcement_block_refuses_before_upstream`: Verifies BLOCK decision halts flow and returns HTTP 403 Forbidden.
- `test_enforcement_warn_forwards_with_warning`: Verifies WARN decision injects `X-ARGUS-Warning` into request and response.
- `test_enforcement_escalate_held_not_forwarded`: Verifies ESCALATE decision halts flow and returns HTTP 403 "held for review".
- `test_failure_policy_outage_fail_closed`: Verifies API outage under `fail_closed` returns HTTP 503 and records failure policy.
- `test_failure_policy_outage_fail_open`: Verifies API outage under `fail_open` forwards traffic and records failure policy.
- `test_failure_policy_timeout_fail_closed`: Verifies API timeout triggers fail-closed HTTP 503 refusal.
- `test_failure_policy_invalid_schema_never_becomes_allow`: Verifies malformed API response triggers failure policy, never ALLOW.
- `test_failure_policy_auth_failure_401`: Verifies API 401 Unauthorized triggers fail-closed refusal.

### P. Proxy Enforcement Live Integration Tests (`tests/integration/test_proxy_enforcement.py`)
- `test_safe_request_allow_forwarded_destination_receipt_exists`: Verifies safe request produces ALLOW, forwarded to destination, and receipt confirmed.
- `test_prohibited_request_block_refused_destination_absent`: Verifies prohibited request produces BLOCK, returned 403, and receipt confirmed absent via positive control.
- `test_warn_request_forwarded_with_warning_receipt_exists`: Verifies WARN request forwarded with `X-ARGUS-Warning` present in receipt.
- `test_escalate_request_held_destination_absent`: Verifies ESCALATE request returned 403 and receipt confirmed absent via positive control.
- `test_api_outage_fail_closed_refuses_traffic_and_records`: Verifies API outage under `fail_closed` refuses all in-scope traffic (503) and receipt confirmed absent via positive control.
- `test_api_outage_fail_open_forwards_traffic_and_records`: Verifies API outage under `fail_open` forwards traffic and destination receipt exists.
- `test_invalid_api_response_never_becomes_allow`: Verifies invalid API response produces 503 and receipt confirmed absent via positive control.
- `test_session_id_normalization_in_enforcement_flow`: Verifies `X-ARGUS-Session-ID` propagates to destination simulator receipt.

### Q. Inspection Status Classification Unit Tests (`tests/unit/test_inspection_status_classification.py`)
- `test_status_inspected_plain_text`: Plain text payload decoded and classified as `inspected`.
- `test_status_inspected_json_payload`: JSON text payload decoded and classified as `inspected`.
- `test_status_inspected_gzip_compressed_text`: Gzip payload safely decompressed and classified as `inspected`.
- `test_status_inspected_deflate_compressed_text`: Deflate/zlib payload safely decompressed and classified as `inspected`.
- `test_status_metadata_only_https_connect_handshake`: CONNECT tunnel handshake classified as `metadata_only` (never inspected).
- `test_status_metadata_only_empty_body`: Zero-length request body classified as `metadata_only`.
- `test_status_unsupported_content_type_binary_image`: PNG image classified as `unsupported_content_type`.
- `test_status_unsupported_content_type_octet_stream`: Raw binary octet-stream classified as `unsupported_content_type`.
- `test_status_unsupported_compression_encoding`: Brotli (`br`) encoding classified as `unsupported_content_type`.
- `test_status_unsupported_protocol_quic_scheme`: QUIC scheme classified as `unsupported_protocol`.
- `test_status_unsupported_protocol_http3_metadata`: HTTP/3 metadata classified as `unsupported_protocol`.
- `test_status_unsupported_protocol_websocket_upgrade`: WebSocket upgrade classified as `unsupported_protocol`.
- `test_status_unsupported_protocol_unbuffered_streaming`: Streaming SSE classified as `unsupported_protocol`.
- `test_status_body_too_large_raw_payload`: Raw body > `max_request_body_bytes` classified as `body_too_large`.
- `test_status_body_too_large_decompressed_stream_cap`: Decompressed stream > `max_decompressed_bytes` classified as `body_too_large`.
- `test_status_body_too_large_compression_bomb_ratio`: Decompression bomb expansion ratio > 20.0 classified as `body_too_large`.
- `test_status_extraction_failed_corrupted_gzip`: Corrupted gzip stream classified as `extraction_failed`.
- `test_status_extraction_failed_malformed_utf8`: Malformed UTF-8 in text classified as `extraction_failed`.
- `test_status_extraction_failed_content_length_mismatch_truncation`: Truncated framing classified as `extraction_failed`.
- `test_status_not_attempted_static_asset`: Static asset (.css) classified as `not_attempted`.
- `test_status_not_attempted_bypass_header`: Explicit bypass header classified as `not_attempted`.
- `test_status_not_attempted_metadata_flag`: Internal bypass metadata classified as `not_attempted`.
- `test_decompress_payload_identity_or_empty`: Empty/identity payload decompression helper validation.

### R. Inspection Status & Limits Live Integration Tests (`tests/integration/test_inspection_status_e2e.py`)
- `test_e2e_status_inspected_plain_text`: Live proxy forwarding of plain text; destination receipt confirmed; log records `inspected`.
- `test_e2e_status_inspected_gzip_compressed`: Live proxy forwarding of gzip text; decompression executed; receipt confirmed; log records `inspected`.
- `test_e2e_status_metadata_only_empty_body`: Live GET with empty body; receipt confirmed; log records `metadata_only`.
- `test_e2e_status_metadata_only_https_connect_handshake`: Live CONNECT tunnel through proxy; allowed per D2; log records `metadata_only`.
- `test_e2e_status_unsupported_content_type`: Binary image upload; allowed per D2 for approved host; receipt confirmed; log records `unsupported_content_type`.
- `test_e2e_status_unsupported_protocol_streaming_header`: SSE streaming upload; allowed per D2 for approved host; receipt confirmed; log records `unsupported_protocol`.
- `test_e2e_status_body_too_large_oversized_raw_approved_host`: Raw body > 100 KB to approved host; WARN per D2; forwarded with `X-ARGUS-Warning`; log records `body_too_large`.
- `test_e2e_status_body_too_large_decompression_bomb_ratio`: Gzip bomb to approved host; WARN per D2; forwarded with warning; log records `body_too_large`.
- `test_e2e_status_body_too_large_to_unknown_host_blocked`: Oversized body to unknown host; BLOCK per D2; refused 403; receipt confirmed absent via positive control; log records `body_too_large`.
- `test_e2e_status_extraction_failed_corrupted_gzip_approved`: Corrupted gzip to approved host; WARN per D2; forwarded with warning; log records `extraction_failed`.
- `test_e2e_status_extraction_failed_unknown_host_blocked`: Corrupted gzip to unknown host; BLOCK per D2; refused 403; receipt confirmed absent via positive control; log records `extraction_failed`.
- `test_e2e_status_not_attempted_static_asset`: Static asset (.css) to destination; ALLOW per D2; receipt confirmed; log records `not_attempted`.
- `test_e2e_status_analysis_unavailable_fail_closed`: Analysis outage under fail-closed; refused 503; receipt confirmed absent via positive control; log records `analysis_unavailable`.
- `test_e2e_log_sanitization_and_privacy_invariants`: Verifies audit log captures all statuses and strictly zero raw body content or secrets.

---

### S. Document Text Extraction & Multipart Handling (`tests/unit/test_document_inspection.py` & `tests/integration/test_document_proxy_e2e.py`)
- Unit tests for isolated subprocess extraction of synthetic PDF and DOCX attachments.
- Multipart/form-data boundary parsing and part limit enforcement.
- Magic byte classification vs file extension mismatches.
- DOCX zip bomb ratio, uncompressed size, and entry count limits.
- Detection of encrypted/scanned documents without OCR.
- Live proxy forwarding of safe documents, blocking of prohibited documents, and verification of destination absence.

### T. Audit Database Models & Migrations (`tests/unit/test_audit_db_models.py`)
- `test_audit_database_models_schema_and_indexes`: Verifies 7 table definitions (`events`, `agent_runs`, `findings`, `policy_decisions`, `enforcement_results`, `policy_versions`, `destination_categories`) and explicit indexes on `event_id`, `correlation_id`, `timestamp_utc`, `policy_decision`, and `enforcement_status`.
- `test_tripartite_status_separation_in_database`: Verifies `policy_decision`, `inspection_status`, and `enforcement_status` reside in distinct columns and tables.
- `test_zero_raw_payload_in_database_models`: Asserts inspectable body text and credentials are absent from models, columns, and representations.
- `test_utc_timestamp_storage`: Verifies timestamps are stored in UTC.
- `test_alembic_migrations_repeatable_upgrade_downgrade`: Executes full Alembic migration cycle (`upgrade head` -> `downgrade -1` -> `upgrade head`) asserting repeatability.

### U. Audit Repository & Retention Purge (`tests/unit/test_audit_repository.py`)
- `test_repository_record_event_and_query_by_id`: Verifies transactional insertion and relational eager loading.
- `test_repository_list_events_filtering_and_pagination`: Verifies filtering by decision, host, inspection status, date ranges, and pagination bounds.
- `test_repository_sorting_and_sql_injection_defense`: Asserts sorting is allowlisted and attempts to inject arbitrary SQL sort expressions raise `ValueError`.
- `test_repository_retention_purge_expired_records`: Asserts D7 purge utility deletes expired events with cascade while preserving recent events.
- `test_repository_reset_database_in_test_mode`: Verifies complete database cleanup via reset utility in test mode.

### V. Audit Service, Visible Write Failures & Legacy Import (`tests/unit/test_audit_service_and_failures.py`)
- `test_audit_service_record_event_success`: Verifies complete normalized event and decision persistence.
- `test_audit_service_record_enforcement_outcome`: Verifies proxy enforcement result persistence linked by correlation ID.
- `test_audit_service_write_failure_visible_and_fallback_logged`: Simulates database outage; verifies failure is flagged in state and emergency-logged to `data/emergency_audit_fallback.jsonl` (Owner Decision D8).
- `test_audit_service_import_legacy_jsonl_log`: Verifies migration of Phase 11 JSONL records into relational tables without data corruption.

### W. Event Query API & Authentication (`tests/integration/test_event_query_api.py`)
- `test_event_query_api_requires_admin_auth`: Verifies endpoints reject missing or invalid `X-ARGUS-Admin-Key` with HTTP 401 (Owner Decision D9).
- `test_event_query_api_pagination_and_filtering`: Verifies paginated listing and filtering across tripartite statuses.
- `test_event_detail_query_linked_evidence_consistency`: Asserts full event detail includes linked agent runs, findings, and decision.
- `test_admin_reset_endpoint_respects_environment`: Verifies `POST /api/v1/admin/reset` succeeds in test mode and returns HTTP 403 in production.
- `test_admin_purge_endpoint_retention`: Verifies `POST /api/v1/admin/purge` deletes expired records cleanly.

### X. Audit Persistence Across Restart (`tests/integration/test_audit_persistence_restart.py`)
- `test_events_survive_engine_restart_and_reconnection`: Persists events, disposes engine and session pools, recreates connection from disk, and proves 100% data fidelity.

### Y. 5-Way Linked Correlation Live E2E (`tests/integration/test_5way_correlation_e2e.py`)
- `test_5way_correlation_chain_e2e`: Sends live synthetic traffic through proxy adapter; asserts exact matching Request ID across:
  1. Proxy gateway lifecycle log (`seen_request_ids`)
  2. Analysis API response (`AnalysisResponse.correlation_id`)
  3. Proxy enforcement result (`EnforcementResult.correlation_id`)
  4. Destination simulator receipt (`IndependentReceipt.request_id`)
### Z. Behavior & Insider-Risk Agent (`tests/unit/test_behavior_agent.py`, `tests/integration/test_behavior_e2e.py`)
- `test_behavior_agent_normal_and_spike`: Asserts rolling request velocity and burst volume trigger proportional risk findings.
- `test_behavior_e2e_pipeline`: Verifies behavior agent integration with session tracking and Decision Engine.

### AA. LLM Provider Interface & Safety Harness (`tests/unit/test_llm_provider.py`, `tests/unit/test_llm_agent.py`, `tests/integration/test_llm_e2e.py`)
- `test_mock_provider_deterministic_behavior`: Verifies mock provider schema outputs and latency controls.
- `test_llm_agent_prompt_injection_defense`: Verifies untrusted instructions in body do not alter agent role or policy.
- `test_llm_provider_outage_fallback`: Asserts pipeline falls back gracefully under provider outage or invalid output.

### BB. Policy Management & Audit Safety (`tests/unit/test_policy_management.py`, `tests/integration/test_policy_api_and_audit.py`)
- `test_policy_validation_declarative_only`: Verifies rejection of unknown operators, arbitrary expressions, and code evaluation.
- `test_policy_activation_immutable_audit`: Verifies server-side authorization and immutable version audit history.
- `test_mandatory_safeguards_cannot_be_removed`: Verifies anti-lockout protection for mandatory security safeguards.

### CC. Authorized TLS-Inspection Feasibility Lab (`tests/integration/test_tls_feasibility_lab.py`)
- `test_tls_body_visibility_verified`: Verifies decryptability and body inspection using dedicated test CA.
- `test_tls_safe_request_forwarded_and_recorded`: Verifies safe TLS request forwarding with destination receipt.
- `test_tls_prohibited_request_blocked_before_forwarding`: Verifies prohibited request blocked with confirmed destination absence.
- `test_tls_untrusted_client_certificate_error`: Verifies clean error handling on untrusted client certificates.
- `test_tls_upstream_failure_and_teardown`: Verifies proxy resilience on upstream TLS failure and CA cleanup.

### DD. Evaluation Benchmark Suite (`tests/unit/test_evaluation_metrics.py`, `tests/unit/test_evaluation_runner.py`)
- `test_calculate_classification_metrics_standard`: Verifies precision, recall, F1, FPR, FNR, and accuracy calculations.
- `test_calculate_classification_metrics_edge_cases`: Verifies mathematical boundary conditions (zero denominator handling).
- `test_calculate_latency_metrics`: Verifies min, median (p50), p95, p99, and mean percentile math.
- `test_calculate_proxy_overhead`: Verifies direct vs proxy roundtrip delta and percentage overhead calculations.
- `test_evaluation_dataset_loading_and_filtering`: Verifies loading, category filtering, and variant segregation of 39 synthetic items.
- `test_evaluate_detection_accuracy`: Validates detection execution and confusion matrix creation across variants.
- `test_measure_analysis_latency`: Verifies real multi-iteration pipeline latency measurements.
- `test_measure_inspection_coverage`: Verifies tripartite inspection classification coverage calculations.
- `test_measure_document_extraction`: Verifies PDF/DOCX extraction and decompression bomb cap defense.
- `test_measure_agent_reliability`: Verifies agent execution health, timeout, failure, and skipped rate reporting.
- `test_measure_ai_comparison`: Verifies deterministic baseline vs supplemental AI comparison metrics.

---

## 4. Distinguishing Tested vs Untested Commands
| Command / Capability | Status in Phase 20 | Notes |
|---|---|---|
| `pytest -v` (Full test suite) | **Executed & Passing** (396/396) | 396 passed, 0 failures across all 20 phases. Includes unit, API, proxy integration, document extraction, audit persistence, behavior, LLM, policy management, TLS lab, and evaluation benchmarks. |
| `python scripts/run_evaluation.py` | **Executed & Passing** | Full empirical benchmark CLI. Measures detection across 39 items, latency, overhead (+5.64ms), receipts (100%), and writes `latest_evaluation_report.json`. |
| `ruff check src tests scripts` | **Executed & Passing** (0 errors) | Enforces PEP 8, import sorting, line length, and bugbear rules. Clean across all files. |
| `ruff format --check src tests scripts` | **Executed & Passing** (0 errors) | Strict formatting verified across 110 project files. |
| `npm run build` (Frontend) | **Executed & Passing** (0 errors) | `tsc -b && vite build` completed in 2.34s with zero TypeScript errors. |
| `npm audit` (Frontend) | **Executed & Documented** | 7 dev-time build dependencies in `tailwindcss@3` documented in `docs/evaluation.md`. |
| 5-way correlation | **Executed & Passing** | Proven across proxy log, analysis response, enforcement result, destination receipt, and audit database. |
| `docker compose up -d postgres` | **Available** | Starts local PostgreSQL 16 container on port 5432 per `docker-compose.yml`. |
| `python scripts/run_proxy.py` | **Available** | Runs standalone mitmproxy gateway on `127.0.0.1:8080`. |
| `python scripts/run_destination.py` | **Available** | Runs standalone destination simulator on `127.0.0.1:8081`. |
| `python scripts/run_api.py` | **Available** | Runs standalone Analysis API & Event Query service on `127.0.0.1:8000`. |







