"""Integration tests for Phase 18: Policy Management, Multi-Role Authorization & Audit Safety.

Tests:
1. Unauthorized access rejection (401).
2. Multi-role authorization and role limits (admin vs viewer/auditor: 403 on mutation).
3. Code injection and malformed rule rejection (422).
4. Attempted weakening of mandatory safeguards rejection (422).
5. Dry-run policy validation endpoint (/api/v1/policy/validate).
6. Policy version creation, duplicate rejection (409), and listing.
7. Explicit activation workflow, atomic versioning, and hot-swapping into live analyze pipeline.
8. Immutable policy audit log integrity (actor, time, diff, reason).
9. Safe policy rollback workflow.
10. Activation/rollback reason requirement validation.
"""

import pytest
from fastapi.testclient import TestClient

from argus_ai.api.app import create_analysis_app
from argus_ai.config import Settings
from argus_ai.core.decisions import InspectionStatus, PolicyDecision
from argus_ai.core.policy_types import DestinationClass
from argus_ai.db.session import (
    get_db_session,
    get_engine,
    get_session_factory,
    init_db,
    reset_database,
)
from argus_ai.policy.defaults import create_default_policy
from argus_ai.policy.schema import PolicyRule, RuleType


@pytest.fixture
def policy_test_env(tmp_path):
    """Isolated test environment with SQLite test database."""
    db_file = tmp_path / "test_policy_mgmt.db"
    db_url = f"sqlite:///{db_file}"

    settings = Settings(
        environment="test",
        database_url=db_url,
        audit_db_enabled=True,
    )
    engine = get_engine(db_url)
    init_db(engine)
    app = create_analysis_app(settings=settings)
    factory = get_session_factory(db_url)

    def _override_get_db_session():
        session = factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    app.dependency_overrides[get_db_session] = _override_get_db_session

    with TestClient(app) as client:
        admin_key = settings.admin_api_key.get_secret_value()

        yield {
            "client": client,
            "settings": settings,
            "admin_key": admin_key,
            "admin_headers": {
                "X-ARGUS-Admin-Key": admin_key,
                "X-ARGUS-Admin-Role": "admin",
                "X-ARGUS-Actor": "test-admin",
            },
            "viewer_headers": {
                "X-ARGUS-Admin-Key": admin_key,
                "X-ARGUS-Admin-Role": "viewer",
                "X-ARGUS-Actor": "test-viewer",
            },
            "auditor_headers": {
                "X-ARGUS-Admin-Key": admin_key,
                "X-ARGUS-Admin-Role": "auditor",
                "X-ARGUS-Actor": "test-auditor",
            },
        }
    app.dependency_overrides.clear()
    reset_database(engine)


@pytest.mark.integration
def test_policy_api_unauthorized_access(policy_test_env):
    """1. Unauthorized Access: Endpoints reject requests without valid X-ARGUS-Admin-Key."""
    client = policy_test_env["client"]

    # No auth header -> 401
    resp1 = client.get("/api/v1/policy")
    assert resp1.status_code == 401

    resp2 = client.get("/api/v1/policy/versions")
    assert resp2.status_code == 401

    resp3 = client.get("/api/v1/policy/audit")
    assert resp3.status_code == 401

    # Bad auth header -> 401
    bad_headers = {"X-ARGUS-Admin-Key": "wrong-key"}
    resp4 = client.get("/api/v1/policy", headers=bad_headers)
    assert resp4.status_code == 401

    resp5 = client.post("/api/v1/policy/versions", headers=bad_headers, json={})
    assert resp5.status_code == 401


@pytest.mark.integration
def test_policy_api_role_limits(policy_test_env):
    """2. Role Limits: viewer and auditor roles can read but cannot mutate policies (403)."""
    client = policy_test_env["client"]
    viewer_headers = policy_test_env["viewer_headers"]
    auditor_headers = policy_test_env["auditor_headers"]

    # 1. Read operations permitted for viewer and auditor
    assert client.get("/api/v1/policy", headers=viewer_headers).status_code == 200
    assert client.get("/api/v1/policy/versions", headers=viewer_headers).status_code == 200
    assert client.get("/api/v1/policy/audit", headers=viewer_headers).status_code == 200

    assert client.get("/api/v1/policy", headers=auditor_headers).status_code == 200
    assert client.get("/api/v1/policy/versions", headers=auditor_headers).status_code == 200
    assert client.get("/api/v1/policy/audit", headers=auditor_headers).status_code == 200

    # 2. Mutation operations rejected with 403 Forbidden
    candidate = create_default_policy().model_dump(mode="json")
    candidate["policy_version"] = "1.0.1"

    # POST create version by viewer -> 403
    resp_create_v = client.post("/api/v1/policy/versions", headers=viewer_headers, json=candidate)
    assert resp_create_v.status_code == 403
    assert "Requires 'admin' role" in resp_create_v.json()["detail"]

    # POST create version by auditor -> 403
    resp_create_a = client.post("/api/v1/policy/versions", headers=auditor_headers, json=candidate)
    assert resp_create_a.status_code == 403

    # POST activate by viewer -> 403
    resp_act = client.post(
        "/api/v1/policy/versions/1.0.0/activate",
        headers=viewer_headers,
        json={"reason": "Testing viewer activate"},
    )
    assert resp_act.status_code == 403

    # POST rollback by auditor -> 403
    resp_rb = client.post(
        "/api/v1/policy/rollback",
        headers=auditor_headers,
        json={"target_version": "1.0.0", "reason": "Testing auditor rollback"},
    )
    assert resp_rb.status_code == 403


@pytest.mark.integration
def test_policy_api_invalid_rule_and_code_injection_rejected(policy_test_env):
    """3. Code Injection & Malformed Rules: Rejects dynamic execution patterns in policy updates."""
    client = policy_test_env["client"]
    admin_headers = policy_test_env["admin_headers"]

    base_policy = create_default_policy().model_dump(mode="json")
    base_policy["policy_version"] = "2.0.0"

    # Inject eval expression into a rule name
    base_policy["rules"].append(
        {
            "rule_id": "INJECT-001",
            "name": "eval('import os; os.system(\"ls\")')",
            "rule_type": "advisory",
            "action": "WARN",
        }
    )

    resp = client.post("/api/v1/policy/versions", headers=admin_headers, json=base_policy)
    assert resp.status_code == 422
    assert "unsafe expression pattern" in resp.json()["detail"]

    # Inject unknown operator
    base_policy["rules"][-1]["name"] = "Safe Rule Name"
    base_policy["rules"][-1]["operator"] = "regex_sub_exec"

    resp2 = client.post("/api/v1/policy/versions", headers=admin_headers, json=base_policy)
    assert resp2.status_code == 422


@pytest.mark.integration
def test_policy_api_attempted_weakening_of_mandatory_safeguards_rejected(policy_test_env):
    """4. Mandatory Safeguards: Rejects attempts to weaken or remove mandatory security checks."""
    client = policy_test_env["client"]
    admin_headers = policy_test_env["admin_headers"]

    # A: Attempt to remove synthetic secrets block rule
    policy_no_secrets = create_default_policy()
    policy_no_secrets.policy_version = "2.0.0"
    policy_no_secrets.rules = [
        r for r in policy_no_secrets.rules if r.category != "synthetic_secret"
    ]

    resp1 = client.post(
        "/api/v1/policy/versions",
        headers=admin_headers,
        json=policy_no_secrets.model_dump(mode="json"),
    )
    assert resp1.status_code == 422
    assert "BLOCK rule for synthetic secrets" in resp1.json()["detail"]

    # B: Attempt self-lockout by adding localhost to deny_list
    policy_lockout = create_default_policy()
    policy_lockout.policy_version = "2.0.1"
    # To bypass Pydantic overlap validator, remove from allow and add to deny
    policy_lockout.destination_categories.allow_list.remove("localhost")
    policy_lockout.destination_categories.deny_list.append("localhost")

    resp2 = client.post(
        "/api/v1/policy/versions",
        headers=admin_headers,
        json=policy_lockout.model_dump(mode="json"),
    )
    assert resp2.status_code == 422
    assert "Self-lockout safeguard violation" in resp2.json()["detail"]

    # C: Attempt to set PROHIBITED destinations to ALLOW in inspection matrix
    policy_unblock = create_default_policy()
    policy_unblock.policy_version = "2.0.2"
    policy_unblock.inspection_policy.matrix[InspectionStatus.INSPECTED][
        DestinationClass.PROHIBITED
    ] = PolicyDecision.ALLOW

    resp3 = client.post(
        "/api/v1/policy/versions",
        headers=admin_headers,
        json=policy_unblock.model_dump(mode="json"),
    )
    assert resp3.status_code == 422
    assert "evaluate to BLOCK under all inspection statuses" in resp3.json()["detail"]


@pytest.mark.integration
def test_policy_api_dry_run_validation_endpoint(policy_test_env):
    """5. Dry-Run Validation: /api/v1/policy/validate verifies candidates without persisting."""
    client = policy_test_env["client"]
    admin_headers = policy_test_env["admin_headers"]

    # Valid candidate
    valid_candidate = create_default_policy().model_dump(mode="json")
    resp_valid = client.post(
        "/api/v1/policy/validate",
        headers=admin_headers,
        json=valid_candidate,
    )
    assert resp_valid.status_code == 200
    data_valid = resp_valid.json()
    assert data_valid["valid"] is True
    assert data_valid["safeguards_intact"] is True
    assert data_valid["issues"] == []

    # Safeguard-weakened candidate
    weakened_candidate = create_default_policy().model_dump(mode="json")
    weakened_candidate["rules"] = [
        r for r in weakened_candidate["rules"] if r.get("category") != "synthetic_secret"
    ]
    resp_weak = client.post(
        "/api/v1/policy/validate",
        headers=admin_headers,
        json=weakened_candidate,
    )
    assert resp_weak.status_code == 200
    data_weak = resp_weak.json()
    assert data_weak["valid"] is True
    assert data_weak["safeguards_intact"] is False
    assert len(data_weak["issues"]) > 0

    # Malformed candidate
    resp_malformed = client.post(
        "/api/v1/policy/validate",
        headers=admin_headers,
        json={"bad_key": 123},
    )
    assert resp_malformed.status_code == 200
    data_mal = resp_malformed.json()
    assert data_mal["valid"] is False
    assert data_mal["safeguards_intact"] is False


@pytest.mark.integration
def test_policy_api_version_creation_and_listing(policy_test_env):
    """6. Policy Version Creation: Draft creation, duplicate rejection (409), and listing."""
    client = policy_test_env["client"]
    admin_headers = policy_test_env["admin_headers"]

    # Create new draft version 1.1.0
    new_policy = create_default_policy()
    new_policy.policy_version = "1.1.0"
    new_policy.description = "Q4 Security Baseline Policy"

    resp_create = client.post(
        "/api/v1/policy/versions",
        headers=admin_headers,
        json=new_policy.model_dump(mode="json"),
    )
    assert resp_create.status_code == 201
    created_data = resp_create.json()
    assert created_data["version_string"] == "1.1.0"
    assert created_data["is_active"] is False
    assert created_data["created_by"] == "test-admin"

    # Duplicate creation returns 409 Conflict
    resp_dup = client.post(
        "/api/v1/policy/versions",
        headers=admin_headers,
        json=new_policy.model_dump(mode="json"),
    )
    assert resp_dup.status_code == 409
    assert "already exists" in resp_dup.json()["detail"]

    # List versions shows both 1.0.0 and 1.1.0
    resp_list = client.get("/api/v1/policy/versions", headers=admin_headers)
    assert resp_list.status_code == 200
    versions = resp_list.json()
    version_strings = [v["version_string"] for v in versions]
    assert "1.0.0" in version_strings
    assert "1.1.0" in version_strings


@pytest.mark.integration
def test_policy_api_explicit_activation_workflow_and_hotswap(policy_test_env):
    """7. Activation Workflow & Hot-Swap: Activates version, updates runtime, records audit."""
    client = policy_test_env["client"]
    admin_headers = policy_test_env["admin_headers"]
    api_key_header = {"X-ARGUS-API-Key": policy_test_env["settings"].api_key.get_secret_value()}

    # 1. Before activation, verify analyze uses 1.0.0
    sample_request = {
        "event_id": "evt-pol-test-001",
        "timestamp_utc": "2026-10-17T02:00:00Z",
        "method": "POST",
        "scheme": "http",
        "destination_host": "approved.corp.local",
        "destination_port": 80,
        "sanitized_path": "/api/upload",
        "content_type": "application/json",
        "content_length": 32,
        "transient_content": '{"safe": "payload"}',
    }
    resp_pre = client.post(
        "/api/v1/analyze", headers=api_key_header, json={"event": sample_request}
    )
    assert resp_pre.status_code == 200
    assert resp_pre.json()["policy_version"] == "1.0.0"

    # 2. Create a new version 1.2.0 with a new advisory rule
    new_policy = create_default_policy()
    new_policy.policy_version = "1.2.0"
    new_policy.description = "Updated Q4 Policy with Email Flagging"
    new_rule = PolicyRule(
        rule_id="POL-ADV-EMAIL-WARN",
        name="Warn on Sensitive Emails",
        category="email",
        rule_type=RuleType.ADVISORY,
        action=PolicyDecision.WARN,
    )
    new_policy.rules.append(new_rule)

    resp_create = client.post(
        "/api/v1/policy/versions",
        headers=admin_headers,
        json=new_policy.model_dump(mode="json"),
    )
    assert resp_create.status_code == 201

    # 3. Explicitly activate version 1.2.0
    resp_act = client.post(
        "/api/v1/policy/versions/1.2.0/activate",
        headers=admin_headers,
        json={"reason": "Activating Q4 Policy for email inspection"},
    )
    assert resp_act.status_code == 200
    act_data = resp_act.json()
    assert act_data["status"] == "activated"
    assert act_data["version_string"] == "1.2.0"
    assert act_data["is_active"] is True
    assert "POL-ADV-EMAIL-WARN" in act_data["diff_summary"]["rules_diff"]["added"]

    # 4. Verify live active policy endpoint reports 1.2.0
    resp_pol = client.get("/api/v1/policy", headers=admin_headers)
    assert resp_pol.status_code == 200
    assert resp_pol.json()["policy_version"] == "1.2.0"

    # 5. Hot-swap proof: Analyze endpoint now immediately records policy_version=1.2.0
    resp_post = client.post(
        "/api/v1/analyze", headers=api_key_header, json={"event": sample_request}
    )
    assert resp_post.status_code == 200
    assert resp_post.json()["policy_version"] == "1.2.0"


@pytest.mark.integration
def test_policy_api_immutable_audit_log_integrity(policy_test_env):
    """8. Audit Integrity: Activation, creation, and rollbacks produce immutable audit entries."""
    client = policy_test_env["client"]
    admin_headers = policy_test_env["admin_headers"]

    resp_audit = client.get("/api/v1/policy/audit", headers=admin_headers)
    assert resp_audit.status_code == 200
    audit_data = resp_audit.json()
    assert audit_data["total"] >= 1  # Contains at least the initial activation
    first_entry = audit_data["items"][0]
    assert "action" in first_entry
    assert "actor" in first_entry
    assert "timestamp_utc" in first_entry
    assert "reason" in first_entry
    assert "diff_summary" in first_entry


@pytest.mark.integration
def test_policy_api_rollback_workflow(policy_test_env):
    """9. Safe Rollback: Rolling back restores previous policy version and records audit entry."""
    client = policy_test_env["client"]
    admin_headers = policy_test_env["admin_headers"]
    api_key_header = {"X-ARGUS-API-Key": policy_test_env["settings"].api_key.get_secret_value()}

    # 1. Create and activate v2.0.0
    v2 = create_default_policy()
    v2.policy_version = "2.0.0"
    client.post("/api/v1/policy/versions", headers=admin_headers, json=v2.model_dump(mode="json"))
    client.post(
        "/api/v1/policy/versions/2.0.0/activate",
        headers=admin_headers,
        json={"reason": "Activating v2.0.0"},
    )
    assert client.get("/api/v1/policy", headers=admin_headers).json()["policy_version"] == "2.0.0"

    # 2. Rollback to 1.0.0
    resp_rb = client.post(
        "/api/v1/policy/rollback",
        headers=admin_headers,
        json={"target_version": "1.0.0", "reason": "Emergency rollback due to false alarms"},
    )
    assert resp_rb.status_code == 200
    rb_data = resp_rb.json()
    assert rb_data["status"] == "rolled_back"
    assert rb_data["version_string"] == "1.0.0"

    # 3. Verify live policy returned to 1.0.0
    assert client.get("/api/v1/policy", headers=admin_headers).json()["policy_version"] == "1.0.0"

    # 4. Verify analyze pipeline immediately hot-swaps back to 1.0.0
    sample_req = {
        "event_id": "evt-rb-001",
        "timestamp_utc": "2026-10-17T02:00:00Z",
        "method": "GET",
        "scheme": "http",
        "destination_host": "approved.corp.local",
        "destination_port": 80,
        "sanitized_path": "/api/ping",
        "content_type": "text/plain",
        "content_length": 0,
    }
    resp_an = client.post("/api/v1/analyze", headers=api_key_header, json={"event": sample_req})
    assert resp_an.status_code == 200
    assert resp_an.json()["policy_version"] == "1.0.0"

    # 5. Verify audit log recorded rollback action
    audit_resp = client.get("/api/v1/policy/audit", headers=admin_headers)
    latest_audit = audit_resp.json()["items"][0]
    assert latest_audit["action"] == "rollback"
    assert latest_audit["after_version"] == "1.0.0"
    assert "Emergency rollback" in latest_audit["reason"]


@pytest.mark.integration
def test_policy_api_missing_reason_on_activation_rejected(policy_test_env):
    """10. Reason Requirement: Activation/rollback requires a non-empty explanation."""
    client = policy_test_env["client"]
    admin_headers = policy_test_env["admin_headers"]

    # Short reason (< 3 chars) rejected
    resp1 = client.post(
        "/api/v1/policy/versions/1.0.0/activate",
        headers=admin_headers,
        json={"reason": "no"},
    )
    assert resp1.status_code == 422

    # Missing reason rejected
    resp2 = client.post(
        "/api/v1/policy/versions/1.0.0/activate",
        headers=admin_headers,
        json={},
    )
    assert resp2.status_code == 422
