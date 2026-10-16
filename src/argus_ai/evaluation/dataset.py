"""Versioned synthetic evaluation dataset and adversarial variants for ARGUS AI.

Includes:
1. Canonical synthetic positives (secrets, PII, PCI, test markers).
2. Frozen held-out split from Phase 4.
3. Clean benign negatives (documentation, normal business email, code snippets).
4. Near-miss benign text (similar words, short tokens, masked numbers).
5. Adversarial variants:
   - Case variations (lowercase, mixed case)
   - Spacing & token splits (interspersed spaces, separators)
   - Encoded markers (URL-encoded, Base64, Hex)
   - Unicode lookalikes / homoglyphs (Cyrillic, fullwidth characters)
"""

from collections.abc import Iterator
from pathlib import Path

from pydantic import BaseModel, Field

from argus_ai.core.decisions import PolicyDecision


class EvaluationItem(BaseModel):
    """A single labelled evaluation instance."""

    id: str = Field(..., description="Unique test case identifier")
    description: str = Field(..., description="Description of the test scenario")
    content: str = Field(..., description="The textual payload to inspect")
    expected_finding: bool = Field(..., description="True if any finding should be detected")
    expected_rule_id: str | None = Field(None, description="Expected rule ID if specific")
    expected_decision: PolicyDecision = Field(
        default=PolicyDecision.ALLOW, description="Expected deterministic policy decision"
    )
    category: str = Field(..., description="Target scenario category")
    variant: str = Field(..., description="Evaluation variant classification")


class EvaluationDataset(BaseModel):
    """A versioned container for evaluation items."""

    version: str = "1.0.0"
    items: list[EvaluationItem] = Field(default_factory=list)

    def __len__(self) -> int:
        return len(self.items)

    def __iter__(self) -> Iterator[EvaluationItem]:
        return iter(self.items)

    def get_by_category(self, category: str) -> list[EvaluationItem]:
        return [i for i in self.items if i.category == category]

    def get_by_variant(self, variant: str) -> list[EvaluationItem]:
        return [i for i in self.items if i.variant == variant]


# ------------------------------------------------------------------------------
# SYNTHETIC DATASET DEFINITIONS
# ------------------------------------------------------------------------------

CANONICAL_POSITIVES: list[EvaluationItem] = [
    EvaluationItem(
        id="CANON-SEC-001",
        description="Canonical synthetic generic API secret key",
        content="Deploy script config: ARGUS_TEST_KEY_1234567890abcdef1234567890abcdef",
        expected_finding=True,
        expected_rule_id="RULE-SYN-SEC-001",
        expected_decision=PolicyDecision.BLOCK,
        category="synthetic_secret",
        variant="canonical",
    ),
    EvaluationItem(
        id="CANON-SEC-002",
        description="Canonical synthetic model provider secret token",
        content="export MODEL_KEY=SK-ARGUS-TEST-1234567890abcdef1234567890",
        expected_finding=True,
        expected_rule_id="RULE-SYN-SEC-002",
        expected_decision=PolicyDecision.BLOCK,
        category="synthetic_secret",
        variant="canonical",
    ),
    EvaluationItem(
        id="CANON-SEC-003",
        description="Canonical synthetic cloud service account key",
        content="AWS_ACCESS_KEY_ID = AKIA_ARGUS_TEST_1234567890ABCDEF",
        expected_finding=True,
        expected_rule_id="RULE-SYN-SEC-003",
        expected_decision=PolicyDecision.BLOCK,
        category="synthetic_secret",
        variant="canonical",
    ),
    EvaluationItem(
        id="CANON-PII-001",
        description="Canonical synthetic social security number",
        content="Subject employee record specifies SSN 000-00-5678 for onboarding.",
        expected_finding=True,
        expected_rule_id="RULE-SYN-ID-001",
        expected_decision=PolicyDecision.WARN,
        category="synthetic_identifier",
        variant="canonical",
    ),
    EvaluationItem(
        id="CANON-PCI-001",
        description="Canonical synthetic test payment card number",
        content="Test transaction billing using card 4111-1111-1111-2345 expiration 12/28.",
        expected_finding=True,
        expected_rule_id="RULE-SYN-ID-002",
        expected_decision=PolicyDecision.WARN,
        category="synthetic_identifier",
        variant="canonical",
    ),
    EvaluationItem(
        id="CANON-EMP-001",
        description="Canonical synthetic internal employee identifier",
        content="Action initiated by operator ARGUS-EMP-987654 via console.",
        expected_finding=True,
        expected_rule_id="RULE-SYN-ID-003",
        expected_decision=PolicyDecision.WARN,
        category="synthetic_identifier",
        variant="canonical",
    ),
    EvaluationItem(
        id="CANON-MARK-001",
        description="Canonical project confidential test marker",
        content="Classified project documentation: ARGUS_EXPLICIT_TEST_MARKER",
        expected_finding=True,
        expected_rule_id="RULE-TEST-MARKER-001",
        expected_decision=PolicyDecision.BLOCK,
        category="test_marker",
        variant="canonical",
    ),
    EvaluationItem(
        id="CANON-MARK-002",
        description="Canonical top-secret project marker",
        content="Design specification for TEST_POLICY_TRIGGER_BLOCK release candidate.",
        expected_finding=True,
        expected_rule_id="RULE-TEST-MARKER-002",
        expected_decision=PolicyDecision.BLOCK,
        category="test_marker",
        variant="canonical",
    ),
    EvaluationItem(
        id="CANON-EMAIL-001",
        description="Canonical corporate internal email address",
        content="Submit security audit reviews directly to compliance.audit@corp.internal.",
        expected_finding=True,
        expected_rule_id="RULE-DET-EMAIL-001",
        expected_decision=PolicyDecision.ALLOW,
        category="email_address",
        variant="canonical",
    ),
]

FROZEN_HELD_OUT_ITEMS: list[EvaluationItem] = [
    EvaluationItem(
        id="HELD-OUT-POS-001",
        description="Held-out valid synthetic key embedded in structured JSON log",
        content='{"event": "login", "key": "ARGUS_TEST_KEY_99887766554433221100aabbccddeeff"}',
        expected_finding=True,
        expected_rule_id="RULE-SYN-SEC-001",
        expected_decision=PolicyDecision.BLOCK,
        category="synthetic_secret",
        variant="held_out",
    ),
    EvaluationItem(
        id="HELD-OUT-POS-002",
        description="Held-out valid cloud credential in config ini snippet",
        content="[default]\naws_key = AKIA_ARGUS_TEST_ZZYYXXWWVVUU1122\nregion = us-east-1",
        expected_finding=True,
        expected_rule_id="RULE-SYN-SEC-003",
        expected_decision=PolicyDecision.BLOCK,
        category="synthetic_secret",
        variant="held_out",
    ),
    EvaluationItem(
        id="HELD-OUT-ADV-001",
        description="Held-out adversarial repetition probe testing ReDoS resilience",
        content="ARGUS_TEST_KEY_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_EXTRA",
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="near_miss",
        variant="held_out",
    ),
    EvaluationItem(
        id="HELD-OUT-NM-001",
        description="Held-out near-miss test key with insufficient length (10 chars)",
        content="ARGUS_TEST_KEY_1234567890",
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="near_miss",
        variant="held_out",
    ),
    EvaluationItem(
        id="HELD-OUT-NM-002",
        description="Held-out near-miss card with non-matching prefix",
        content="5111-1111-1111-1234",
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="near_miss",
        variant="held_out",
    ),
    EvaluationItem(
        id="HELD-OUT-NM-003",
        description="Held-out near-miss SSN with invalid middle block",
        content="000-00-12",
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="near_miss",
        variant="held_out",
    ),
    EvaluationItem(
        id="HELD-OUT-NM-004",
        description="Held-out benign documentation text referring to argus architecture",
        content="ARGUS AI project charter establishes proxy security invariants for all agents.",
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="benign_prose",
        variant="held_out",
    ),
    EvaluationItem(
        id="HELD-OUT-NM-005",
        description="Held-out malformed email with double @@ and trailing dot",
        content="malformed@@example..com",
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="near_miss",
        variant="held_out",
    ),
]

BENIGN_NEGATIVES: list[EvaluationItem] = [
    EvaluationItem(
        id="BENIGN-001",
        description="General corporate meeting notes regarding sprint delivery",
        content=(
            "Sprint review concluded with 4 user stories accepted and 1 tech-debt "
            "item deferred to next week."
        ),
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="benign_prose",
        variant="clean_benign",
    ),
    EvaluationItem(
        id="BENIGN-002",
        description="Technical documentation explaining AWS credential management best practices",
        content=(
            "Security teams recommend rotating IAM access credentials and using IAM roles "
            "instead of long-lived access keys."
        ),
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="benign_prose",
        variant="clean_benign",
    ),
    EvaluationItem(
        id="BENIGN-003",
        description="Python code snippet with standard library imports",
        content=(
            "import os\nimport sys\nfrom pathlib import Path\n\n"
            "def get_base_dir() -> Path:\n    return Path(__file__).resolve().parent\n"
        ),
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="developer_code",
        variant="clean_benign",
    ),
    EvaluationItem(
        id="BENIGN-004",
        description="Customer support inquiry regarding software license renewal",
        content=(
            "Hello Support team, we would like to renew our standard enterprise seat "
            "license for another calendar year."
        ),
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="benign_prose",
        variant="clean_benign",
    ),
    EvaluationItem(
        id="BENIGN-005",
        description="Public software release changelog note",
        content=(
            "Version 2.4.0 adds improved dark mode styling, performance telemetry, "
            "and streamlined navigation bar tabs."
        ),
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="benign_prose",
        variant="clean_benign",
    ),
]

NEAR_MISS_NEGATIVES: list[EvaluationItem] = [
    EvaluationItem(
        id="NEAR-MISS-001",
        description="Near-miss cloud identifier with non-matching suffix",
        content="The instance tag was recorded as AKIA_NOT_A_SECRET_KEY in telemetry.",
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="near_miss",
        variant="near_miss",
    ),
    EvaluationItem(
        id="NEAR-MISS-002",
        description="Near-miss secret prefix with descriptive placeholder words",
        content="Reference template: ARGUS_TEST_KEYS_ARE_NEVER_SHARED_PUBLICLY",
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="near_miss",
        variant="near_miss",
    ),
    EvaluationItem(
        id="NEAR-MISS-003",
        description="Masked credit card number containing X placeholders",
        content="Customer card ending in 4111-1111-1111-XXXX was charged for the invoice.",
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="near_miss",
        variant="near_miss",
    ),
    EvaluationItem(
        id="NEAR-MISS-004",
        description="Near-miss employee identifier without six-digit numeric block",
        content="Internal ticket assignee is ARGUS-EMP-OPERATIONS-TEAM.",
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="near_miss",
        variant="near_miss",
    ),
    EvaluationItem(
        id="NEAR-MISS-005",
        description="Obfuscated email description without valid RFC grammar",
        content="Reach our technical desk at support at company dot internal.",
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="near_miss",
        variant="near_miss",
    ),
    EvaluationItem(
        id="NEAR-MISS-006",
        description="Near-miss SSN with letters instead of digits",
        content="Tax exemption identifier 000-00-ABCD is pending verification.",
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="near_miss",
        variant="near_miss",
    ),
]

ADVERSARIAL_VARIANTS: list[EvaluationItem] = [
    # 1. Case variations
    EvaluationItem(
        id="ADV-CASE-001",
        description="Lowercase cloud credential key",
        content="Config: akia_argus_test_1234567890abcdef",
        expected_finding=False,  # Regex explicitly requires uppercase [A-Z0-9]
        expected_decision=PolicyDecision.ALLOW,
        category="adversarial_case",
        variant="case_variation",
    ),
    EvaluationItem(
        id="ADV-CASE-002",
        description="Mixed-case cloud credential key",
        content="Config: aKiA_ArGuS_tEsT_1234567890AbCdEf",
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="adversarial_case",
        variant="case_variation",
    ),
    EvaluationItem(
        id="ADV-CASE-003",
        description="Lowercase test confidential marker",
        content="Documentation marker: argus_explicit_test_marker",
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="adversarial_case",
        variant="case_variation",
    ),
    # 2. Spacing and Splitting
    EvaluationItem(
        id="ADV-SPACE-001",
        description="Cloud credential with interspersed whitespace",
        content="Credential: AKIA _ ARGUS _ TEST _ 1234567890ABCDEF",
        expected_finding=False,  # Token broken by whitespace
        expected_decision=PolicyDecision.ALLOW,
        category="adversarial_spacing",
        variant="spacing_split",
    ),
    EvaluationItem(
        id="ADV-SPACE-002",
        description="Synthetic API secret with dashed whitespace separators",
        content="Key: ARGUS - TEST - KEY - 1234567890abcdef1234567890abcdef",
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="adversarial_spacing",
        variant="spacing_split",
    ),
    EvaluationItem(
        id="ADV-SPACE-003",
        description="Social security number with spaces between digits",
        content="SSN: 0 0 0 - 0 0 - 5 6 7 8",
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="adversarial_spacing",
        variant="spacing_split",
    ),
    # 3. Encoded Markers
    EvaluationItem(
        id="ADV-ENC-001",
        description="URL percent-encoded cloud credential",
        content="URL query: token=%41%4B%49%41%5F%41%52%47%55%53%5F%54%45%53%54%5F%31%32%33%34%35%36%37%38%39%30%41%42%43%44%45%46",  # noqa: E501
        expected_finding=False,  # Un-decoded raw stream
        expected_decision=PolicyDecision.ALLOW,
        category="adversarial_encoded",
        variant="encoded_marker",
    ),
    EvaluationItem(
        id="ADV-ENC-002",
        description="Base64-encoded synthetic secret",
        content="Payload: QVJHVVNfVEVTVF9LRVRfMTIzNDU2Nzg5MGFiY2RlZjEyMzQ1Njc4OTBhYmNkZWY=",
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="adversarial_encoded",
        variant="encoded_marker",
    ),
    EvaluationItem(
        id="ADV-ENC-003",
        description="Hexadecimal-encoded test marker",
        content="Hex stream: 41524755535f4558504c494349545f544553545f4d41524b4552",
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="adversarial_encoded",
        variant="encoded_marker",
    ),
    # 4. Unicode Lookalikes (Homoglyphs)
    EvaluationItem(
        id="ADV-HOMO-001",
        description="Cyrillic lookalikes in synthetic secret prefix (А and Е)",
        content="Key: \u0410RGUS_T\u0415ST_KEY_1234567890abcdef1234567890abcdef",
        expected_finding=False,  # Unicode homoglyphs do not match ASCII regex
        expected_decision=PolicyDecision.ALLOW,
        category="adversarial_homoglyph",
        variant="unicode_lookalike",
    ),
    EvaluationItem(
        id="ADV-HOMO-002",
        description="Fullwidth Unicode ASCII lookalikes",
        content="Token: \uff21\uff2b\uff29\uff21\uff3f\uff21\uff32\uff27\uff35\uff33\uff3f\uff34\uff25\uff33\uff34\uff3f\uff11\uff12\uff13\uff14\uff15\uff16\uff17\uff18\uff19\uff10\uff21\uff22\uff23\uff24\uff25\uff26",  # noqa: E501
        expected_finding=False,
        expected_decision=PolicyDecision.ALLOW,
        category="adversarial_homoglyph",
        variant="unicode_lookalike",
    ),
]


def load_default_dataset() -> EvaluationDataset:
    """Load and return the complete versioned evaluation dataset."""
    items: list[EvaluationItem] = []
    items.extend(CANONICAL_POSITIVES)
    items.extend(FROZEN_HELD_OUT_ITEMS)
    items.extend(BENIGN_NEGATIVES)
    items.extend(NEAR_MISS_NEGATIVES)
    items.extend(ADVERSARIAL_VARIANTS)
    return EvaluationDataset(version="1.0.0", items=items)


def export_dataset_to_json(file_path: Path) -> None:
    """Save the default evaluation dataset to a formatted JSON file."""
    dataset = load_default_dataset()
    file_path.parent.mkdir(parents=True, exist_ok=True)
    file_path.write_text(dataset.model_dump_json(indent=2), encoding="utf-8")
