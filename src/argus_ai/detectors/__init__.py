"""Deterministic detector library package for ARGUS AI."""

from argus_ai.detectors.base import (
    DEFAULT_DETECTOR_INPUT_CAP,
    BaseDetector,
    RegexPatternDetector,
    mask_email,
    mask_secret,
)
from argus_ai.detectors.email_detector import EmailDetector
from argus_ai.detectors.registry import DetectorRegistry, create_default_registry
from argus_ai.detectors.synthetic_identifiers import SyntheticIdentifiersDetector
from argus_ai.detectors.synthetic_secrets import SyntheticSecretsDetector
from argus_ai.detectors.test_markers import TestMarkerDetector

__all__ = [
    "DEFAULT_DETECTOR_INPUT_CAP",
    "BaseDetector",
    "EmailDetector",
    "RegexPatternDetector",
    "SyntheticIdentifiersDetector",
    "SyntheticSecretsDetector",
    "TestMarkerDetector",
    "DetectorRegistry",
    "create_default_registry",
    "mask_email",
    "mask_secret",
]
