"""Modular detector registry managing and executing deterministic detectors."""

import logging
from collections.abc import Sequence

from argus_ai.core.findings import Finding
from argus_ai.detectors.base import BaseDetector
from argus_ai.detectors.email_detector import EmailDetector
from argus_ai.detectors.synthetic_identifiers import SyntheticIdentifiersDetector
from argus_ai.detectors.synthetic_secrets import SyntheticSecretsDetector
from argus_ai.detectors.test_markers import TestMarkerDetector

logger = logging.getLogger(__name__)


class DetectorRegistry:
    """Registry coordinating available deterministic detectors."""

    def __init__(self, detectors: Sequence[BaseDetector] | None = None) -> None:
        self._detectors: dict[str, BaseDetector] = {}
        if detectors:
            for det in detectors:
                self.register(det)

    def register(self, detector: BaseDetector) -> None:
        """Register a detector instance."""
        if detector.name in self._detectors:
            logger.warning("Overwriting previously registered detector: %s", detector.name)
        self._detectors[detector.name] = detector

    def unregister(self, name: str) -> BaseDetector | None:
        """Remove a detector by name."""
        return self._detectors.pop(name, None)

    def get(self, name: str) -> BaseDetector | None:
        """Retrieve a detector by name."""
        return self._detectors.get(name)

    def list_detectors(self) -> list[str]:
        """Return list of registered detector names."""
        return list(self._detectors.keys())

    def run_all(
        self,
        content: str,
    ) -> tuple[list[Finding], list[str], dict[str, float]]:
        """Execute all registered detectors against content.

        Returns:
            Tuple of:
            - findings: list of all emitted Finding objects
            - limitations: aggregated warnings or truncation notices
            - latencies: dictionary mapping detector name to execution latency in ms
        """
        all_findings: list[Finding] = []
        all_limitations: list[str] = []
        latencies: dict[str, float] = {}

        for name, detector in self._detectors.items():
            findings, limitations, elapsed_ms = detector.run_bounded(content)
            all_findings.extend(findings)
            all_limitations.extend(limitations)
            latencies[name] = elapsed_ms

        return all_findings, all_limitations, latencies


def create_default_registry() -> DetectorRegistry:
    """Instantiate a registry populated with all standard deterministic ARGUS AI detectors."""
    registry = DetectorRegistry()
    registry.register(SyntheticSecretsDetector())
    registry.register(SyntheticIdentifiersDetector())
    registry.register(EmailDetector())
    registry.register(TestMarkerDetector())
    return registry
