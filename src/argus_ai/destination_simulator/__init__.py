"""Destination Simulator Package for ARGUS AI.

Provides an independent HTTP destination and receipt log for end-to-end enforcement verification.
"""

from argus_ai.destination_simulator.receipt_store import ReceiptRecord, ReceiptStore

__all__ = ["ReceiptRecord", "ReceiptStore"]
