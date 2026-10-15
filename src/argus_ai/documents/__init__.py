"""Document inspection package for ARGUS AI (Phase 13).

Provides isolated subprocess text extraction and magic byte detection for PDF and DOCX formats.
"""

from argus_ai.documents.detector import detect_document_type
from argus_ai.documents.extractor import extract_document
from argus_ai.documents.models import DocumentExtractionResult, DocumentType

__all__ = [
    "DocumentExtractionResult",
    "DocumentType",
    "detect_document_type",
    "extract_document",
]
