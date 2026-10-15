"""Document data models and extraction result schemas for ARGUS AI (Phase 13)."""

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

from argus_ai.core.decisions import InspectionStatus


class DocumentType(str, Enum):
    """Supported document types identified via magic byte inspection."""

    PDF = "pdf"
    DOCX = "docx"
    UNKNOWN = "unknown"


class DocumentExtractionResult(BaseModel):
    """Structured extraction outcome from document parser subprocess."""

    text: str | None = Field(
        default=None,
        description="Extracted transient plain text from the document. None if uninspected.",
    )
    status: InspectionStatus = Field(
        default=InspectionStatus.INSPECTED,
        description="Tripartite inspection status following document parsing.",
    )
    limitations: list[str] = Field(
        default_factory=list,
        description="Explicit limitation strings (e.g. encrypted, scanned, zip bomb, timeout).",
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Sanitized document metadata (page count, entry count, file type).",
    )
    error: str | None = Field(
        default=None,
        description="Descriptive error summary if extraction failed.",
    )
    file_type: DocumentType = Field(
        default=DocumentType.UNKNOWN,
        description="Detected document type based on magic bytes.",
    )

    def __repr__(self) -> str:
        text_desc = f"<transient len={len(self.text)}>" if self.text is not None else "None"
        return (
            f"DocumentExtractionResult(status={self.status.value}, "
            f"file_type={self.file_type.value}, limitations={self.limitations}, "
            f"text={text_desc})"
        )

    def __str__(self) -> str:
        return self.__repr__()
