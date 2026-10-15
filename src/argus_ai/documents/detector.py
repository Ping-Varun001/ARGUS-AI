"""Magic byte detector for document formats in ARGUS AI (Phase 13).

Never trusts filename extensions or declared Content-Type headers.
Inspects leading magic signatures and OpenXML ZIP structures.
"""

import io
import zipfile

from argus_ai.documents.models import DocumentType

PDF_MAGIC = b"%PDF-"
ZIP_MAGIC = b"PK\x03\x04"


def detect_document_type(data: bytes) -> DocumentType:
    """Identify document type exclusively through file magic byte inspection.

    Args:
        data: Raw file binary content.

    Returns:
        DocumentType.PDF, DocumentType.DOCX, or DocumentType.UNKNOWN.
    """
    if not data or len(data) < 4:
        return DocumentType.UNKNOWN

    # Check PDF magic bytes (starts with %PDF-)
    if data.startswith(PDF_MAGIC):
        return DocumentType.PDF

    # Check DOCX OpenXML container (ZIP container containing word/ and [Content_Types].xml)
    if data.startswith(ZIP_MAGIC):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                names = zf.namelist()
                has_content_types = "[Content_Types].xml" in names
                has_word = any(n.startswith("word/") for n in names)
                if has_content_types and has_word:
                    return DocumentType.DOCX
        except Exception:
            # Corrupted ZIP or not a valid archive
            return DocumentType.UNKNOWN

    return DocumentType.UNKNOWN
