"""Document text extraction engine with isolated subprocess execution (Phase 13).

Provides enforceable CPU, memory, and time limits by running PyMuPDF and python-docx
parsers in an isolated child process that can be forcibly killed on timeout or hang.
"""

import logging
import os
import subprocess
import sys
import tempfile

from argus_ai.config import Settings
from argus_ai.core.decisions import InspectionStatus
from argus_ai.documents.detector import detect_document_type
from argus_ai.documents.models import DocumentExtractionResult, DocumentType

logger = logging.getLogger("argus_ai.documents.extractor")


def extract_document(
    data: bytes,
    filename: str | None = None,
    declared_type: str | None = None,
    settings: Settings | None = None,
) -> DocumentExtractionResult:
    """Extract text from PDF or DOCX binary in an isolated subprocess.

    Enforces strict magic byte validation, timeout caps, and container limits.
    Extracted text is transiently returned in-memory only.

    Args:
        data: Binary payload of the document.
        filename: Optional uploaded filename (e.g. from multipart form).
        declared_type: Declared Content-Type header from request or part.
        settings: Application settings with size caps and timeouts.

    Returns:
        Structured DocumentExtractionResult.
    """
    cfg = settings or Settings()

    if not data or len(data) == 0:
        return DocumentExtractionResult(
            text=None,
            status=InspectionStatus.METADATA_ONLY,
            limitations=["empty_document"],
            file_type=DocumentType.UNKNOWN,
        )

    # 1. Detect type strictly by magic bytes
    doc_type = detect_document_type(data)

    # 2. Check for mismatches between declared type/extension and magic bytes
    decl_lower = (declared_type or "").lower().strip()
    fn_lower = (filename or "").lower().strip()

    is_declared_pdf = "pdf" in decl_lower or fn_lower.endswith(".pdf")
    is_declared_docx = (
        "wordprocessingml" in decl_lower
        or "docx" in decl_lower
        or "msword" in decl_lower
        or fn_lower.endswith(".docx")
    )

    if is_declared_pdf and doc_type != DocumentType.PDF:
        logger.debug(
            "Declared PDF MIME/extension '%s' / '%s' does not match magic bytes; "
            "marked unsupported_content_type.",
            decl_lower,
            fn_lower,
        )
        return DocumentExtractionResult(
            text=None,
            status=InspectionStatus.UNSUPPORTED_CONTENT_TYPE,
            limitations=["magic_byte_mismatch"],
            file_type=doc_type,
        )

    if is_declared_docx and doc_type != DocumentType.DOCX:
        logger.debug(
            "Declared DOCX MIME/extension '%s' / '%s' does not match magic bytes; "
            "marked unsupported_content_type.",
            decl_lower,
            fn_lower,
        )
        return DocumentExtractionResult(
            text=None,
            status=InspectionStatus.UNSUPPORTED_CONTENT_TYPE,
            limitations=["magic_byte_mismatch"],
            file_type=doc_type,
        )

    # Check reverse mismatch: specific non-document declaration/extension hiding a PDF/DOCX
    has_specific_decl = bool(
        decl_lower and decl_lower not in ("application/octet-stream", "binary/octet-stream")
    )
    has_specific_ext = bool(fn_lower and "." in fn_lower)

    if doc_type == DocumentType.PDF:
        if (has_specific_decl and not is_declared_pdf) or (
            has_specific_ext and not fn_lower.endswith(".pdf")
        ):
            return DocumentExtractionResult(
                text=None,
                status=InspectionStatus.UNSUPPORTED_CONTENT_TYPE,
                limitations=["magic_byte_mismatch"],
                file_type=doc_type,
            )
    elif doc_type == DocumentType.DOCX:
        if (has_specific_decl and not is_declared_docx) or (
            has_specific_ext and not fn_lower.endswith(".docx")
        ):
            return DocumentExtractionResult(
                text=None,
                status=InspectionStatus.UNSUPPORTED_CONTENT_TYPE,
                limitations=["magic_byte_mismatch"],
                file_type=doc_type,
            )

    if doc_type == DocumentType.UNKNOWN:
        return DocumentExtractionResult(
            text=None,
            status=InspectionStatus.UNSUPPORTED_CONTENT_TYPE,
            limitations=["unsupported_document_type"],
            file_type=DocumentType.UNKNOWN,
        )

    # 3. Write binary to temporary file for isolated subprocess processing
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=f".{doc_type.value}") as tmp_file:
            tmp_path = tmp_file.name
            tmp_file.write(data)
            tmp_file.flush()

        cmd = [
            sys.executable,
            "-m",
            "argus_ai.documents.worker",
            "--file",
            tmp_path,
            "--doc-type",
            doc_type.value,
            "--max-pages",
            str(cfg.max_pdf_pages),
            "--max-entries",
            str(cfg.max_docx_entries),
            "--max-uncompressed",
            str(cfg.max_decompressed_bytes),
            "--max-ratio",
            str(cfg.max_docx_decompression_ratio),
            "--max-text-bytes",
            str(cfg.max_extracted_text_bytes),
        ]

        timeout = cfg.document_extraction_timeout_seconds

        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            logger.warning(
                "Document extraction worker timed out after %.1fs; killing worker.", timeout
            )
            proc.kill()
            proc.wait()
            return DocumentExtractionResult(
                text=None,
                status=InspectionStatus.EXTRACTION_FAILED,
                limitations=["extraction_timeout"],
                file_type=doc_type,
            )

        if proc.returncode != 0:
            logger.warning(
                "Document extraction worker exited with code %d: %s",
                proc.returncode,
                stderr[:200] if stderr else "no stderr",
            )
            return DocumentExtractionResult(
                text=None,
                status=InspectionStatus.EXTRACTION_FAILED,
                limitations=["subprocess_failure"],
                error=stderr[:200] if stderr else f"Worker exited with code {proc.returncode}",
                file_type=doc_type,
            )

        try:
            result = DocumentExtractionResult.model_validate_json(stdout)
        except Exception as exc:
            logger.warning("Failed to deserialize extraction worker JSON output: %s", exc)
            return DocumentExtractionResult(
                text=None,
                status=InspectionStatus.EXTRACTION_FAILED,
                limitations=["invalid_worker_output"],
                error=str(exc),
                file_type=doc_type,
            )

        # Prepend filename to inspectable text so markers in filename are matched
        if filename and result.status == InspectionStatus.INSPECTED:
            header = f"[Filename: {filename}]\n"
            result.text = header + (result.text or "")

        return result

    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass
