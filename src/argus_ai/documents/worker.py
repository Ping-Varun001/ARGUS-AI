"""Isolated document text extraction worker subprocess for ARGUS AI (Phase 13).

Runs in an isolated Python process so that hung C-extension parsers,
runaway memory allocations, or infinite loops can be forcefully killed
by the parent process via process termination.
"""

import argparse
import os
import sys
import zipfile
from typing import Any

from argus_ai.core.decisions import InspectionStatus
from argus_ai.documents.models import DocumentExtractionResult, DocumentType


def extract_pdf(
    file_path: str,
    max_pages: int,
    max_text_bytes: int,
) -> DocumentExtractionResult:
    """Extract text and metadata from PDF using PyMuPDF."""
    file_size = os.path.getsize(file_path)
    if file_size == 0:
        return DocumentExtractionResult(
            text=None,
            status=InspectionStatus.METADATA_ONLY,
            limitations=["empty_document"],
            file_type=DocumentType.PDF,
        )

    try:
        import pymupdf
    except ImportError as e:
        return DocumentExtractionResult(
            text=None,
            status=InspectionStatus.EXTRACTION_FAILED,
            limitations=["missing_pymupdf_dependency"],
            error=str(e),
            file_type=DocumentType.PDF,
        )

    try:
        doc = pymupdf.open(file_path)
    except Exception as exc:
        return DocumentExtractionResult(
            text=None,
            status=InspectionStatus.EXTRACTION_FAILED,
            limitations=["malformed_document"],
            error=str(exc),
            file_type=DocumentType.PDF,
        )

    try:
        # Check encryption
        if doc.is_encrypted or getattr(doc, "needs_pass", 0):
            return DocumentExtractionResult(
                text=None,
                status=InspectionStatus.EXTRACTION_FAILED,
                limitations=["encrypted_document"],
                file_type=DocumentType.PDF,
                metadata={"is_encrypted": True},
            )

        page_count = len(doc)
        if page_count == 0:
            return DocumentExtractionResult(
                text=None,
                status=InspectionStatus.METADATA_ONLY,
                limitations=["empty_document"],
                file_type=DocumentType.PDF,
                metadata={"page_count": 0},
            )

        # Enforce page count limit
        if page_count > max_pages:
            return DocumentExtractionResult(
                text=None,
                status=InspectionStatus.BODY_TOO_LARGE,
                limitations=[f"pdf_page_limit_exceeded (count={page_count} > {max_pages})"],
                file_type=DocumentType.PDF,
                metadata={"page_count": page_count},
            )

        # Extract metadata
        meta = doc.metadata or {}
        sanitized_meta: dict[str, Any] = {
            "page_count": page_count,
            "title": meta.get("title") or "",
            "author": meta.get("author") or "",
            "subject": meta.get("subject") or "",
            "keywords": meta.get("keywords") or "",
        }

        # Extract text page by page
        page_texts: list[str] = []
        has_images = False
        for page_idx in range(page_count):
            page = doc[page_idx]
            txt = page.get_text("text") or ""
            page_texts.append(txt)
            if not has_images:
                try:
                    imgs = page.get_images()
                    if imgs:
                        has_images = True
                except Exception:
                    pass

        # Check scanned / image-only (all pages empty text)
        all_text_empty = not any(txt.strip() for txt in page_texts)
        if all_text_empty:
            if has_images:
                return DocumentExtractionResult(
                    text=None,
                    status=InspectionStatus.UNSUPPORTED_CONTENT_TYPE,
                    limitations=["scanned_image_only_no_ocr"],
                    file_type=DocumentType.PDF,
                    metadata=sanitized_meta,
                )
            else:
                return DocumentExtractionResult(
                    text=None,
                    status=InspectionStatus.METADATA_ONLY,
                    limitations=["empty_document"],
                    file_type=DocumentType.PDF,
                    metadata=sanitized_meta,
                )

        # Assemble full text
        sections: list[str] = []

        # 1. Metadata section (for marker in metadata detection)
        meta_lines: list[str] = ["[Document Metadata]"]
        for k in ("title", "author", "subject", "keywords"):
            v = sanitized_meta.get(k)
            if v:
                meta_lines.append(f"{k.capitalize()}: {v}")
        if len(meta_lines) > 1:
            sections.append("\n".join(meta_lines))

        # 2. Main page contents
        sections.append("[Document Content]\n" + "\n".join(page_texts))

        # 3. Handle split marker across page boundaries
        cross_tokens: list[str] = []
        for i in range(len(page_texts) - 1):
            p1 = page_texts[i].strip()
            p2 = page_texts[i + 1].strip()
            if p1 and p2:
                last_tok = p1.split()[-1]
                first_tok = p2.split()[0]
                if last_tok and first_tok:
                    cross_tokens.append(f"{last_tok}{first_tok}")
        if cross_tokens:
            sections.append("[Cross-Page Joined Tokens]\n" + " ".join(cross_tokens))

        assembled_text = "\n\n".join(sections)
        limitations: list[str] = []

        # Enforce text size cap
        encoded_bytes = assembled_text.encode("utf-8")
        if len(encoded_bytes) > max_text_bytes:
            assembled_text = encoded_bytes[:max_text_bytes].decode("utf-8", errors="ignore")
            limitations.append(f"text_truncated_at_cap (limit={max_text_bytes} bytes)")

        return DocumentExtractionResult(
            text=assembled_text,
            status=InspectionStatus.INSPECTED,
            limitations=limitations,
            file_type=DocumentType.PDF,
            metadata=sanitized_meta,
        )

    finally:
        try:
            doc.close()
        except Exception:
            pass


def extract_docx(
    file_path: str,
    max_entries: int,
    max_uncompressed: int,
    max_ratio: float,
    max_text_bytes: int,
) -> DocumentExtractionResult:
    """Extract text and metadata from DOCX using python-docx with zip bomb protection."""
    file_size = os.path.getsize(file_path)
    if file_size == 0:
        return DocumentExtractionResult(
            text=None,
            status=InspectionStatus.METADATA_ONLY,
            limitations=["empty_document"],
            file_type=DocumentType.DOCX,
        )

    # 1. Zip Container Pre-flight checks (Zip Bomb Defense)
    try:
        with zipfile.ZipFile(file_path) as zf:
            infolist = zf.infolist()
            entry_count = len(infolist)
            if entry_count > max_entries:
                return DocumentExtractionResult(
                    text=None,
                    status=InspectionStatus.BODY_TOO_LARGE,
                    limitations=[
                        f"docx_entry_limit_exceeded (count={entry_count} > {max_entries})"
                    ],
                    file_type=DocumentType.DOCX,
                    metadata={"entry_count": entry_count},
                )

            total_uncompressed = sum(info.file_size for info in infolist)
            if total_uncompressed > max_uncompressed:
                return DocumentExtractionResult(
                    text=None,
                    status=InspectionStatus.BODY_TOO_LARGE,
                    limitations=[
                        "docx_uncompressed_size_exceeded "
                        f"({total_uncompressed} > {max_uncompressed})"
                    ],
                    file_type=DocumentType.DOCX,
                    metadata={"entry_count": entry_count, "uncompressed_size": total_uncompressed},
                )

            if file_size > 0 and total_uncompressed > 10240:
                ratio = total_uncompressed / file_size
                if ratio > max_ratio:
                    return DocumentExtractionResult(
                        text=None,
                        status=InspectionStatus.BODY_TOO_LARGE,
                        limitations=[
                            f"docx_compression_ratio_exceeded (ratio={ratio:.1f} > {max_ratio})"
                        ],
                        file_type=DocumentType.DOCX,
                        metadata={"entry_count": entry_count, "ratio": ratio},
                    )

            # Check encrypted zip entries
            for info in infolist:
                if info.flag_bits & 0x1:
                    return DocumentExtractionResult(
                        text=None,
                        status=InspectionStatus.EXTRACTION_FAILED,
                        limitations=["encrypted_document"],
                        file_type=DocumentType.DOCX,
                    )
    except zipfile.BadZipFile as e:
        return DocumentExtractionResult(
            text=None,
            status=InspectionStatus.EXTRACTION_FAILED,
            limitations=["malformed_document"],
            error=str(e),
            file_type=DocumentType.DOCX,
        )
    except Exception as exc:
        return DocumentExtractionResult(
            text=None,
            status=InspectionStatus.EXTRACTION_FAILED,
            limitations=["malformed_document"],
            error=str(exc),
            file_type=DocumentType.DOCX,
        )

    # 2. Extract content with python-docx
    try:
        import docx
    except ImportError as e:
        return DocumentExtractionResult(
            text=None,
            status=InspectionStatus.EXTRACTION_FAILED,
            limitations=["missing_python_docx_dependency"],
            error=str(e),
            file_type=DocumentType.DOCX,
        )

    try:
        doc = docx.Document(file_path)
    except Exception as exc:
        return DocumentExtractionResult(
            text=None,
            status=InspectionStatus.EXTRACTION_FAILED,
            limitations=["malformed_document"],
            error=str(exc),
            file_type=DocumentType.DOCX,
        )

    # Extract metadata
    sanitized_meta: dict[str, Any] = {
        "entry_count": entry_count,
        "title": getattr(doc.core_properties, "title", "") or "",
        "author": getattr(doc.core_properties, "author", "") or "",
        "subject": getattr(doc.core_properties, "subject", "") or "",
        "keywords": getattr(doc.core_properties, "keywords", "") or "",
        "comments": getattr(doc.core_properties, "comments", "") or "",
    }

    # Extract sections: headers and footers
    header_footer_texts: list[str] = []
    for section in doc.sections:
        try:
            for p in section.header.paragraphs:
                if p.text.strip():
                    header_footer_texts.append(p.text)
            for t in section.header.tables:
                for row in t.rows:
                    cells = [c.text.strip() for c in row.cells if c.text.strip()]
                    if cells:
                        header_footer_texts.append(" ".join(cells))
            for p in section.footer.paragraphs:
                if p.text.strip():
                    header_footer_texts.append(p.text)
            for t in section.footer.tables:
                for row in t.rows:
                    cells = [c.text.strip() for c in row.cells if c.text.strip()]
                    if cells:
                        header_footer_texts.append(" ".join(cells))
        except Exception:
            pass

    # Extract body paragraphs (naturally preserves cross-run text)
    body_texts: list[str] = []
    for p in doc.paragraphs:
        if p.text.strip():
            body_texts.append(p.text)

    # Extract table cells (with both spaced join and direct concatenation
    # for split markers across adjacent cells)
    table_texts: list[str] = []
    for t in doc.tables:
        for row in t.rows:
            cells = [c.text.strip() for c in row.cells if c.text.strip()]
            if cells:
                spaced = " ".join(cells)
                joined = "".join(cells)
                table_texts.append(spaced)
                if joined != spaced:
                    table_texts.append(joined)

    # Check empty document
    has_meta_text = any(
        sanitized_meta.get(k) for k in ("title", "author", "subject", "keywords", "comments")
    )
    if not (body_texts or header_footer_texts or table_texts or has_meta_text):
        return DocumentExtractionResult(
            text=None,
            status=InspectionStatus.METADATA_ONLY,
            limitations=["empty_document"],
            file_type=DocumentType.DOCX,
            metadata=sanitized_meta,
        )

    sections: list[str] = []

    # 1. Metadata section
    meta_lines: list[str] = ["[Document Metadata]"]
    for k in ("title", "author", "subject", "keywords", "comments"):
        v = sanitized_meta.get(k)
        if v:
            meta_lines.append(f"{k.capitalize()}: {v}")
    if len(meta_lines) > 1:
        sections.append("\n".join(meta_lines))

    # 2. Headers and footers
    if header_footer_texts:
        sections.append("[Headers & Footers]\n" + "\n".join(header_footer_texts))

    # 3. Main document body
    if body_texts:
        sections.append("[Document Content]\n" + "\n".join(body_texts))

    # 4. Tables
    if table_texts:
        sections.append("[Document Tables]\n" + "\n".join(table_texts))

    assembled_text = "\n\n".join(sections)
    limitations: list[str] = []

    # Enforce text size cap
    encoded_bytes = assembled_text.encode("utf-8")
    if len(encoded_bytes) > max_text_bytes:
        assembled_text = encoded_bytes[:max_text_bytes].decode("utf-8", errors="ignore")
        limitations.append(f"text_truncated_at_cap (limit={max_text_bytes} bytes)")

    return DocumentExtractionResult(
        text=assembled_text,
        status=InspectionStatus.INSPECTED,
        limitations=limitations,
        file_type=DocumentType.DOCX,
        metadata=sanitized_meta,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Document extraction worker")
    parser.add_argument("--file", required=True, help="Path to input document file")
    parser.add_argument("--doc-type", required=True, choices=["pdf", "docx"], help="Document type")
    parser.add_argument("--max-pages", type=int, default=100)
    parser.add_argument("--max-entries", type=int, default=500)
    parser.add_argument("--max-uncompressed", type=int, default=10_485_760)
    parser.add_argument("--max-ratio", type=float, default=20.0)
    parser.add_argument("--max-text-bytes", type=int, default=1_048_576)

    args = parser.parse_args()

    try:
        if args.doc_type == "pdf":
            result = extract_pdf(
                file_path=args.file,
                max_pages=args.max_pages,
                max_text_bytes=args.max_text_bytes,
            )
        elif args.doc_type == "docx":
            result = extract_docx(
                file_path=args.file,
                max_entries=args.max_entries,
                max_uncompressed=args.max_uncompressed,
                max_ratio=args.max_ratio,
                max_text_bytes=args.max_text_bytes,
            )
        else:
            result = DocumentExtractionResult(
                text=None,
                status=InspectionStatus.UNSUPPORTED_CONTENT_TYPE,
                limitations=["unsupported_document_type"],
                file_type=DocumentType.UNKNOWN,
            )
    except Exception as exc:
        result = DocumentExtractionResult(
            text=None,
            status=InspectionStatus.EXTRACTION_FAILED,
            limitations=["worker_exception"],
            error=str(exc),
            file_type=(
                DocumentType(args.doc_type)
                if args.doc_type in ("pdf", "docx")
                else DocumentType.UNKNOWN
            ),
        )

    sys.stdout.write(result.model_dump_json())
    sys.stdout.flush()


if __name__ == "__main__":
    main()
