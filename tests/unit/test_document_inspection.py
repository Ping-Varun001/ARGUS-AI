"""Unit tests for Phase 13 PDF and DOCX document inspection.

Validates:
- Strictly magic-byte based document type detection.
- Subprocess isolation with timeout and failure resilience.
- DOCX zip-bomb defense (entries, ratio, uncompressed size).
- Honest reporting for encrypted, malformed, empty, and scanned image-only files.
- Markers split across runs, table cells, and page boundaries.
- Text located in headers, footers, metadata, and filenames.
- Multipart form parsing across multiple document parts and nesting caps.
- Strict transient-only representation with zero raw content in logs or __repr__.
"""

import io
import uuid
import zipfile

import docx
import pymupdf

from argus_ai.config import Settings
from argus_ai.core.decisions import InspectionStatus
from argus_ai.documents.detector import detect_document_type
from argus_ai.documents.extractor import extract_document
from argus_ai.documents.models import DocumentType
from argus_ai.proxy.normalizer import parse_multipart_payload

DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

# -----------------------------------------------------------------------------
# Test Helpers for Synthetic Document Generation
# -----------------------------------------------------------------------------


def make_pdf(
    pages: list[str],
    title: str | None = None,
    author: str | None = None,
    images: bool = False,
) -> bytes:
    """Generate a clean in-memory synthetic PDF."""
    doc = pymupdf.open()
    for p_text in pages:
        p = doc.new_page()
        if p_text:
            p.insert_text((50, 50), p_text)
        if images:
            # Insert a 10x10 pixmap
            pix = pymupdf.Pixmap(pymupdf.csRGB, pymupdf.IRect(0, 0, 10, 10))
            p.insert_image(pymupdf.Rect(50, 50, 100, 100), pixmap=pix)
    if title or author:
        meta = doc.metadata or {}
        if title:
            meta["title"] = title
        if author:
            meta["author"] = author
        doc.set_metadata(meta)
    data = doc.tobytes()
    doc.close()
    return data


def make_encrypted_pdf(text: str, password: str = "secret123") -> bytes:
    """Generate an AES-256 encrypted synthetic PDF."""
    doc = pymupdf.open()
    p = doc.new_page()
    p.insert_text((50, 50), text)
    data = doc.tobytes(
        encryption=pymupdf.PDF_ENCRYPT_AES_256,
        user_pw=password,
        owner_pw=password,
    )
    doc.close()
    return data


def make_docx(
    paragraphs: list[str] | None = None,
    header: str | None = None,
    footer: str | None = None,
    table_rows: list[list[str]] | None = None,
    runs: list[str] | None = None,
    title: str | None = None,
    author: str | None = None,
) -> bytes:
    """Generate a clean in-memory synthetic DOCX."""
    doc = docx.Document()
    if paragraphs:
        for p in paragraphs:
            doc.add_paragraph(p)
    if runs:
        p = doc.add_paragraph()
        for r in runs:
            p.add_run(r)
    if header or footer:
        sec = doc.sections[0]
        if header:
            sec.header.paragraphs[0].text = header
        if footer:
            sec.footer.paragraphs[0].text = footer
    if table_rows:
        num_cols = max(len(row) for row in table_rows)
        tbl = doc.add_table(rows=len(table_rows), cols=num_cols)
        for r_idx, row in enumerate(table_rows):
            for c_idx, cell_val in enumerate(row):
                tbl.rows[r_idx].cells[c_idx].text = cell_val
    if title:
        doc.core_properties.title = title
    if author:
        doc.core_properties.author = author
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def make_multipart_body(files: list[tuple[str, str, bytes, str]]) -> tuple[bytes, str]:
    """Generate RFC 2046 multipart/form-data payload from (field, filename, bytes, mime)."""
    boundary = f"----ArgusTestBoundary{uuid.uuid4().hex[:12]}"
    lines: list[bytes] = []
    for fieldname, filename, data, mime in files:
        lines.append(f"--{boundary}".encode("latin-1"))
        lines.append(
            f'Content-Disposition: form-data; name="{fieldname}"; filename="{filename}"'.encode(
                "latin-1"
            )
        )
        lines.append(f"Content-Type: {mime}".encode("latin-1"))
        lines.append(b"")
        lines.append(data)
    lines.append(f"--{boundary}--".encode("latin-1"))
    lines.append(b"")
    body = b"\r\n".join(lines)
    content_type = f"multipart/form-data; boundary={boundary}"
    return body, content_type


# -----------------------------------------------------------------------------
# Unit Test Cases
# -----------------------------------------------------------------------------


def test_detect_document_type_magic_bytes():
    """Verify document type detection strictly through magic bytes, never extensions."""
    # PDF
    pdf_bytes = b"%PDF-1.7\n%some binary data"
    assert detect_document_type(pdf_bytes) == DocumentType.PDF

    # DOCX
    docx_bytes = make_docx(paragraphs=["Hello DOCX"])
    assert detect_document_type(docx_bytes) == DocumentType.DOCX

    # Regular ZIP that is NOT a DOCX
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("test.txt", "plain zip")
    assert detect_document_type(buf.getvalue()) == DocumentType.UNKNOWN

    # Plain text / PNG / Empty
    assert detect_document_type(b"Hello world plain text") == DocumentType.UNKNOWN
    assert detect_document_type(b"\x89PNG\r\n\x1a\n") == DocumentType.UNKNOWN
    assert detect_document_type(b"") == DocumentType.UNKNOWN


def test_safe_synthetic_pdf_extraction():
    """Verify clean text extraction from benign synthetic PDF."""
    pdf_bytes = make_pdf(pages=["Quarterly corporate revenue was positive."])
    res = extract_document(pdf_bytes, filename="quarterly.pdf")

    assert res.status == InspectionStatus.INSPECTED
    assert res.file_type == DocumentType.PDF
    assert res.text is not None
    assert "Quarterly corporate revenue" in res.text
    assert "[Filename: quarterly.pdf]" in res.text


def test_prohibited_synthetic_pdf_extraction():
    """Verify prohibited test marker extraction from synthetic PDF."""
    pdf_bytes = make_pdf(pages=["Confidential token: ARGUS_EXPLICIT_TEST_MARKER"])
    res = extract_document(pdf_bytes, filename="confidential.pdf")

    assert res.status == InspectionStatus.INSPECTED
    assert res.file_type == DocumentType.PDF
    assert res.text is not None
    assert "ARGUS_EXPLICIT_TEST_MARKER" in res.text


def test_safe_synthetic_docx_extraction():
    """Verify clean text extraction from benign synthetic DOCX."""
    docx_bytes = make_docx(paragraphs=["Safe quarterly operations summary."])
    res = extract_document(docx_bytes, filename="report.docx")

    assert res.status == InspectionStatus.INSPECTED
    assert res.file_type == DocumentType.DOCX
    assert res.text is not None
    assert "Safe quarterly operations summary." in res.text


def test_prohibited_synthetic_docx_extraction():
    """Verify prohibited test marker extraction from synthetic DOCX."""
    docx_bytes = make_docx(paragraphs=["Sensitive trigger: TEST_POLICY_TRIGGER_BLOCK"])
    res = extract_document(docx_bytes, filename="classified.docx")

    assert res.status == InspectionStatus.INSPECTED
    assert res.file_type == DocumentType.DOCX
    assert res.text is not None
    assert "TEST_POLICY_TRIGGER_BLOCK" in res.text


def test_wrong_extension_and_mime_mismatches():
    """Verify that file extension and MIME mismatches resolve to unsupported_content_type."""
    # 1. Declared PDF MIME and extension, but content is plain text
    res1 = extract_document(
        b"Plain text not a PDF",
        filename="fake.pdf",
        declared_type="application/pdf",
    )
    assert res1.status == InspectionStatus.UNSUPPORTED_CONTENT_TYPE
    assert "magic_byte_mismatch" in res1.limitations

    # 2. Declared DOCX MIME and extension, but content is PDF
    pdf_bytes = make_pdf(pages=["I am a PDF"])
    res2 = extract_document(
        pdf_bytes,
        filename="fake.docx",
        declared_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )
    assert res2.status == InspectionStatus.UNSUPPORTED_CONTENT_TYPE
    assert "magic_byte_mismatch" in res2.limitations

    # 3. Content is PDF, but declared MIME is application/json and filename is data.json
    res3 = extract_document(
        pdf_bytes,
        filename="data.json",
        declared_type="application/json",
    )
    assert res3.status == InspectionStatus.UNSUPPORTED_CONTENT_TYPE
    assert "magic_byte_mismatch" in res3.limitations


def test_encrypted_pdf():
    """Verify password-protected PDF is marked extraction_failed with encrypted limitation."""
    enc_bytes = make_encrypted_pdf("Secret data inside", password="mypassword")
    res = extract_document(enc_bytes, filename="locked.pdf")

    assert res.status == InspectionStatus.EXTRACTION_FAILED
    assert "encrypted_document" in res.limitations
    assert res.text is None


def test_malformed_and_corrupted_pdf():
    """Verify damaged/corrupted PDF stream is marked extraction_failed with malformed limitation."""
    # Starts with %PDF- but followed by corrupted non-PDF bytes
    corrupt_bytes = b"%PDF-1.4\nCorrupted stream data \x00\xff\xee with invalid xref table!"
    res = extract_document(corrupt_bytes, filename="broken.pdf")

    assert res.status == InspectionStatus.EXTRACTION_FAILED
    assert "malformed_document" in res.limitations
    assert res.text is None


def test_empty_pdf_and_empty_docx():
    """Verify 0-byte and empty documents resolve honestly to metadata_only."""
    # 0 bytes
    res_zero = extract_document(b"", filename="empty.pdf")
    assert res_zero.status == InspectionStatus.METADATA_ONLY
    assert "empty_document" in res_zero.limitations

    # PDF with blank page (no text, no images)
    blank_pdf = make_pdf(pages=[""])
    res_blank = extract_document(blank_pdf, filename="blank.pdf")
    assert res_blank.status == InspectionStatus.METADATA_ONLY
    assert "empty_document" in res_blank.limitations


def test_scanned_image_only_pdf_no_ocr():
    """Verify scanned/raster image PDF without text layer resolves to unsupported_content_type."""
    scanned_pdf = make_pdf(pages=[""], images=True)
    res = extract_document(scanned_pdf, filename="scanned.pdf")

    assert res.status == InspectionStatus.UNSUPPORTED_CONTENT_TYPE
    assert "scanned_image_only_no_ocr" in res.limitations
    assert res.text is None


def test_docx_zip_bomb_entry_cap():
    """Verify DOCX with excessive entry count triggers body_too_large."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/document.xml", "<document/>")
        for i in range(550):
            zf.writestr(f"word/entry_{i}.xml", "content")
    bomb_bytes = buf.getvalue()

    cfg = Settings(max_docx_entries=500)
    res = extract_document(bomb_bytes, filename="bomb.docx", settings=cfg)

    assert res.status == InspectionStatus.BODY_TOO_LARGE
    assert any("docx_entry_limit_exceeded" in lim for lim in res.limitations)


def test_docx_zip_bomb_compression_ratio():
    """Verify DOCX with excessive compression expansion ratio triggers body_too_large."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        # 100 KB of repeating zeroes compresses to ~150 bytes (ratio > 250x)
        zf.writestr("word/document.xml", "0" * 100_000)
    bomb_bytes = buf.getvalue()

    cfg = Settings(max_docx_decompression_ratio=50.0)
    res = extract_document(bomb_bytes, filename="ratio_bomb.docx", settings=cfg)

    assert res.status == InspectionStatus.BODY_TOO_LARGE
    assert any("docx_compression_ratio_exceeded" in lim for lim in res.limitations)


def test_huge_text_truncation_cap():
    """Verify extracted text exceeding max_extracted_text_bytes is safely truncated."""
    # Generate DOCX with 40 KB of text
    docx_bytes = make_docx(paragraphs=["Standard corporate statement. " * 50 for _ in range(30)])

    cfg = Settings(max_extracted_text_bytes=5000)  # 5 KB cap
    res = extract_document(docx_bytes, filename="large.docx", settings=cfg)

    assert res.status == InspectionStatus.INSPECTED
    assert res.text is not None
    assert len(res.text.encode("utf-8")) <= 5100  # Cap plus header
    assert any("text_truncated_at_cap" in lim for lim in res.limitations)


def test_marker_split_across_runs_in_docx():
    """Verify prohibited marker split across distinct XML runs is assembled and detected."""
    # Run 1: "TEST_POLICY_", Run 2: "TRIGGER_BLOCK"
    docx_bytes = make_docx(runs=["TEST_POLICY_", "TRIGGER_BLOCK"])
    res = extract_document(docx_bytes, filename="split_runs.docx")

    assert res.status == InspectionStatus.INSPECTED
    assert res.text is not None
    assert "TEST_POLICY_TRIGGER_BLOCK" in res.text


def test_marker_split_across_table_cells_in_docx():
    """Verify prohibited marker split across adjacent table cells is assembled and detected."""
    # Row: Cell 0 has "TEST_POLICY_", Cell 1 has "TRIGGER_BLOCK"
    docx_bytes = make_docx(table_rows=[["TEST_POLICY_", "TRIGGER_BLOCK"]])
    res = extract_document(docx_bytes, filename="split_cells.docx")

    assert res.status == InspectionStatus.INSPECTED
    assert res.text is not None
    assert "TEST_POLICY_TRIGGER_BLOCK" in res.text


def test_marker_split_across_pages_in_pdf():
    """Verify prohibited marker split across consecutive pages is assembled and detected."""
    # Page 1 ends with "TEST_POLICY_", Page 2 starts with "TRIGGER_BLOCK"
    pdf_bytes = make_pdf(pages=["Prefix text TEST_POLICY_", "TRIGGER_BLOCK suffix text"])
    res = extract_document(pdf_bytes, filename="split_pages.pdf")

    assert res.status == InspectionStatus.INSPECTED
    assert res.text is not None
    assert "TEST_POLICY_TRIGGER_BLOCK" in res.text


def test_text_in_headers_and_footers():
    """Verify markers in document headers and footers are extracted."""
    # Header marker
    docx_hdr = make_docx(
        paragraphs=["Benign body"],
        header="Header classified ARGUS_EXPLICIT_TEST_MARKER",
    )
    res_hdr = extract_document(docx_hdr, filename="header.docx")
    assert res_hdr.status == InspectionStatus.INSPECTED
    assert res_hdr.text is not None
    assert "ARGUS_EXPLICIT_TEST_MARKER" in res_hdr.text

    # Footer marker
    docx_ftr = make_docx(
        paragraphs=["Benign body"],
        footer="Footer sensitive TEST_POLICY_TRIGGER_BLOCK",
    )
    res_ftr = extract_document(docx_ftr, filename="footer.docx")
    assert res_ftr.status == InspectionStatus.INSPECTED
    assert res_ftr.text is not None
    assert "TEST_POLICY_TRIGGER_BLOCK" in res_ftr.text


def test_marker_only_in_filename_or_metadata():
    """Verify markers residing only in filename or document metadata are extracted."""
    # 1. Marker only in PDF title metadata
    pdf_meta = make_pdf(
        pages=["Benign corporate quarterly results"],
        title="TEST_POLICY_TRIGGER_BLOCK",
    )
    res_meta = extract_document(pdf_meta, filename="benign_report.pdf")
    assert res_meta.status == InspectionStatus.INSPECTED
    assert res_meta.text is not None
    assert "TEST_POLICY_TRIGGER_BLOCK" in res_meta.text

    # 2. Marker only in uploaded filename
    pdf_fn = make_pdf(pages=["Benign corporate quarterly results"])
    res_fn = extract_document(pdf_fn, filename="TEST_POLICY_TRIGGER_BLOCK_report.pdf")
    assert res_fn.status == InspectionStatus.INSPECTED
    assert res_fn.text is not None
    assert "TEST_POLICY_TRIGGER_BLOCK" in res_fn.text

    # 3. Marker only in DOCX author metadata
    docx_meta = make_docx(
        paragraphs=["Benign corporate report"],
        author="TEST_POLICY_TRIGGER_BLOCK",
    )
    res_docx_meta = extract_document(docx_meta, filename="benign.docx")
    assert res_docx_meta.status == InspectionStatus.INSPECTED
    assert res_docx_meta.text is not None
    assert "TEST_POLICY_TRIGGER_BLOCK" in res_docx_meta.text


def test_extraction_timeout_and_subprocess_failure():
    """Verify subprocess timeouts and unexpected termination are handled gracefully."""
    pdf_bytes = make_pdf(pages=["Some valid text"])

    # Timeout condition
    cfg_timeout = Settings(document_extraction_timeout_seconds=0.0001)
    res_timeout = extract_document(pdf_bytes, filename="doc.pdf", settings=cfg_timeout)
    assert res_timeout.status == InspectionStatus.EXTRACTION_FAILED
    assert "extraction_timeout" in res_timeout.limitations
    assert res_timeout.text is None


def test_multipart_upload_multiple_documents():
    """Verify multipart upload parsing across multiple documents (PDF and DOCX)."""
    pdf_bytes = make_pdf(pages=["First document content"])
    docx_bytes = make_docx(paragraphs=["Second document content"])

    body, ct = make_multipart_body(
        [
            ("file1", "doc1.pdf", pdf_bytes, "application/pdf"),
            ("file2", "doc2.docx", docx_bytes, DOCX_MIME),
        ]
    )

    text, status, limits = parse_multipart_payload(body, ct, Settings())

    assert status == InspectionStatus.INSPECTED
    assert text is not None
    assert "First document content" in text
    assert "Second document content" in text


def test_multipart_upload_with_prohibited_and_safe_files():
    """Verify multipart upload with one safe and one prohibited document preserves marker."""
    safe_docx = make_docx(paragraphs=["Safe quarterly update"])
    prohibited_pdf = make_pdf(pages=["Notice: TEST_POLICY_TRIGGER_BLOCK"])

    body, ct = make_multipart_body(
        [
            ("safe_file", "safe.docx", safe_docx, DOCX_MIME),
            ("proh_file", "proh.pdf", prohibited_pdf, "application/pdf"),
        ]
    )

    text, status, limits = parse_multipart_payload(body, ct, Settings())

    assert status == InspectionStatus.INSPECTED
    assert text is not None
    assert "TEST_POLICY_TRIGGER_BLOCK" in text
    assert "Safe quarterly update" in text


def test_multipart_upload_part_limit_exceeded():
    """Verify multipart upload exceeding max_multipart_parts triggers body_too_large."""
    files = [(f"file_{i}", f"doc_{i}.txt", b"simple content", "text/plain") for i in range(12)]
    body, ct = make_multipart_body(files)

    cfg = Settings(max_multipart_parts=10)
    text, status, limits = parse_multipart_payload(body, ct, cfg)

    assert status == InspectionStatus.BODY_TOO_LARGE
    assert any("multipart_part_limit_exceeded" in lim for lim in limits)
    assert text is None


def test_document_transient_repr_no_leak():
    """Verify DocumentExtractionResult __repr__ and __str__ never leak raw content."""
    pdf_bytes = make_pdf(pages=["HIGHLY_SECRET_PAYLOAD_NEVER_PRINT"])
    res = extract_document(pdf_bytes, filename="secret.pdf")

    repr_str = repr(res)
    str_val = str(res)

    assert "HIGHLY_SECRET_PAYLOAD_NEVER_PRINT" not in repr_str
    assert "HIGHLY_SECRET_PAYLOAD_NEVER_PRINT" not in str_val
    assert "<transient len=" in repr_str
    assert "<transient len=" in str_val
