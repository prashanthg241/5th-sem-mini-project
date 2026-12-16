"""Lightweight pure-Python PDF generation and text extraction helpers.

Used to build searchable corporate PDF documents (company_policies.pdf and
project_documentation.pdf) and extract text from PDF files during RAG ingestion
without adding external binary dependencies.
"""

from __future__ import annotations

import re
import textwrap
import zlib
from pathlib import Path


def _escape_pdf_text(text: str) -> str:
    """Escape characters special to PDF literal strings and normalize to Latin-1."""
    normalized = (
        text.replace("\u2014", "--")
        .replace("\u2013", "-")
        .replace("\u2018", "'")
        .replace("\u2019", "'")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
        .replace("\u2192", "->")
        .replace("\u2022", "-")
        .replace("\u20b9", "INR ")
    )
    ascii_safe = normalized.encode("latin-1", errors="replace").decode("latin-1")
    return ascii_safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def write_text_pdf(
    output_path: Path,
    title: str,
    sections: list[tuple[str, list[str]]],
    chars_per_line: int = 92,
) -> Path:
    """Generate a clean multi-page searchable PDF 1.4 file from structured sections."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    lines: list[tuple[str, str]] = [("title", title), ("blank", "")]
    for heading, paragraphs in sections:
        lines.append(("heading", heading))
        for para in paragraphs:
            for raw_line in para.splitlines():
                stripped = raw_line.strip()
                if not stripped:
                    lines.append(("blank", ""))
                    continue
                for wrapped in textwrap.wrap(stripped, width=chars_per_line) or [""]:
                    lines.append(("body", wrapped))
        lines.append(("blank", ""))

    # Paginate (~48 lines per US Letter / A4-like page)
    lines_per_page = 48
    pages_lines: list[list[tuple[str, str]]] = [
        lines[i : i + lines_per_page] for i in range(0, len(lines), lines_per_page)
    ] or [[("title", title)]]

    objects: list[bytes] = []
    # Object 1: Catalog, Object 2: Pages, Object 3: Helvetica, Object 4: Helvetica-Bold
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")

    page_obj_nums: list[int] = []
    # Reserve slot for Pages (index 1) and fonts (indices 2, 3)
    objects.append(b"")  # placeholder for 2 0 obj
    objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")
    objects.append(b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n")

    next_obj_num = 5
    for page_items in pages_lines:
        content_cmds: list[str] = ["BT"]
        y = 750
        for kind, txt in page_items:
            if kind == "blank":
                y -= 10
                continue
            escaped = _escape_pdf_text(txt)
            if kind == "title":
                content_cmds.append(f"/F2 15 Tf 1 0 0 1 48 {y} Tm ({escaped}) Tj")
                y -= 20
            elif kind == "heading":
                content_cmds.append(f"/F2 11.5 Tf 1 0 0 1 48 {y} Tm ({escaped}) Tj")
                y -= 16
            else:
                content_cmds.append(f"/F1 9.5 Tf 1 0 0 1 48 {y} Tm ({escaped}) Tj")
                y -= 13.5
        content_cmds.append("ET")
        stream_bytes = "\n".join(content_cmds).encode("latin-1", errors="replace")

        content_num = next_obj_num
        page_num = next_obj_num + 1
        next_obj_num += 2
        page_obj_nums.append(page_num)

        objects.append(
            f"{content_num} 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("latin-1")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        )
        objects.append(
            (
                f"{page_num} 0 obj\n"
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
                f"/Contents {content_num} 0 R >>\nendobj\n"
            ).encode("latin-1")
        )

    kids_str = " ".join(f"{n} 0 R" for n in page_obj_nums)
    objects[1] = (
        f"2 0 obj\n<< /Type /Pages /Kids [{kids_str}] /Count {len(page_obj_nums)} >>\nendobj\n"
    ).encode("latin-1")

    pdf_chunks: list[bytes] = [b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"]
    offsets: list[int] = [0]
    current_offset = len(pdf_chunks[0])

    for obj_bytes in objects:
        offsets.append(current_offset)
        pdf_chunks.append(obj_bytes)
        current_offset += len(obj_bytes)

    xref_offset = current_offset
    xref_lines = [f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("latin-1")]
    for off in offsets[1:]:
        xref_lines.append(f"{off:010d} 00000 n \n".encode("latin-1"))

    trailer = (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_offset}\n%%EOF\n"
    ).encode("latin-1")

    output_path.write_bytes(b"".join(pdf_chunks + xref_lines + [trailer]))
    return output_path


def _unescape_pdf_literal(raw: str) -> str:
    return (
        raw.replace(r"\\", "\\")
        .replace(r"\(", "(")
        .replace(r"\)", ")")
        .replace(r"\n", "\n")
        .replace(r"\r", "")
        .replace(r"\t", " ")
    )


def extract_text_from_pdf(pdf_path: Path) -> str:
    """Extract readable text lines from a PDF file (supports raw and FlateDecode streams)."""
    raw_bytes = pdf_path.read_bytes()
    extracted_lines: list[str] = []

    for match in re.finditer(rb"<<(.*?)>>\s*stream\r?\n(.*?)\r?\nendstream", raw_bytes, re.DOTALL):
        header = match.group(1)
        stream_data = match.group(2)
        if b"/FlateDecode" in header:
            try:
                stream_data = zlib.decompress(stream_data)
            except zlib.error:
                continue

        text_stream = stream_data.decode("latin-1", errors="ignore")
        # Extract literal strings from Tj / TJ operators
        for lit_match in re.finditer(r"\((?:\\.|[^\\)])*\)\s*Tj", text_stream):
            inner = lit_match.group(0)
            paren_end = inner.rfind(")")
            extracted_lines.append(_unescape_pdf_literal(inner[1:paren_end]))

        for arr_match in re.finditer(r"\[(.*?)\]\s*TJ", text_stream, re.DOTALL):
            parts = [
                _unescape_pdf_literal(m.group(0)[1:-1])
                for m in re.finditer(r"\((?:\\.|[^\\)])*\)", arr_match.group(1))
            ]
            if parts:
                extracted_lines.append("".join(parts))

    return "\n".join(line for line in extracted_lines if line.strip())
