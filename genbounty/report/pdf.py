"""Tiny text PDF writer. No third-party library."""

from __future__ import annotations


def render_pdf(title: str, lines: list[str]) -> bytes:
    pages = _paginate(lines, 46)
    objects: list[bytes] = []

    def add(data: bytes) -> int:
        objects.append(data)
        return len(objects)

    font_id = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    page_ids = []
    content_ids = []
    for page_lines in pages:
        stream = _stream(page_lines)
        content_ids.append(add(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream"))
    for content_id in content_ids:
        page_ids.append(
            add(
                (
                    (
                        "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] "
                        "/Contents %d 0 R /Resources << /Font << /F1 %d 0 R >> >> >>"
                    )
                    % (content_id, font_id)
                ).encode("ascii")
            )
        )
    kids = " ".join(f"{page_id} 0 R" for page_id in page_ids)
    pages_id = add(f"<< /Type /Pages /Count {len(page_ids)} /Kids [{kids}] >>".encode("ascii"))
    # Parent references were placeholders. Rewrite page objects now that pages_id exists.
    for index, page_id in enumerate(page_ids):
        objects[page_id - 1] = (
            (
                "<< /Type /Page /Parent %d 0 R /MediaBox [0 0 612 792] "
                "/Contents %d 0 R /Resources << /Font << /F1 %d 0 R >> >> >>"
            )
            % (pages_id, content_ids[index], font_id)
        ).encode("ascii")
    catalog_id = add(f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode("ascii"))
    info_id = add(f"<< /Title ({_pdf_escape(title)}) /Producer (GenBounty) >>".encode("latin-1", errors="replace"))

    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for number, obj in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{number} 0 obj\n".encode("ascii"))
        out.extend(obj)
        out.extend(b"\nendobj\n")
    xref = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        out.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    out.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R /Info {info_id} 0 R >>\n"
            f"startxref\n{xref}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(out)


def _paginate(lines: list[str], size: int) -> list[list[str]]:
    if not lines:
        lines = [""]
    pages = []
    chunk: list[str] = []
    for line in lines:
        chunk.append(line)
        if len(chunk) >= size:
            pages.append(chunk)
            chunk = []
    if chunk:
        pages.append(chunk)
    return pages


def _stream(lines: list[str]) -> bytes:
    commands = ["BT", "/F1 10 Tf", "14 TL", "48 750 Td"]
    for line in lines:
        commands.append(f"({_pdf_escape(line[:110])}) Tj")
        commands.append("T*")
    commands.append("ET")
    return "\n".join(commands).encode("latin-1", errors="replace")


def _pdf_escape(text: str) -> str:
    return (
        str(text)
        .replace("\\", "\\\\")
        .replace("(", "\\(")
        .replace(")", "\\)")
        .encode("latin-1", errors="replace")
        .decode("latin-1")
    )
