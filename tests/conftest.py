"""Programmatic valid PDF binary builders for deterministic forensic tests."""

from __future__ import annotations

import zlib
from typing import Iterable


def build_classic_pdf(
    objects: dict[int, bytes],
    root_obj: int = 1,
    info_obj: int | None = None,
    encrypt_obj: int | None = None,
    version: str = "1.7",
    leading_bytes: bytes = b"",
    trailing_bytes: bytes = b"",
) -> bytes:
    """Build a valid single-revision PDF with exact byte-offset classic xref table."""
    buf = bytearray()
    buf.extend(leading_bytes)
    buf.extend(f"%PDF-{version}\n%\xe2\xe3\xcf\xd3\n".encode("latin-1"))

    max_id = max(objects.keys()) if objects else 0
    offsets: dict[int, int] = {}

    for oid in sorted(objects.keys()):
        offsets[oid] = len(buf)
        buf.extend(f"{oid} 0 obj\n".encode("ascii"))
        buf.extend(objects[oid])
        if not objects[oid].endswith(b"\n"):
            buf.extend(b"\n")
        buf.extend(b"endobj\n")

    xref_pos = len(buf)
    buf.extend(f"xref\n0 {max_id + 1}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for oid in range(1, max_id + 1):
        if oid in offsets:
            buf.extend(f"{offsets[oid]:010d} 00000 n \n".encode("ascii"))
        else:
            buf.extend(b"0000000000 65535 f \n")

    trailer_parts = [f"/Size {max_id + 1}", f"/Root {root_obj} 0 R"]
    if info_obj is not None:
        trailer_parts.append(f"/Info {info_obj} 0 R")
    if encrypt_obj is not None:
        trailer_parts.append(f"/Encrypt {encrypt_obj} 0 R")

    buf.extend(f"trailer\n<< {' '.join(trailer_parts)} >>\n".encode("ascii"))
    buf.extend(f"startxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    buf.extend(trailing_bytes)
    return bytes(buf)


def append_incremental_update(
    base_pdf: bytes,
    updated_objects: dict[int, bytes],
    root_obj: int = 1,
    info_obj: int | None = None,
    size_override: int | None = None,
) -> bytes:
    """Append a valid PDF incremental update revision with /Prev pointing to prior startxref."""
    # Find last startxref offset in base_pdf
    marker = b"startxref\n"
    idx = base_pdf.rfind(marker)
    assert idx != -1
    after = base_pdf[idx + len(marker) :]
    prev_xref = int(after.splitlines()[0].strip())

    buf = bytearray(base_pdf)
    if not buf.endswith(b"\n"):
        buf.extend(b"\n")

    offsets: dict[int, int] = {}
    for oid in sorted(updated_objects.keys()):
        offsets[oid] = len(buf)
        buf.extend(f"{oid} 0 obj\n".encode("ascii"))
        buf.extend(updated_objects[oid])
        if not updated_objects[oid].endswith(b"\n"):
            buf.extend(b"\n")
        buf.extend(b"endobj\n")

    xref_pos = len(buf)
    buf.extend(b"xref\n")
    for oid in sorted(offsets.keys()):
        buf.extend(f"{oid} 1\n".encode("ascii"))
        buf.extend(f"{offsets[oid]:010d} 00000 n \n".encode("ascii"))

    max_id = size_override or (max(offsets.keys()) + 1)
    trailer_parts = [f"/Size {max_id}", f"/Root {root_obj} 0 R", f"/Prev {prev_xref}"]
    if info_obj is not None:
        trailer_parts.append(f"/Info {info_obj} 0 R")

    buf.extend(f"trailer\n<< {' '.join(trailer_parts)} >>\n".encode("ascii"))
    buf.extend(f"startxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    return bytes(buf)


def make_stream(body: bytes, compress: bool = False, extra_dict: str = "") -> bytes:
    """Wrap raw bytes into a PDF stream object body."""
    if compress:
        payload = zlib.compress(body)
        flt = "/Filter /FlateDecode "
    else:
        payload = body
        flt = ""
    extra = (extra_dict.strip() + " ") if extra_dict.strip() else ""
    return f"<< /Length {len(payload)} {flt}{extra}>>\nstream\n".encode("ascii") + payload + b"\nendstream"


def make_minimal_pdf_with_content(
    content_ops: bytes,
    compress: bool = True,
    extra_catalog: str = "",
    extra_page: str = "",
    extra_objects: dict[int, bytes] | None = None,
    info_body: bytes | None = None,
) -> bytes:
    """Convenience builder for a 1-page PDF with arbitrary content stream operators."""
    objs: dict[int, bytes] = {
        1: f"<< /Type /Catalog /Pages 2 0 R {extra_catalog} >>".encode("ascii"),
        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        3: (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R {extra_page} >>"
        ).encode("ascii"),
        4: make_stream(content_ops, compress=compress),
        5: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    }
    info_id: int | None = None
    if info_body is not None:
        info_id = 6
        objs[6] = info_body
    if extra_objects:
        objs.update(extra_objects)
    return build_classic_pdf(objs, root_obj=1, info_obj=info_id)


def encode_png_predictor_12(rows: Iterable[bytes]) -> bytes:
    """Apply PNG Up predictor (filter byte 2 per row) for testing XRef Predictor=12."""
    rows_list = list(rows)
    if not rows_list:
        return b""
    width = len(rows_list[0])
    prev = bytes(width)
    out = bytearray()
    for row in rows_list:
        assert len(row) == width
        out.append(2)  # PNG Up filter
        for i in range(width):
            out.append((row[i] - prev[i]) & 0xFF)
        prev = row
    return bytes(out)
