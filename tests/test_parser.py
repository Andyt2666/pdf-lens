"""Tests for PDF binary tokenizer, XRef tables/streams, ObjStm, and revisions."""

import zlib

import pytest

from pdf_lens.models import PdfStream
from pdf_lens.parser import PdfParseError, decode_pdf_text, parse_pdf_bytes
from tests.conftest import (
    append_incremental_update,
    build_classic_pdf,
    encode_png_predictor_12,
    make_minimal_pdf_with_content,
)


def test_parse_classic_pdf_and_strings():
    info = (
        b"<< /Title (Report \\(Final\\) \\101) "
        b"/Author <FEFF0041006C006900630065> "
        b"/Custom#20Key /Val#201 >>"
    )
    pdf = make_minimal_pdf_with_content(b"BT /F1 12 Tf 72 720 Td (Hello) Tj ET", info_body=info)
    doc = parse_pdf_bytes(pdf)

    assert doc.header_version == "1.7"
    assert doc.header_offset == 0
    assert len(doc.page_refs) == 1
    assert len(doc.revisions) == 1
    info_dict = doc.objects[doc.info_ref.key].value
    assert decode_pdf_text(info_dict["Title"]) == "Report (Final) A"
    assert decode_pdf_text(info_dict["Author"]) == "Alice"
    assert info_dict["Custom Key"].value == "Val 1"


def test_incremental_updates_and_object_history():
    base = make_minimal_pdf_with_content(
        b"BT /F1 12 Tf 72 700 Td (Draft v1) Tj ET",
        info_body=b"<< /Author (Alice) /Title (Draft) >>",
    )
    rev1 = append_incremental_update(
        base,
        {
            6: b"<< /Author (Bob) /Title (Published) >>",
            7: b"<< /Type /Action /S /URI /URI (https://example.org) >>",
        },
        info_obj=6,
        size_override=8,
    )
    doc = parse_pdf_bytes(rev1)
    assert len(doc.revisions) == 2
    assert (6, 0) in doc.revisions[1].modified_objects
    assert (7, 0) in doc.revisions[1].added_objects
    assert len(doc.object_history[(6, 0)]) == 2
    assert decode_pdf_text(doc.object_history[(6, 0)][0].value["Author"]) == "Alice"
    assert decode_pdf_text(doc.object_history[(6, 0)][1].value["Author"]) == "Bob"


def test_xref_stream_predictor_12_and_objstm():
    # Build PDF 1.5+ manually with an ObjStm (obj 4) and an XRef stream (obj 5) using Predictor 12
    obj2 = b"<< /Type /Pages /Kids [3 0 R] /Count 1 >> "
    obj3 = b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>"
    header = f"2 0 3 {len(obj2)} ".encode("ascii")
    objstm_body = header + obj2 + obj3
    objstm_compressed = zlib.compress(objstm_body)

    buf = bytearray(b"%PDF-1.6\n%\xe2\xe3\xcf\xd3\n")
    off1 = len(buf)
    buf.extend(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")

    off4 = len(buf)
    buf.extend(
        f"4 0 obj\n<< /Type /ObjStm /N 2 /First {len(header)} /Length {len(objstm_compressed)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
        + objstm_compressed
        + b"\nendstream\nendobj\n"
    )

    off5 = len(buf)
    # W = [1, 2, 1] -> 4 bytes per entry, 6 entries (0..5)
    raw_rows = [
        b"\x00\x00\x00\xff",  # obj 0 free
        bytes([1]) + off1.to_bytes(2, "big") + b"\x00",  # obj 1 in-use
        bytes([2, 0, 4, 0]),  # obj 2 compressed in ObjStm 4 index 0
        bytes([2, 0, 4, 1]),  # obj 3 compressed in ObjStm 4 index 1
        bytes([1]) + off4.to_bytes(2, "big") + b"\x00",  # obj 4 ObjStm
        bytes([1]) + off5.to_bytes(2, "big") + b"\x00",  # obj 5 XRef stream itself
    ]
    xref_raw = zlib.compress(encode_png_predictor_12(raw_rows))
    buf.extend(
        f"5 0 obj\n<< /Type /XRef /Size 6 /W [1 2 1] /Root 1 0 R /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 4 >> /Length {len(xref_raw)} >>\nstream\n".encode("ascii")
        + xref_raw
        + b"\nendstream\nendobj\n"
    )
    buf.extend(f"startxref\n{off5}\n%%EOF\n".encode("ascii"))

    doc = parse_pdf_bytes(bytes(buf))
    assert doc.revisions[0].xref_type == "stream"
    assert (2, 0) in doc.objects and doc.objects[(2, 0)].compressed_in == 4
    assert (3, 0) in doc.objects and doc.objects[(3, 0)].compressed_in == 4
    assert len(doc.page_refs) == 1


def test_polyglot_leading_trailing_and_pages_cycle():
    # Cyclic /Pages tree guard + leading polyglot + trailing junk
    objs = {
        1: b"<< /Type /Catalog /Pages 2 0 R >>",
        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        3: b"<< /Type /Pages /Kids [2 0 R] /Count 1 >>",
    }
    raw = build_classic_pdf(objs, leading_bytes=b"GIF89a...", trailing_bytes=b"TRAILING_SECRET")
    doc = parse_pdf_bytes(raw)
    assert doc.header_offset == 9
    assert doc.leading_bytes == b"GIF89a..."
    assert doc.trailing_bytes == b"TRAILING_SECRET"
    assert any("Cycle detected" in w for w in doc.parse_warnings)


def test_missing_header_raises():
    with pytest.raises(PdfParseError):
        parse_pdf_bytes(b"Not a PDF file at all")
