"""Tests for content-stream graphics state simulation and redaction-leak detection."""

from pdf_lens.content import analyze_page_content
from pdf_lens.parser import parse_pdf_bytes
from tests.conftest import make_minimal_pdf_with_content, make_stream


def test_failed_black_box_redaction_vs_legit_dark_banner():
    # Text "SECRET-SSN-999" drawn at (100, 700), then black box drawn OVER it at op_index > text
    # Plus "PUBLIC HEADER" white text drawn AFTER a dark banner underneath (should NOT trigger!)
    ops = (
        b"0 0 0 rg\n"
        b"BT /F1 12 Tf 1 0 0 1 100 700 Tm (SECRET-SSN-999) Tj ET\n"
        b"q 0 0 0 rg 95 695 150 20 re f Q\n"
        b"q 0.1 0.1 0.1 rg 95 600 180 24 re f Q\n"
        b"1 1 1 rg\n"
        b"BT /F1 12 Tf 1 0 0 1 100 606 Tm (PUBLIC HEADER) Tj ET\n"
    )
    pdf = make_minimal_pdf_with_content(ops)
    doc = parse_pdf_bytes(pdf)
    _, _, leaks, full_text = analyze_page_content(doc, 1, doc.page_refs[0])

    assert "SECRET-SSN-999" in full_text
    assert len(leaks) == 1
    assert leaks[0].reason == "overlaid_opaque_rect"
    assert leaks[0].leaked_text == "SECRET-SSN-999"
    assert leaks[0].overlap_ratio >= 0.8


def test_invisible_render_mode_white_on_white_microscopic_and_offpage():
    ops = (
        b"BT /F1 12 Tf 3 Tr 1 0 0 1 72 650 Tm (Hidden OCR Secret) Tj ET\n"
        b"1 1 1 rg BT /F1 12 Tf 0 Tr 1 0 0 1 72 620 Tm (White Prompt Injection) Tj ET\n"
        b"0 0 0 rg BT /F1 0.5 Tf 1 0 0 1 72 590 Tm (Tiny Watermark) Tj ET\n"
        b"BT /F1 12 Tf 1 0 0 1 900 900 Tm (Offpage Secret) Tj ET\n"
    )
    pdf = make_minimal_pdf_with_content(ops)
    doc = parse_pdf_bytes(pdf)
    _, _, leaks, _ = analyze_page_content(doc, 1, doc.page_refs[0])

    reasons = {lk.reason: lk.leaked_text for lk in leaks}
    assert reasons["invisible_render_mode"] == "Hidden OCR Secret"
    assert reasons["white_on_white_text"] == "White Prompt Injection"
    assert reasons["microscopic_text"] == "Tiny Watermark"
    assert reasons["off_page_text"] == "Offpage Secret"


def test_hidden_ocg_layer_and_image_redaction_overlay():
    # OCG object 6 is listed in /OCProperties /D /OFF
    # Image XObject /Im1 covers text drawn earlier
    ops = (
        b"/OC /L1 BDC\n"
        b"BT /F1 12 Tf 1 0 0 1 72 500 Tm (Hidden Layer Text) Tj ET\n"
        b"EMC\n"
        b"BT /F1 12 Tf 1 0 0 1 100 400 Tm (Covered By PNG) Tj ET\n"
        b"q 200 0 0 30 90 390 cm /Im1 Do Q\n"
    )
    extra_objs = {
        3: (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 5 0 R >> /Properties << /L1 6 0 R >> /XObject << /Im1 7 0 R >> >> "
            b"/Contents 4 0 R >>"
        ),
        6: b"<< /Type /OCG /Name (ConfidentialLayer) >>",
        7: make_stream(b"\x00\x00\x00", compress=False, extra_dict="/Type /XObject /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 /ColorSpace /DeviceGray"),
    }
    pdf = make_minimal_pdf_with_content(
        ops,
        extra_catalog="/OCProperties << /OCGs [6 0 R] /D << /OFF [6 0 R] >> >>",
        extra_objects=extra_objs,
    )
    doc = parse_pdf_bytes(pdf)
    _, _, leaks, _ = analyze_page_content(doc, 1, doc.page_refs[0])
    reasons = {lk.reason: lk.leaked_text for lk in leaks}
    assert reasons["hidden_ocg_layer"] == "Hidden Layer Text"
    assert reasons["overlaid_image"] == "Covered By PNG"


def test_tj_array_kerning_and_form_xobject():
    form_stream = make_stream(
        b"BT /F1 10 Tf 1 0 0 1 50 300 Tm [(Form) -250 (Leak)] TJ ET\n"
        b"q 0 0 0 rg 40 290 120 25 re f Q\n",
        compress=True,
        extra_dict="/Type /XObject /Subtype /Form /BBox [0 0 612 792]",
    )
    extra_objs = {
        3: (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 5 0 R >> /XObject << /Fm1 6 0 R >> >> "
            b"/Contents 4 0 R >>"
        ),
        6: form_stream,
    }
    pdf = make_minimal_pdf_with_content(b"/Fm1 Do\n", extra_objects=extra_objs)
    doc = parse_pdf_bytes(pdf)
    _, _, leaks, full_text = analyze_page_content(doc, 1, doc.page_refs[0])
    assert "Form Leak" in full_text
    assert len(leaks) == 1
    assert leaks[0].reason == "overlaid_opaque_rect"
