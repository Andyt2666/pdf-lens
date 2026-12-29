"""Tests for JSON, SARIF 2.1.0, self-contained HTML, and terminal reporters."""

import json

from pdf_lens.analyzers import audit_pdf
from pdf_lens.parser import parse_pdf_bytes
from pdf_lens.reporters import (
    report_to_html,
    report_to_json,
    report_to_sarif,
    report_to_terminal,
)
from tests.conftest import make_minimal_pdf_with_content


def test_sarif_html_json_and_terminal_outputs():
    ops = (
        b"BT /F1 12 Tf 1 0 0 1 100 700 Tm (CONFIDENTIAL) Tj ET\n"
        b"q 0 0 0 rg 95 695 140 20 re f Q\n"
    )
    pdf = make_minimal_pdf_with_content(
        ops,
        extra_catalog="/OpenAction 6 0 R",
        extra_objects={6: b"<< /Type /Action /S /JavaScript /JS (app.alert('hi')) >>"},
    )
    report = audit_pdf(parse_pdf_bytes(pdf, file_path="sample.pdf"))

    # JSON
    parsed_json = json.loads(report_to_json(report))
    assert parsed_json["risk_score"] > 0
    assert len(parsed_json["redaction_leaks"]) == 1

    # SARIF 2.1.0
    sarif = json.loads(report_to_sarif(report))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "pdf-lens"
    assert len(sarif["runs"][0]["results"]) >= 2

    # Self-contained HTML (no external CDNs)
    html_out = report_to_html(report)
    assert "<!DOCTYPE html>" in html_out
    assert "https://cdn" not in html_out
    assert "CONFIDENTIAL" in html_out

    # Terminal plain
    term_out = report_to_terminal(report, use_color=False)
    assert "PDF-RED-001" in term_out
    assert "PDF-ACT-002" in term_out
