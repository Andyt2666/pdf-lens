"""End-to-end CLI tests for pdf-lens subcommands and exit codes."""

import json
from pathlib import Path

from pdf_lens.cli import main
from tests.conftest import (
    append_incremental_update,
    make_minimal_pdf_with_content,
    make_stream,
)


def test_cli_audit_sarif_and_fail_on(tmp_path: Path, capsys):
    pdf_path = tmp_path / "malicious.pdf"
    sarif_path = tmp_path / "out.sarif"
    pdf_bytes = make_minimal_pdf_with_content(
        b"BT /F1 12 Tf 72 720 Td (Test) Tj ET",
        extra_catalog="/OpenAction 6 0 R",
        extra_objects={6: b"<< /Type /Action /S /Launch /F (calc.exe) >>"},
    )
    pdf_path.write_bytes(pdf_bytes)

    rc = main(["audit", str(pdf_path), "--format", "sarif", "--output", str(sarif_path), "--fail-on", "critical"])
    assert rc == 2
    assert sarif_path.exists()
    sarif_data = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif_data["runs"][0]["results"][0]["ruleId"] == "PDF-ACT-001"


def test_cli_revisions_redactions_diff_and_safe_extract(tmp_path: Path, capsys):
    base_path = tmp_path / "base.pdf"
    rev_path = tmp_path / "rev.pdf"
    out_dir = tmp_path / "extracted"

    base_bytes = make_minimal_pdf_with_content(
        b"BT /F1 12 Tf 1 0 0 1 100 700 Tm (SSN 123-45) Tj ET\nq 0 0 0 rg 95 695 120 20 re f Q\n",
        extra_objects={
            6: b"<< /Type /Filespec /F (../../evil/note.txt) /EF << /F 7 0 R >> >>",
            7: make_stream(b"hello attachment", compress=True),
        },
    )
    rev_bytes = append_incremental_update(
        base_bytes,
        {8: b"<< /Type /Action /S /URI /URI (https://example.com) >>"},
        size_override=9,
    )
    base_path.write_bytes(base_bytes)
    rev_path.write_bytes(rev_bytes)

    # revisions --json
    assert main(["revisions", str(rev_path), "--json"]) == 0
    rev_out = json.loads(capsys.readouterr().out)
    assert len(rev_out) == 2

    # redactions --fail-on-leak
    assert main(["redactions", str(rev_path), "--fail-on-leak"]) == 2
    assert "SSN 123-45" in capsys.readouterr().out

    # diff
    assert main(["diff", str(base_path), str(rev_path), "--format", "json"]) == 0
    diff_out = json.loads(capsys.readouterr().out)
    assert "https://example.com" in diff_out["added_uris"]

    # extract (verifies path traversal sanitization!)
    assert main(["extract", str(rev_path), "--out-dir", str(out_dir), "--attachments", "--revisions"]) == 0
    manifest = json.loads(capsys.readouterr().out)
    att_file = Path(manifest["attachments"][0])
    assert att_file.parent == out_dir / "attachments"
    assert att_file.read_bytes() == b"hello attachment"
    assert len(manifest["revisions"]) == 2
