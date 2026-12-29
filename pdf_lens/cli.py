"""Command-line interface for pdf-lens."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .analyzers import audit_pdf
from .differ import diff_pdfs
from .models import PdfStream, Severity
from .parser import PdfParseError, parse_pdf_file
from .reporters import (
    diff_to_json,
    diff_to_terminal,
    report_to_html,
    report_to_json,
    report_to_sarif,
    report_to_terminal,
)


def _safe_filename(name: str, fallback: str) -> str:
    base = Path(name.replace("\\", "/")).name.strip()
    cleaned = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in base)
    return cleaned or fallback


def _write_or_print(content: str, output: str | None) -> None:
    if output:
        out_path = Path(output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(content, encoding="utf-8")
    else:
        sys.stdout.write(content)
        if not content.endswith("\n"):
            sys.stdout.write("\n")


def _cmd_audit(args: argparse.Namespace) -> int:
    doc = parse_pdf_file(args.pdf)
    report = audit_pdf(doc)

    if args.format == "json":
        rendered = report_to_json(report)
    elif args.format == "sarif":
        rendered = report_to_sarif(report)
    elif args.format == "html":
        rendered = report_to_html(report)
    else:
        use_color = sys.stdout.isatty() and not args.no_color and args.output is None
        rendered = report_to_terminal(report, use_color=use_color)

    _write_or_print(rendered, args.output)

    if args.fail_on:
        threshold = Severity(args.fail_on)
        if any(f.severity.rank >= threshold.rank for f in report.findings):
            return 2
    return 0


def _cmd_revisions(args: argparse.Namespace) -> int:
    doc = parse_pdf_file(args.pdf)
    if args.json:
        payload = [
            {
                "revision": rev.index,
                "xref_type": rev.xref_type,
                "startxref": rev.startxref,
                "eof_offset": rev.eof_offset,
                "byte_end": rev.byte_end,
                "prev_offset": rev.prev_offset,
                "added_objects": rev.added_objects,
                "modified_objects": rev.modified_objects,
                "deleted_objects": rev.deleted_objects,
            }
            for rev in doc.revisions
        ]
        print(json.dumps(payload, indent=2))
        return 0

    print(f"PDF Revisions for {args.pdf} (total={len(doc.revisions)}):")
    for rev in doc.revisions:
        print(
            f"  Rev {rev.index}: xref={rev.xref_type} startxref={rev.startxref} "
            f"byte_end={rev.byte_end} +{len(rev.added_objects)} ~{len(rev.modified_objects)} "
            f"-{len(rev.deleted_objects)}"
        )
        if rev.modified_objects:
            print(f"    overwritten: {rev.modified_objects}")
    return 0


def _cmd_redactions(args: argparse.Namespace) -> int:
    doc = parse_pdf_file(args.pdf)
    report = audit_pdf(doc)
    if args.json:
        payload = [
            {
                "page": lk.page_num,
                "reason": lk.reason,
                "leaked_text": lk.leaked_text,
                "overlap_ratio": lk.overlap_ratio,
                "details": lk.details,
            }
            for lk in report.redaction_leaks
        ]
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 2 if (args.fail_on_leak and report.redaction_leaks) else 0

    if not report.redaction_leaks:
        print(f"No redaction leaks or hidden text detected in {args.pdf}.")
        return 0

    print(f"Detected {len(report.redaction_leaks)} redaction/hidden-text leak(s) in {args.pdf}:")
    for lk in report.redaction_leaks:
        print(
            f"  [Page {lk.page_num}] {lk.reason} (overlap={lk.overlap_ratio*100:.0f}%): "
            f"{lk.leaked_text!r}"
        )
    return 2 if args.fail_on_leak else 0


def _cmd_diff(args: argparse.Namespace) -> int:
    base_doc = parse_pdf_file(args.baseline)
    tgt_doc = parse_pdf_file(args.target)
    diff = diff_pdfs(base_doc, tgt_doc)
    rendered = diff_to_json(diff) if args.format == "json" else diff_to_terminal(diff)
    _write_or_print(rendered, args.output)
    return 0


def _cmd_extract(args: argparse.Namespace) -> int:
    pdf_path = Path(args.pdf)
    raw_bytes = pdf_path.read_bytes()
    doc = parse_pdf_file(pdf_path)
    report = audit_pdf(doc)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, list[str]] = {"attachments": [], "streams": [], "revisions": []}

    extract_all = not (args.attachments or args.streams or args.revisions)

    if args.attachments or extract_all:
        att_dir = out_dir / "attachments"
        for idx, art in enumerate(report.embedded_artifacts):
            att_dir.mkdir(parents=True, exist_ok=True)
            fname = _safe_filename(art.filename, f"attachment_{idx}.bin")
            dest = att_dir / f"{idx}_{fname}"
            dest.write_bytes(art.data)
            manifest["attachments"].append(str(dest))

    if args.streams:
        stm_dir = out_dir / "streams"
        stm_dir.mkdir(parents=True, exist_ok=True)
        for (oid, gen), obj in sorted(doc.objects.items()):
            if isinstance(obj.value, PdfStream):
                payload = obj.value.decoded_data if obj.value.decoded_data is not None else obj.value.raw_data
                dest = stm_dir / f"obj_{oid}_{gen}.bin"
                dest.write_bytes(payload)
                manifest["streams"].append(str(dest))

    if args.revisions:
        rev_dir = out_dir / "revisions"
        rev_dir.mkdir(parents=True, exist_ok=True)
        for rev in doc.revisions:
            dest = rev_dir / f"rev_{rev.index}.pdf"
            dest.write_bytes(raw_bytes[: rev.byte_end])
            manifest["revisions"].append(str(dest))

    print(json.dumps(manifest, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pdf-lens",
        description="Zero-dependency PDF binary forensic dissector, shadow-attack & redaction-leak auditor.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Run full forensic security, redaction, and metadata audit.")
    p_audit.add_argument("pdf", help="Path to PDF file.")
    p_audit.add_argument("-f", "--format", choices=["terminal", "json", "sarif", "html"], default="terminal")
    p_audit.add_argument("-o", "--output", help="Write report output to file instead of stdout.")
    p_audit.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], default=None)
    p_audit.add_argument("--no-color", action="store_true", help="Disable ANSI color codes.")
    p_audit.set_defaults(func=_cmd_audit)

    p_rev = sub.add_parser("revisions", help="Inspect incremental PDF revisions and object deltas.")
    p_rev.add_argument("pdf", help="Path to PDF file.")
    p_rev.add_argument("--json", action="store_true", help="Output JSON.")
    p_rev.set_defaults(func=_cmd_revisions)

    p_red = sub.add_parser("redactions", help="Detect failed redactions and hidden text leaks.")
    p_red.add_argument("pdf", help="Path to PDF file.")
    p_red.add_argument("--json", action="store_true", help="Output JSON.")
    p_red.add_argument("--fail-on-leak", action="store_true", help="Exit 2 if any leak is found.")
    p_red.set_defaults(func=_cmd_redactions)

    p_diff = sub.add_parser("diff", help="Diff two PDFs structurally, forensically, and by page text.")
    p_diff.add_argument("baseline", help="Baseline PDF path.")
    p_diff.add_argument("target", help="Target PDF path.")
    p_diff.add_argument("-f", "--format", choices=["terminal", "json"], default="terminal")
    p_diff.add_argument("-o", "--output", help="Write diff output to file.")
    p_diff.set_defaults(func=_cmd_diff)

    p_ext = sub.add_parser("extract", help="Safely extract embedded attachments, streams, or revisions.")
    p_ext.add_argument("pdf", help="Path to PDF file.")
    p_ext.add_argument("--out-dir", required=True, help="Output directory for extracted artifacts.")
    p_ext.add_argument("--attachments", action="store_true", help="Extract embedded files.")
    p_ext.add_argument("--streams", action="store_true", help="Extract decoded object streams.")
    p_ext.add_argument("--revisions", action="store_true", help="Write per-revision PDF snapshots.")
    p_ext.set_defaults(func=_cmd_extract)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except PdfParseError as exc:
        sys.stderr.write(f"pdf-lens parse error: {exc}\n")
        return 1
    except OSError as exc:
        sys.stderr.write(f"pdf-lens I/O error: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
