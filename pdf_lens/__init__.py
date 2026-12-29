"""pdf-lens: Zero-dependency PDF binary forensic dissector and security auditor."""

__version__ = "0.1.0"

from .analyzers import audit_pdf
from .differ import diff_pdfs
from .models import (
    AuditReport,
    DiffReport,
    EmbeddedArtifact,
    Finding,
    PdfDocument,
    PdfRevision,
    RedactionLeak,
    Severity,
    SignatureInfo,
    UriRecord,
)
from .parser import PdfParseError, parse_pdf_bytes, parse_pdf_file
from .reporters import (
    diff_to_json,
    diff_to_terminal,
    report_to_html,
    report_to_json,
    report_to_sarif,
    report_to_terminal,
)

__all__ = [
    "__version__",
    "AuditReport",
    "DiffReport",
    "EmbeddedArtifact",
    "Finding",
    "PdfDocument",
    "PdfParseError",
    "PdfRevision",
    "RedactionLeak",
    "Severity",
    "SignatureInfo",
    "UriRecord",
    "audit_pdf",
    "diff_pdfs",
    "diff_to_json",
    "diff_to_terminal",
    "parse_pdf_bytes",
    "parse_pdf_file",
    "report_to_html",
    "report_to_json",
    "report_to_sarif",
    "report_to_terminal",
]
