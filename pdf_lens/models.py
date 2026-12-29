"""Core data structures for pdf-lens binary parsing, forensics, and reporting."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity levels ordered from highest to lowest impact."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }[self]

    @property
    def weight(self) -> int:
        return {
            Severity.CRITICAL: 30,
            Severity.HIGH: 18,
            Severity.MEDIUM: 8,
            Severity.LOW: 3,
            Severity.INFO: 0,
        }[self]

    @property
    def sarif_level(self) -> str:
        return {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "note",
        }[self]


@dataclass(frozen=True)
class PdfName:
    """Represents a PDF Name object (e.g., /Type, /JavaScript)."""

    value: str

    def __str__(self) -> str:
        return f"/{self.value}"


@dataclass(frozen=True)
class IndirectRef:
    """Represents a PDF indirect object reference (N G R)."""

    obj_num: int
    gen_num: int

    def __str__(self) -> str:
        return f"{self.obj_num} {self.gen_num} R"

    @property
    def key(self) -> tuple[int, int]:
        return (self.obj_num, self.gen_num)


@dataclass
class PdfStream:
    """Represents a PDF stream object with raw and optionally decoded bytes."""

    dictionary: dict[str, Any]
    raw_data: bytes
    decoded_data: bytes | None = None
    decode_error: str | None = None
    length_mismatch: bool = False
    declared_length: int | None = None
    actual_length: int = 0


@dataclass
class PdfObject:
    """A parsed indirect PDF object."""

    obj_num: int
    gen_num: int
    value: Any
    offset: int
    revision: int = 0
    compressed_in: int | None = None

    @property
    def key(self) -> tuple[int, int]:
        return (self.obj_num, self.gen_num)


@dataclass
class PdfRevision:
    """Metadata and object deltas for a single incremental PDF revision."""

    index: int
    startxref: int | None
    eof_offset: int
    byte_end: int
    xref_type: str  # "table", "stream", "hybrid", "missing"
    trailer: dict[str, Any] = field(default_factory=dict)
    added_objects: list[tuple[int, int]] = field(default_factory=list)
    modified_objects: list[tuple[int, int]] = field(default_factory=list)
    deleted_objects: list[tuple[int, int]] = field(default_factory=list)
    prev_offset: int | None = None


@dataclass(frozen=True)
class BoundingBox:
    """Axis-aligned 2D bounding box in PDF page user space."""

    x0: float
    y0: float
    x1: float
    y1: float

    @property
    def normalized(self) -> BoundingBox:
        return BoundingBox(
            min(self.x0, self.x1),
            min(self.y0, self.y1),
            max(self.x0, self.x1),
            max(self.y0, self.y1),
        )

    @property
    def width(self) -> float:
        n = self.normalized
        return max(0.0, n.x1 - n.x0)

    @property
    def height(self) -> float:
        n = self.normalized
        return max(0.0, n.y1 - n.y0)

    @property
    def area(self) -> float:
        return self.width * self.height

    def intersection_area(self, other: BoundingBox) -> float:
        a = self.normalized
        b = other.normalized
        ix0 = max(a.x0, b.x0)
        iy0 = max(a.y0, b.y0)
        ix1 = min(a.x1, b.x1)
        iy1 = min(a.y1, b.y1)
        if ix1 <= ix0 or iy1 <= iy0:
            return 0.0
        return (ix1 - ix0) * (iy1 - iy0)

    def coverage_by(self, overlay: BoundingBox) -> float:
        """Fraction of self's area covered by overlay."""
        if self.area <= 1e-6:
            return 0.0
        return min(1.0, self.intersection_area(overlay) / self.area)

    def contains_box(self, inner: BoundingBox, tolerance: float = 2.0) -> bool:
        outer = self.normalized
        child = inner.normalized
        return (
            child.x0 >= outer.x0 - tolerance
            and child.y0 >= outer.y0 - tolerance
            and child.x1 <= outer.x1 + tolerance
            and child.y1 <= outer.y1 + tolerance
        )


@dataclass
class TextRun:
    """Extracted text operator run with geometric and graphics-state metadata."""

    page_num: int
    text: str
    bbox: BoundingBox
    font_name: str
    font_size: float
    fill_rgb: tuple[float, float, float]
    render_mode: int
    op_index: int
    ocg_name: str | None = None


@dataclass
class OpaqueRect:
    """Filled path/rectangle or opaque overlay in a page content stream."""

    page_num: int
    bbox: BoundingBox
    fill_rgb: tuple[float, float, float]
    luminance: float
    op_index: int
    source: str = "rect"


@dataclass
class RedactionLeak:
    """Detected failed redaction, hidden text, or off-page text leak."""

    page_num: int
    reason: str
    leaked_text: str
    text_bbox: BoundingBox
    overlay_bbox: BoundingBox | None
    overlap_ratio: float
    details: str


@dataclass
class UriRecord:
    """Extracted URI / remote target and associated risk signals."""

    url: str
    source_obj: tuple[int, int] | None
    page_num: int | None
    risk_flags: list[str] = field(default_factory=list)


@dataclass
class EmbeddedArtifact:
    """Embedded file / attachment metadata and content fingerprint."""

    filename: str
    obj_ref: tuple[int, int]
    size_bytes: int
    sha256: str
    magic_type: str
    declared_subtype: str | None
    suspicious_reasons: list[str] = field(default_factory=list)
    data: bytes = field(default=b"", repr=False)


@dataclass
class SignatureInfo:
    """Digital signature dictionary and ByteRange coverage audit."""

    obj_ref: tuple[int, int]
    filter_name: str | None
    subfilter: str | None
    byte_range: list[int] | None
    covers_full_file: bool
    trailing_bytes_after_sig: int
    post_sig_revisions: list[int] = field(default_factory=list)
    modified_after_sig: list[tuple[int, int]] = field(default_factory=list)


@dataclass
class Finding:
    """A security, privacy, or structural forensic finding."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    message: str
    obj_ref: tuple[int, int] | None = None
    page_num: int | None = None
    revision: int | None = None
    evidence: str = ""
    cwe: str | None = None
    remediation: str = ""


@dataclass
class PdfDocument:
    """Parsed multi-revision representation of a PDF file."""

    file_path: str
    file_size: int
    sha256: str
    header_version: str | None
    header_offset: int
    leading_bytes: bytes
    trailing_bytes: bytes
    eof_offsets: list[int]
    revisions: list[PdfRevision]
    # Latest active objects keyed by (obj_num, gen_num)
    objects: dict[tuple[int, int], PdfObject]
    # All object versions across revisions keyed by (obj_num, gen_num)
    object_history: dict[tuple[int, int], list[PdfObject]]
    root_ref: IndirectRef | None
    info_ref: IndirectRef | None
    encrypt_ref: IndirectRef | None
    page_refs: list[IndirectRef]
    parse_warnings: list[str] = field(default_factory=list)
    is_encrypted: bool = False


@dataclass
class AuditReport:
    """Complete forensic audit report for a single PDF document."""

    file_path: str
    file_size: int
    sha256: str
    pdf_version: str | None
    revision_count: int
    object_count: int
    page_count: int
    is_encrypted: bool
    risk_score: int
    grade: str
    findings: list[Finding] = field(default_factory=list)
    revisions: list[PdfRevision] = field(default_factory=list)
    redaction_leaks: list[RedactionLeak] = field(default_factory=list)
    uris: list[UriRecord] = field(default_factory=list)
    embedded_artifacts: list[EmbeddedArtifact] = field(default_factory=list)
    signatures: list[SignatureInfo] = field(default_factory=list)
    metadata_info: dict[str, str] = field(default_factory=dict)
    metadata_xmp: dict[str, str] = field(default_factory=dict)
    metadata_discrepancies: list[str] = field(default_factory=list)
    extracted_text: dict[int, str] = field(default_factory=dict)
    parse_warnings: list[str] = field(default_factory=list)

    @property
    def max_severity(self) -> Severity:
        if not self.findings:
            return Severity.INFO
        return max(self.findings, key=lambda f: f.severity.rank).severity

    def severity_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts


@dataclass
class DiffReport:
    """Forensic comparison between two PDF documents."""

    baseline_path: str
    target_path: str
    baseline_sha256: str
    target_sha256: str
    baseline_revisions: int
    target_revisions: int
    added_objects: list[tuple[int, int]] = field(default_factory=list)
    removed_objects: list[tuple[int, int]] = field(default_factory=list)
    modified_objects: list[tuple[int, int]] = field(default_factory=list)
    metadata_changes: dict[str, tuple[str | None, str | None]] = field(default_factory=dict)
    added_uris: list[str] = field(default_factory=list)
    removed_uris: list[str] = field(default_factory=list)
    added_attachments: list[str] = field(default_factory=list)
    removed_attachments: list[str] = field(default_factory=list)
    added_findings: list[Finding] = field(default_factory=list)
    resolved_findings: list[Finding] = field(default_factory=list)
    page_text_changes: dict[int, dict[str, Any]] = field(default_factory=dict)
