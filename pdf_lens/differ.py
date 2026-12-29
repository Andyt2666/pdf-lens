"""Cross-PDF structural, revision, security, and text forensic differ."""

from __future__ import annotations

import difflib
import hashlib
from typing import Any

from .analyzers import audit_pdf
from .models import (
    AuditReport,
    DiffReport,
    IndirectRef,
    PdfDocument,
    PdfName,
    PdfStream,
)


def _canonical_fingerprint(val: Any) -> str:
    """Stable hashable fingerprint of a parsed PDF object value."""
    if isinstance(val, PdfStream):
        payload = val.decoded_data if val.decoded_data is not None else val.raw_data
        h = hashlib.sha256(payload).hexdigest()
        return f"Stream({ _canonical_fingerprint(val.dictionary) }, sha256={h})"
    if isinstance(val, dict):
        items = sorted((str(k), _canonical_fingerprint(v)) for k, v in val.items())
        return "Dict(" + ",".join(f"{k}:{v}" for k, v in items) + ")"
    if isinstance(val, list):
        return "List([" + ",".join(_canonical_fingerprint(x) for x in val) + "])"
    if isinstance(val, IndirectRef):
        return f"Ref({val.obj_num},{val.gen_num})"
    if isinstance(val, PdfName):
        return f"Name({val.value})"
    if isinstance(val, bytes):
        return "Bytes(" + hashlib.sha256(val).hexdigest() + ")"
    return repr(val)


def diff_pdfs(
    baseline_doc: PdfDocument,
    target_doc: PdfDocument,
    baseline_report: AuditReport | None = None,
    target_report: AuditReport | None = None,
) -> DiffReport:
    """Compare two PDFs across object graph, metadata, URIs, attachments, findings, and text."""
    b_rep = baseline_report or audit_pdf(baseline_doc)
    t_rep = target_report or audit_pdf(target_doc)

    b_keys = set(baseline_doc.objects.keys())
    t_keys = set(target_doc.objects.keys())

    added_objs = sorted(t_keys - b_keys)
    removed_objs = sorted(b_keys - t_keys)
    modified_objs: list[tuple[int, int]] = []
    for k in sorted(b_keys & t_keys):
        if _canonical_fingerprint(baseline_doc.objects[k].value) != _canonical_fingerprint(
            target_doc.objects[k].value
        ):
            modified_objs.append(k)

    # Metadata diff (combining Info + XMP)
    b_meta = {**{f"Info.{k}": v for k, v in b_rep.metadata_info.items()}, **{f"XMP.{k}": v for k, v in b_rep.metadata_xmp.items()}}
    t_meta = {**{f"Info.{k}": v for k, v in t_rep.metadata_info.items()}, **{f"XMP.{k}": v for k, v in t_rep.metadata_xmp.items()}}
    meta_changes: dict[str, tuple[str | None, str | None]] = {}
    for mk in sorted(set(b_meta.keys()) | set(t_meta.keys())):
        bv = b_meta.get(mk)
        tv = t_meta.get(mk)
        if bv != tv:
            meta_changes[mk] = (bv, tv)

    b_uris = {u.url for u in b_rep.uris}
    t_uris = {u.url for u in t_rep.uris}

    b_atts = {f"{a.filename}:{a.sha256[:12]}" for a in b_rep.embedded_artifacts}
    t_atts = {f"{a.filename}:{a.sha256[:12]}" for a in t_rep.embedded_artifacts}

    def finding_sig(f: Any) -> tuple[str, str, int | None]:
        return (f.rule_id, f.evidence or f.message, f.page_num)

    b_fmap = {finding_sig(f): f for f in b_rep.findings}
    t_fmap = {finding_sig(f): f for f in t_rep.findings}
    added_findings = [t_fmap[k] for k in t_fmap if k not in b_fmap]
    resolved_findings = [b_fmap[k] for k in b_fmap if k not in t_fmap]

    page_text_changes: dict[int, dict[str, Any]] = {}
    all_pages = sorted(set(b_rep.extracted_text.keys()) | set(t_rep.extracted_text.keys()))
    for pnum in all_pages:
        bt = b_rep.extracted_text.get(pnum, "")
        tt = t_rep.extracted_text.get(pnum, "")
        if bt != tt:
            ratio = round(difflib.SequenceMatcher(None, bt, tt).ratio(), 3)
            page_text_changes[pnum] = {
                "similarity": ratio,
                "baseline_chars": len(bt),
                "target_chars": len(tt),
                "baseline_preview": bt[:160],
                "target_preview": tt[:160],
            }

    return DiffReport(
        baseline_path=baseline_doc.file_path,
        target_path=target_doc.file_path,
        baseline_sha256=baseline_doc.sha256,
        target_sha256=target_doc.sha256,
        baseline_revisions=len(baseline_doc.revisions),
        target_revisions=len(target_doc.revisions),
        added_objects=added_objs,
        removed_objects=removed_objs,
        modified_objects=modified_objs,
        metadata_changes=meta_changes,
        added_uris=sorted(t_uris - b_uris),
        removed_uris=sorted(b_uris - t_uris),
        added_attachments=sorted(t_atts - b_atts),
        removed_attachments=sorted(b_atts - t_atts),
        added_findings=added_findings,
        resolved_findings=resolved_findings,
        page_text_changes=page_text_changes,
    )
