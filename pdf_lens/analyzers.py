"""Forensic security, privacy, signature, redaction, and structural analyzers for PDFs."""

from __future__ import annotations

import hashlib
import ipaddress
import re
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Any

from .content import _get_hidden_ocgs, analyze_page_content
from .models import (
    AuditReport,
    EmbeddedArtifact,
    Finding,
    IndirectRef,
    PdfDocument,
    PdfName,
    PdfStream,
    Severity,
    SignatureInfo,
    UriRecord,
)
from .parser import decode_pdf_text

SUSPICIOUS_JS_RE = re.compile(
    r"(eval\s*\(|unescape\s*\(|fromCharCode|util\.printf|app\.launchURL|"
    r"Collab\.|exportDataObject|submitForm|getAnnots|media\.newPlayer|"
    r"spell\.customDictionaryOpen|ActiveXObject|WScript\.Shell)",
    re.IGNORECASE,
)

LOCAL_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\(?:Users|Documents and Settings|Temp|home|var|opt)[^\r\n\"'<>]{2,80}|"
    r"/(?:Users|home|var/folders|tmp)/[A-Za-z0-9._-]+(?:/[^\r\n\"'<>]{1,80})?)",
    re.IGNORECASE,
)

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js",
    ".jse", ".wsf", ".hta", ".scr", ".msi", ".jar", ".sh", ".app",
}


def _resolve(doc: PdfDocument, val: Any) -> Any:
    if isinstance(val, IndirectRef):
        obj = doc.objects.get(val.key)
        return obj.value if obj is not None else None
    return val


def _name_val(val: Any) -> str | None:
    if isinstance(val, PdfName):
        return val.value
    return None


def _sniff_magic(data: bytes) -> str:
    if not data:
        return "empty"
    if data.startswith(b"MZ"):
        return "PE/COFF Executable (MZ)"
    if data.startswith(b"\x7fELF"):
        return "ELF Binary"
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "Mach-O Binary"
    if data.startswith(b"PK\x03\x04"):
        return "ZIP / Office / JAR Archive"
    if data.startswith(b"%PDF-"):
        return "Nested PDF Document"
    head_lower = data[:512].lstrip().lower()
    if head_lower.startswith(b"<!doctype html") or head_lower.startswith(b"<html") or b"<script" in head_lower:
        return "HTML / Script"
    if b"powershell" in head_lower or b"@echo off" in head_lower:
        return "Shell / PowerShell Script"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG Image"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG Image"
    if all(32 <= b <= 126 or b in (9, 10, 13) for b in data[:256]):
        return "Plain Text"
    return "Binary Data"


def _classify_uri(url: str) -> list[str]:
    flags: list[str] = []
    lower = url.strip().lower()
    if url.startswith("\\\\") or lower.startswith("smb://") or lower.startswith("file://"):
        flags.append("ntlm_or_local_file_scheme")
    if lower.startswith(("javascript:", "vbscript:", "data:")):
        flags.append("executable_uri_scheme")

    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    if host:
        if "xn--" in host.lower():
            flags.append("punycode_idn_domain")
        try:
            ipaddress.ip_address(host)
            flags.append("ip_literal_host")
        except ValueError:
            pass
    return flags


def _extract_xmp_metadata(doc: PdfDocument) -> dict[str, str]:
    xmp: dict[str, str] = {}
    if doc.root_ref is None:
        return xmp
    root_obj = doc.objects.get(doc.root_ref.key)
    if root_obj is None or not isinstance(root_obj.value, dict):
        return xmp
    meta_obj = _resolve(doc, root_obj.value.get("Metadata"))
    if not isinstance(meta_obj, PdfStream):
        return xmp
    raw_xml = meta_obj.decoded_data if meta_obj.decoded_data is not None else meta_obj.raw_data
    try:
        text = raw_xml.decode("utf-8", errors="replace").strip()
        start = text.find("<x:xmpmeta")
        if start == -1:
            start = text.find("<rdf:RDF")
        if start != -1:
            text = text[start:]
        end_tag = "</x:xmpmeta>"
        end_idx = text.find(end_tag)
        if end_idx != -1:
            text = text[: end_idx + len(end_tag)]
        root_el = ET.fromstring(text)
    except ET.ParseError:
        return xmp

    interesting_tags = {
        "CreatorTool": "CreatorTool",
        "Producer": "Producer",
        "CreateDate": "CreateDate",
        "ModifyDate": "ModifyDate",
        "MetadataDate": "MetadataDate",
        "creator": "Author",
        "title": "Title",
        "description": "Subject",
        "Keywords": "Keywords",
    }
    for elem in root_el.iter():
        local_name = elem.tag.split("}")[-1]
        if local_name in interesting_tags:
            val = "".join(elem.itertext()).strip()
            if val:
                xmp[interesting_tags[local_name]] = val
        for attr_k, attr_v in elem.attrib.items():
            attr_local = attr_k.split("}")[-1]
            if attr_local in interesting_tags and attr_v.strip():
                xmp[interesting_tags[attr_local]] = attr_v.strip()
    return xmp


def _map_objects_to_pages(doc: PdfDocument) -> dict[tuple[int, int], int]:
    """Build a best-effort mapping from indirect object key -> 1-based page number."""
    mapping: dict[tuple[int, int], int] = {}
    for idx, pref in enumerate(doc.page_refs, start=1):
        mapping[pref.key] = idx
        page_obj = doc.objects.get(pref.key)
        if page_obj is None or not isinstance(page_obj.value, dict):
            continue
        annots = _resolve(doc, page_obj.value.get("Annots"))
        if isinstance(annots, list):
            for a in annots:
                if isinstance(a, IndirectRef):
                    mapping[a.key] = idx
    return mapping


def _collect_uris_and_actions(
    doc: PdfDocument,
    obj_to_page: dict[tuple[int, int], int],
    findings: list[Finding],
    uris: list[UriRecord],
) -> None:
    seen_js: set[tuple[int, int] | str] = set()
    seen_uris: set[tuple[str, tuple[int, int] | None]] = set()

    def scan_node(node: Any, owner_key: tuple[int, int] | None, path: str) -> None:
        if isinstance(node, PdfStream):
            scan_node(node.dictionary, owner_key, path)
            return
        if isinstance(node, list):
            for item in node:
                scan_node(item, owner_key, path)
            return
        if not isinstance(node, dict):
            return

        page_num = obj_to_page.get(owner_key) if owner_key else None

        # 1. /OpenAction & /AA automatic triggers
        if "OpenAction" in node and node["OpenAction"] is not None:
            findings.append(
                Finding(
                    rule_id="PDF-ACT-003",
                    title="Automatic Document OpenAction Trigger",
                    severity=Severity.HIGH,
                    category="active-content",
                    message="Document catalog defines /OpenAction executed automatically on open",
                    obj_ref=owner_key,
                    evidence=f"{path}/OpenAction",
                    cwe="CWE-284",
                    remediation="Remove /OpenAction or inspect its target action before trusting the PDF.",
                )
            )
        if "AA" in node and isinstance(_resolve(doc, node["AA"]), dict):
            aa_keys = list(_resolve(doc, node["AA"]).keys())
            findings.append(
                Finding(
                    rule_id="PDF-ACT-003",
                    title="Additional Actions (/AA) Trigger",
                    severity=Severity.HIGH,
                    category="active-content",
                    message=f"Object defines automatic /AA trigger(s): {', '.join(aa_keys)}",
                    obj_ref=owner_key,
                    page_num=page_num,
                    evidence=f"{path}/AA ({', '.join(aa_keys)})",
                    cwe="CWE-284",
                    remediation="Audit or strip /AA event triggers from catalog, pages, and fields.",
                )
            )

        # 2. Action types (/S)
        s_name = _name_val(node.get("S"))
        if s_name == "Launch":
            target_f = node.get("F") or node.get("Win") or node.get("Unix") or node.get("Mac")
            findings.append(
                Finding(
                    rule_id="PDF-ACT-001",
                    title="External Application /Launch Action",
                    severity=Severity.CRITICAL,
                    category="active-content",
                    message="PDF contains a /Launch action capable of executing external OS commands",
                    obj_ref=owner_key,
                    page_num=page_num,
                    evidence=decode_pdf_text(target_f)[:160],
                    cwe="CWE-78",
                    remediation="Treat as malicious/unsafe; block or strip /Launch actions.",
                )
            )
        elif s_name in ("SubmitForm", "ImportData", "GoToR", "GoToE"):
            target_f = decode_pdf_text(node.get("F"))
            if isinstance(node.get("F"), dict):
                target_f = decode_pdf_text(node["F"].get("UF") or node["F"].get("F"))
            sev = Severity.HIGH if s_name in ("SubmitForm", "ImportData") else Severity.MEDIUM
            findings.append(
                Finding(
                    rule_id="PDF-ACT-004",
                    title=f"External / Remote Action (/{s_name})",
                    severity=sev,
                    category="active-content",
                    message=f"Action /{s_name} interacts with external resources or form endpoints",
                    obj_ref=owner_key,
                    page_num=page_num,
                    evidence=target_f[:160],
                    cwe="CWE-200",
                    remediation="Verify external target URLs/files and ensure no unintended data exfiltration.",
                )
            )
            if target_f:
                flags = _classify_uri(target_f)
                key = (target_f, owner_key)
                if key not in seen_uris:
                    seen_uris.add(key)
                    uris.append(UriRecord(url=target_f, source_obj=owner_key, page_num=page_num, risk_flags=flags))

        # 3. JavaScript (/JS or /JavaScript)
        if s_name == "JavaScript" or "JS" in node or "JavaScript" in node:
            js_raw = node.get("JS") if "JS" in node else node.get("JavaScript")
            js_resolved = _resolve(doc, js_raw)
            js_text = ""
            if isinstance(js_resolved, PdfStream):
                payload = js_resolved.decoded_data if js_resolved.decoded_data is not None else js_resolved.raw_data
                js_text = decode_pdf_text(payload)
            elif isinstance(js_resolved, (bytes, str)):
                js_text = decode_pdf_text(js_resolved)

            dedup_id: tuple[int, int] | str = owner_key if owner_key else js_text[:64]
            if (js_text or s_name == "JavaScript") and dedup_id not in seen_js:
                seen_js.add(dedup_id)
                suspicious_hits = SUSPICIOUS_JS_RE.findall(js_text)
                sev = Severity.CRITICAL if suspicious_hits else Severity.HIGH
                findings.append(
                    Finding(
                        rule_id="PDF-ACT-002",
                        title="Embedded JavaScript Payload",
                        severity=sev,
                        category="active-content",
                        message=(
                            f"Embedded PDF JavaScript detected"
                            + (f" with suspicious API/obfuscation ({', '.join(sorted(set(suspicious_hits)))})" if suspicious_hits else "")
                        ),
                        obj_ref=owner_key,
                        page_num=page_num,
                        evidence=js_text.strip()[:200],
                        cwe="CWE-94",
                        remediation="Sanitize PDFs by stripping /JS and /JavaScript name trees.",
                    )
                )

        # 4. /XFA and /RichMedia / /Sound / /Movie
        if "XFA" in node:
            findings.append(
                Finding(
                    rule_id="PDF-ACT-005",
                    title="XFA Dynamic XML Forms Surface",
                    severity=Severity.HIGH,
                    category="active-content",
                    message="AcroForm uses XFA (XML Forms Architecture), a legacy high-risk parser surface",
                    obj_ref=owner_key,
                    evidence=f"{path}/XFA",
                    cwe="CWE-94",
                    remediation="Flatten or convert XFA forms to static PDF pages.",
                )
            )
        subtype = _name_val(node.get("Subtype"))
        if subtype in ("RichMedia", "Sound", "Movie", "3D"):
            findings.append(
                Finding(
                    rule_id="PDF-ACT-005",
                    title=f"Active Multimedia Annotation (/{subtype})",
                    severity=Severity.MEDIUM,
                    category="active-content",
                    message=f"Document embeds /{subtype} annotation content",
                    obj_ref=owner_key,
                    page_num=page_num,
                    evidence=f"{path}/Subtype /{subtype}",
                    cwe="CWE-94",
                )
            )

        # 5. /URI extraction
        if "URI" in node and isinstance(node["URI"], (bytes, str)):
            url = decode_pdf_text(node["URI"]).strip()
            if url:
                flags = _classify_uri(url)
                key = (url, owner_key)
                if key not in seen_uris:
                    seen_uris.add(key)
                    uris.append(UriRecord(url=url, source_obj=owner_key, page_num=page_num, risk_flags=flags))
                if "ntlm_or_local_file_scheme" in flags:
                    findings.append(
                        Finding(
                            rule_id="PDF-URI-001",
                            title="UNC / SMB / File URI (Potential NTLM Leak)",
                            severity=Severity.CRITICAL,
                            category="network-exfiltration",
                            message=f"URI uses dangerous local/network file scheme: {url}",
                            obj_ref=owner_key,
                            page_num=page_num,
                            evidence=url,
                            cwe="CWE-200",
                            remediation="Remove UNC/SMB/file:// URIs to prevent NTLM credential leakage.",
                        )
                    )
                elif "executable_uri_scheme" in flags:
                    findings.append(
                        Finding(
                            rule_id="PDF-URI-002",
                            title="Scriptable URI Scheme",
                            severity=Severity.HIGH,
                            category="network-exfiltration",
                            message=f"URI uses script/data scheme: {url[:120]}",
                            obj_ref=owner_key,
                            page_num=page_num,
                            evidence=url[:160],
                            cwe="CWE-79",
                        )
                    )
                elif flags:
                    findings.append(
                        Finding(
                            rule_id="PDF-URI-003",
                            title="Suspicious External URI Target",
                            severity=Severity.MEDIUM,
                            category="network-exfiltration",
                            message=f"URI exhibits suspicious host indicators ({', '.join(flags)}): {url}",
                            obj_ref=owner_key,
                            page_num=page_num,
                            evidence=url,
                        )
                    )

        for k, v in node.items():
            scan_node(v, owner_key, f"{path}/{k}")

    for key, obj in sorted(doc.objects.items()):
        scan_node(obj.value, key, f"obj({key[0]} {key[1]})")


def _collect_embedded_files(doc: PdfDocument, findings: list[Finding]) -> list[EmbeddedArtifact]:
    artifacts: list[EmbeddedArtifact] = []
    seen_streams: set[tuple[int, int]] = set()

    for key, obj in sorted(doc.objects.items()):
        if not isinstance(obj.value, dict):
            continue
        d = obj.value
        ef = _resolve(doc, d.get("EF"))
        is_filespec = _name_val(d.get("Type")) == "Filespec" or isinstance(ef, dict)
        if not is_filespec or not isinstance(ef, dict):
            continue

        filename = decode_pdf_text(d.get("UF") or d.get("F") or b"embedded.bin")
        f_ref = ef.get("UF") or ef.get("F")
        stream_key = f_ref.key if isinstance(f_ref, IndirectRef) else key
        if stream_key in seen_streams:
            continue
        stream_obj = _resolve(doc, f_ref)
        if not isinstance(stream_obj, PdfStream):
            continue
        seen_streams.add(stream_key)

        payload = stream_obj.decoded_data if stream_obj.decoded_data is not None else stream_obj.raw_data
        magic = _sniff_magic(payload)
        subtype = _name_val(stream_obj.dictionary.get("Subtype"))
        reasons: list[str] = []

        lower_name = filename.lower()
        if any(lower_name.endswith(ext) for ext in EXECUTABLE_EXTENSIONS):
            reasons.append(f"executable_extension:{filename}")
        if magic in ("PE/COFF Executable (MZ)", "ELF Binary", "Mach-O Binary", "Shell / PowerShell Script", "HTML / Script"):
            reasons.append(f"dangerous_magic:{magic}")
        if lower_name.endswith(".pdf") and magic != "Nested PDF Document":
            reasons.append(f"extension_magic_mismatch:{magic}")

        artifact = EmbeddedArtifact(
            filename=filename,
            obj_ref=stream_key,
            size_bytes=len(payload),
            sha256=hashlib.sha256(payload).hexdigest(),
            magic_type=magic,
            declared_subtype=subtype,
            suspicious_reasons=reasons,
            data=payload,
        )
        artifacts.append(artifact)

        if reasons:
            findings.append(
                Finding(
                    rule_id="PDF-EMB-001",
                    title="High-Risk Embedded File Attachment",
                    severity=Severity.CRITICAL,
                    category="embedded-payload",
                    message=f"Embedded file '{filename}' ({magic}) flagged: {', '.join(reasons)}",
                    obj_ref=stream_key,
                    evidence=f"{filename} sha256={artifact.sha256[:16]}...",
                    cwe="CWE-434",
                    remediation="Extract and quarantine embedded executables/scripts; never open untrusted attachments.",
                )
            )
        else:
            findings.append(
                Finding(
                    rule_id="PDF-EMB-002",
                    title="Embedded File Attachment",
                    severity=Severity.INFO,
                    category="embedded-payload",
                    message=f"Document contains embedded attachment '{filename}' ({magic}, {len(payload)} bytes)",
                    obj_ref=stream_key,
                    evidence=f"{filename} sha256={artifact.sha256[:16]}...",
                )
            )
    return artifacts


def _audit_signatures(doc: PdfDocument, findings: list[Finding]) -> list[SignatureInfo]:
    sigs: list[SignatureInfo] = []
    for key, obj in sorted(doc.objects.items()):
        if not isinstance(obj.value, dict):
            continue
        d = obj.value
        if _name_val(d.get("Type")) != "Sig" and "ByteRange" not in d:
            continue
        br_raw = d.get("ByteRange")
        byte_range = [int(x) for x in br_raw] if isinstance(br_raw, list) and all(isinstance(x, int) for x in br_raw) else None
        filter_name = _name_val(d.get("Filter"))
        subfilter = _name_val(d.get("SubFilter"))

        covers_full = False
        trailing = 0
        post_revs: list[int] = []
        modified_after: list[tuple[int, int]] = []

        if byte_range and len(byte_range) == 4:
            off1, len1, off2, len2 = byte_range
            signed_end = off2 + len2
            trailing = max(0, doc.file_size - signed_end)
            covers_full = (off1 == 0) and (signed_end == doc.file_size)

            if off1 != 0 or off2 < off1 + len1:
                findings.append(
                    Finding(
                        rule_id="PDF-SIG-002",
                        title="Malformed Signature ByteRange",
                        severity=Severity.HIGH,
                        category="signature-integrity",
                        message=f"Signature /ByteRange {byte_range} has non-zero start or overlapping ranges",
                        obj_ref=key,
                        evidence=f"ByteRange={byte_range}",
                        cwe="CWE-345",
                    )
                )

            if signed_end < doc.file_size:
                for rev in doc.revisions:
                    if rev.byte_end > signed_end:
                        post_revs.append(rev.index)
                        modified_after.extend(rev.added_objects)
                        modified_after.extend(rev.modified_objects)
                findings.append(
                    Finding(
                        rule_id="PDF-SIG-001",
                        title="Post-Signature Incremental Update (Shadow Attack Risk)",
                        severity=Severity.CRITICAL,
                        category="signature-integrity",
                        message=(
                            f"Signature ByteRange ends at byte {signed_end}, leaving {trailing} trailing byte(s) "
                            f"across revision(s) {post_revs or ['trailing']}"
                        ),
                        obj_ref=key,
                        revision=post_revs[0] if post_revs else None,
                        evidence=f"ByteRange={byte_range}, file_size={doc.file_size}, modified={modified_after[:8]}",
                        cwe="CWE-345",
                        remediation="Reject or inspect all objects modified after the signed ByteRange before trusting document content.",
                    )
                )

        sigs.append(
            SignatureInfo(
                obj_ref=key,
                filter_name=filter_name,
                subfilter=subfilter,
                byte_range=byte_range,
                covers_full_file=covers_full,
                trailing_bytes_after_sig=trailing,
                post_sig_revisions=post_revs,
                modified_after_sig=modified_after,
            )
        )
    return sigs


def _audit_metadata(doc: PdfDocument, findings: list[Finding]) -> tuple[dict[str, str], dict[str, str], list[str]]:
    info_dict: dict[str, str] = {}
    if doc.info_ref is not None:
        info_obj = doc.objects.get(doc.info_ref.key)
        if info_obj is not None and isinstance(info_obj.value, dict):
            for k, v in info_obj.value.items():
                if isinstance(v, (bytes, str, PdfName)):
                    info_dict[k] = decode_pdf_text(v)

    xmp_dict = _extract_xmp_metadata(doc)
    discrepancies: list[str] = []

    compare_keys = [
        ("Author", "Author"),
        ("Creator", "CreatorTool"),
        ("Producer", "Producer"),
        ("Title", "Title"),
    ]
    for info_k, xmp_k in compare_keys:
        iv = info_dict.get(info_k, "").strip()
        xv = xmp_dict.get(xmp_k, "").strip()
        if xv and not iv:
            discrepancies.append(f"XMP retains {xmp_k}='{xv}' while /Info/{info_k} is absent/scrubbed")
        elif iv and xv and iv != xv:
            discrepancies.append(f"/Info/{info_k} ('{iv}') differs from XMP {xmp_k} ('{xv}')")

    if discrepancies:
        findings.append(
            Finding(
                rule_id="PDF-PRIV-001",
                title="Metadata /Info vs XMP Discrepancy",
                severity=Severity.MEDIUM,
                category="privacy-metadata",
                message=f"Found {len(discrepancies)} mismatch(es) between classic /Info dictionary and XMP metadata stream",
                evidence="; ".join(discrepancies[:3]),
                cwe="CWE-200",
                remediation="Scrub both /Info and /Metadata XMP streams consistently when sanitizing documents.",
            )
        )

    # Check for leaked local paths / usernames
    for source_label, md in (("Info", info_dict), ("XMP", xmp_dict)):
        for k, v in md.items():
            m = LOCAL_PATH_RE.search(v)
            if m:
                findings.append(
                    Finding(
                        rule_id="PDF-PRIV-002",
                        title="Local Filesystem Path / Username Leak in Metadata",
                        severity=Severity.LOW,
                        category="privacy-metadata",
                        message=f"{source_label} field '{k}' leaks local path: {m.group(0)}",
                        evidence=f"{k}={v[:120]}",
                        cwe="CWE-200",
                    )
                )

    return info_dict, xmp_dict, discrepancies


def _audit_structure_and_crypto(doc: PdfDocument, findings: list[Finding]) -> None:
    if doc.header_offset > 0:
        findings.append(
            Finding(
                rule_id="PDF-STRUCT-001",
                title="Leading Bytes Before %PDF- Header (Polyglot Risk)",
                severity=Severity.HIGH,
                category="structural-forensics",
                message=f"Found {doc.header_offset} byte(s) before %PDF- header; file may be a polyglot or wrapper",
                evidence=repr(doc.leading_bytes[:48]),
                cwe="CWE-436",
            )
        )

    if doc.trailing_bytes:
        findings.append(
            Finding(
                rule_id="PDF-STRUCT-002",
                title="Trailing Data After Final %%EOF",
                severity=Severity.LOW,
                category="structural-forensics",
                message=f"Found {len(doc.trailing_bytes)} non-whitespace byte(s) after final %%EOF",
                evidence=repr(doc.trailing_bytes[:48]),
            )
        )

    for warn in doc.parse_warnings:
        if "leading byte" in warn or "trailing byte" in warn:
            continue
        findings.append(
            Finding(
                rule_id="PDF-STRUCT-005",
                title="PDF Structural Anomaly",
                severity=Severity.HIGH if "Cycle" in warn else Severity.MEDIUM,
                category="structural-forensics",
                message=warn,
            )
        )

    for key, obj in sorted(doc.objects.items()):
        if isinstance(obj.value, PdfStream):
            if obj.value.length_mismatch:
                findings.append(
                    Finding(
                        rule_id="PDF-STRUCT-003",
                        title="Stream /Length Mismatch",
                        severity=Severity.MEDIUM,
                        category="structural-forensics",
                        message=(
                            f"Stream declared /Length={obj.value.declared_length} "
                            f"but actual payload length is {obj.value.actual_length}"
                        ),
                        obj_ref=key,
                    )
                )
            if obj.value.decode_error:
                findings.append(
                    Finding(
                        rule_id="PDF-STRUCT-003",
                        title="Stream Decompression Error",
                        severity=Severity.MEDIUM,
                        category="structural-forensics",
                        message=f"Failed to decode stream: {obj.value.decode_error}",
                        obj_ref=key,
                    )
                )

    if len(doc.revisions) > 1:
        total_mod = sum(len(r.modified_objects) for r in doc.revisions[1:])
        total_add = sum(len(r.added_objects) for r in doc.revisions[1:])
        findings.append(
            Finding(
                rule_id="PDF-STRUCT-004",
                title="Incremental Updates Present",
                severity=Severity.INFO,
                category="revision-history",
                message=(
                    f"PDF has {len(doc.revisions)} revisions "
                    f"({total_add} added, {total_mod} overwritten object(s) after Rev 0)"
                ),
            )
        )

    if doc.encrypt_ref is not None and doc.encrypt_ref.key in doc.objects:
        enc_dict = doc.objects[doc.encrypt_ref.key].value
        if isinstance(enc_dict, dict):
            v_alg = enc_dict.get("V")
            r_rev = enc_dict.get("R")
            if isinstance(v_alg, int) and v_alg <= 2:
                findings.append(
                    Finding(
                        rule_id="PDF-CRYPTO-001",
                        title="Weak PDF Encryption Algorithm (RC4)",
                        severity=Severity.HIGH,
                        category="cryptography",
                        message=f"PDF uses legacy RC4 encryption (/V={v_alg}, /R={r_rev})",
                        obj_ref=doc.encrypt_ref.key,
                        cwe="CWE-327",
                        remediation="Re-encrypt with AES-256 (/V=5, /R=6) or remove weak DRM flags.",
                    )
                )
            else:
                findings.append(
                    Finding(
                        rule_id="PDF-CRYPTO-002",
                        title="Encrypted PDF Document",
                        severity=Severity.INFO,
                        category="cryptography",
                        message=f"Document is encrypted (/V={v_alg}, /R={r_rev}); stream inspection may be partial",
                        obj_ref=doc.encrypt_ref.key,
                    )
                )


def _compute_risk_score(findings: list[Finding]) -> tuple[int, str]:
    raw = sum(f.severity.weight for f in findings)
    score = min(100, raw)
    if score >= 75:
        grade = "F"
    elif score >= 50:
        grade = "D"
    elif score >= 25:
        grade = "C"
    elif score >= 10:
        grade = "B"
    else:
        grade = "A"
    return score, grade


def audit_pdf(doc: PdfDocument) -> AuditReport:
    """Run all forensic, security, privacy, and redaction-leak analyzers on a PdfDocument."""
    findings: list[Finding] = []
    uris: list[UriRecord] = []

    _audit_structure_and_crypto(doc, findings)
    signatures = _audit_signatures(doc, findings)

    obj_to_page = _map_objects_to_pages(doc)
    _collect_uris_and_actions(doc, obj_to_page, findings, uris)
    embedded_artifacts = _collect_embedded_files(doc, findings)
    info_dict, xmp_dict, discrepancies = _audit_metadata(doc, findings)

    hidden_ocgs = _get_hidden_ocgs(doc)
    all_leaks = []
    extracted_text: dict[int, str] = {}
    for page_idx, pref in enumerate(doc.page_refs, start=1):
        _, _, page_leaks, page_text = analyze_page_content(
            doc, page_idx, pref, hidden_ocg_names=hidden_ocgs
        )
        extracted_text[page_idx] = page_text
        for leak in page_leaks:
            all_leaks.append(leak)
            is_overlay = leak.reason in ("overlaid_opaque_rect", "overlaid_image")
            findings.append(
                Finding(
                    rule_id="PDF-RED-001" if is_overlay else "PDF-RED-002",
                    title="Failed Redaction (Under-Overlay Text Leak)" if is_overlay else f"Hidden Text Anomaly ({leak.reason})",
                    severity=Severity.HIGH if is_overlay else Severity.MEDIUM,
                    category="redaction-leak",
                    message=leak.details,
                    page_num=page_idx,
                    obj_ref=pref.key,
                    evidence=leak.leaked_text[:120],
                    cwe="CWE-213",
                    remediation="Use true redaction (removing underlying text/glyph operators), not visual overlay boxes.",
                )
            )

    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.page_num or 0))
    risk_score, grade = _compute_risk_score(findings)

    return AuditReport(
        file_path=doc.file_path,
        file_size=doc.file_size,
        sha256=doc.sha256,
        pdf_version=doc.header_version,
        revision_count=len(doc.revisions),
        object_count=len(doc.objects),
        page_count=len(doc.page_refs),
        is_encrypted=doc.is_encrypted,
        risk_score=risk_score,
        grade=grade,
        findings=findings,
        revisions=doc.revisions,
        redaction_leaks=all_leaks,
        uris=uris,
        embedded_artifacts=embedded_artifacts,
        signatures=signatures,
        metadata_info=info_dict,
        metadata_xmp=xmp_dict,
        metadata_discrepancies=discrepancies,
        extracted_text=extracted_text,
        parse_warnings=doc.parse_warnings,
    )
