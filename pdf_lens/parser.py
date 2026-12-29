"""Zero-dependency PDF binary tokenizer, object parser, XRef/ObjStm decoder, and revision slicer."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .filters import FilterError, decode_stream_bytes
from .models import (
    IndirectRef,
    PdfDocument,
    PdfName,
    PdfObject,
    PdfRevision,
    PdfStream,
)

WHITESPACE_BYTES = frozenset(b"\x00\t\n\f\r ")
DELIMITER_BYTES = frozenset(b"()<>[]{}/%")
OBJ_HEADER_RE = re.compile(rb"(?:^|[\r\n\x00\t\f ])(\d+)\s+(\d+)\s+obj(?:\s|(?=[</\[(%]))")
STARTXREF_RE = re.compile(rb"startxref\s+(\d+)\s*%%EOF")
EOF_RE = re.compile(rb"%%EOF")
HEADER_RE = re.compile(rb"%PDF-(\d+\.\d+)")


class PdfParseError(Exception):
    """Raised when a file cannot be recognized or parsed as a PDF."""


def decode_pdf_text(value: Any) -> str:
    """Convert PDF literal/hex bytes (UTF-16BE, UTF-8, or PDFDocEncoding) to Python str."""
    if value is None:
        return ""
    if isinstance(value, PdfName):
        return value.value
    if isinstance(value, str):
        return value
    if not isinstance(value, (bytes, bytearray)):
        return str(value)
    raw = bytes(value)
    if raw.startswith(b"\xfe\xff"):
        try:
            return raw[2:].decode("utf-16-be", errors="replace").rstrip("\x00")
        except UnicodeDecodeError:
            pass
    if raw.startswith(b"\xff\xfe"):
        try:
            return raw[2:].decode("utf-16-le", errors="replace").rstrip("\x00")
        except UnicodeDecodeError:
            pass
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace")


class _TokenReader:
    """Low-level byte-oriented PDF lexical and object parser."""

    def __init__(self, data: bytes, pos: int = 0) -> None:
        self.data = data
        self.length = len(data)
        self.pos = pos

    def skip_ws_and_comments(self) -> None:
        data = self.data
        n = self.length
        while self.pos < n:
            b = data[self.pos]
            if b in WHITESPACE_BYTES:
                self.pos += 1
            elif b == 0x25:  # '%'
                while self.pos < n and data[self.pos] not in (0x0A, 0x0D):
                    self.pos += 1
            else:
                break

    def peek_token(self) -> bytes | None:
        saved = self.pos
        tok = self.read_token()
        self.pos = saved
        return tok

    def read_token(self) -> bytes | None:
        self.skip_ws_and_comments()
        if self.pos >= self.length:
            return None
        b = self.data[self.pos]
        if b == 0x3C:  # '<'
            if self.pos + 1 < self.length and self.data[self.pos + 1] == 0x3C:
                self.pos += 2
                return b"<<"
            self.pos += 1
            return b"<"
        if b == 0x3E:  # '>'
            if self.pos + 1 < self.length and self.data[self.pos + 1] == 0x3E:
                self.pos += 2
                return b">>"
            self.pos += 1
            return b">"
        if b in (0x28, 0x29, 0x5B, 0x5D, 0x7B, 0x7D, 0x2F):  # ()[]{}/
            self.pos += 1
            return bytes([b])

        start = self.pos
        while self.pos < self.length:
            cur = self.data[self.pos]
            if cur in WHITESPACE_BYTES or cur in DELIMITER_BYTES:
                break
            self.pos += 1
        return self.data[start : self.pos]

    def _read_literal_string(self) -> bytes:
        # Assumes opening '(' was just consumed
        out = bytearray()
        depth = 1
        data = self.data
        n = self.length
        while self.pos < n and depth > 0:
            b = data[self.pos]
            self.pos += 1
            if b == 0x28:  # '('
                depth += 1
                out.append(b)
            elif b == 0x29:  # ')'
                depth -= 1
                if depth > 0:
                    out.append(b)
            elif b == 0x5C:  # '\\'
                if self.pos >= n:
                    break
                esc = data[self.pos]
                self.pos += 1
                if esc == ord("n"):
                    out.append(0x0A)
                elif esc == ord("r"):
                    out.append(0x0D)
                elif esc == ord("t"):
                    out.append(0x09)
                elif esc == ord("b"):
                    out.append(0x08)
                elif esc == ord("f"):
                    out.append(0x0C)
                elif esc in (0x28, 0x29, 0x5C):
                    out.append(esc)
                elif esc == 0x0D:
                    if self.pos < n and data[self.pos] == 0x0A:
                        self.pos += 1
                elif esc == 0x0A:
                    pass
                elif 0x30 <= esc <= 0x37:  # octal \ddd
                    oct_digits = [esc - 0x30]
                    for _ in range(2):
                        if self.pos < n and 0x30 <= data[self.pos] <= 0x37:
                            oct_digits.append(data[self.pos] - 0x30)
                            self.pos += 1
                        else:
                            break
                    val = 0
                    for d in oct_digits:
                        val = val * 8 + d
                    out.append(val & 0xFF)
                else:
                    out.append(esc)
            elif b == 0x0D:
                # Per PDF spec, unescaped CR or CRLF inside literal string normalizes to LF
                if self.pos < n and data[self.pos] == 0x0A:
                    self.pos += 1
                out.append(0x0A)
            else:
                out.append(b)
        return bytes(out)

    def _read_hex_string(self) -> bytes:
        # Assumes opening '<' was just consumed
        hex_chars = bytearray()
        data = self.data
        n = self.length
        while self.pos < n:
            b = data[self.pos]
            self.pos += 1
            if b == 0x3E:  # '>'
                break
            if b in WHITESPACE_BYTES:
                continue
            if (0x30 <= b <= 0x39) or (0x41 <= b <= 0x46) or (0x61 <= b <= 0x66):
                hex_chars.append(b)
        if len(hex_chars) % 2 == 1:
            hex_chars.append(0x30)
        try:
            return bytes.fromhex(hex_chars.decode("ascii"))
        except ValueError:
            return b""

    def _read_name(self) -> PdfName:
        # Assumes leading '/' was just consumed
        start = self.pos
        data = self.data
        n = self.length
        while self.pos < n:
            b = data[self.pos]
            if b in WHITESPACE_BYTES or b in DELIMITER_BYTES:
                break
            self.pos += 1
        raw = data[start : self.pos]
        if b"#" not in raw:
            return PdfName(raw.decode("latin-1"))
        out = bytearray()
        i = 0
        while i < len(raw):
            if raw[i] == 0x23 and i + 2 < len(raw):
                hex_pair = raw[i + 1 : i + 3]
                try:
                    out.append(int(hex_pair, 16))
                    i += 3
                    continue
                except ValueError:
                    pass
            out.append(raw[i])
            i += 1
        return PdfName(out.decode("utf-8", errors="replace"))

    def read_object(self, _depth: int = 0) -> Any:
        if _depth > 64:
            return None
        tok = self.read_token()
        if tok is None:
            return None
        if tok == b"<<":
            result: dict[str, Any] = {}
            while True:
                nxt = self.peek_token()
                if nxt is None or nxt == b">>":
                    self.read_token()
                    break
                key = self.read_object(_depth + 1)
                if key is None:
                    break
                val = self.read_object(_depth + 1)
                key_str = key.value if isinstance(key, PdfName) else str(key)
                result[key_str] = val
            return result
        if tok == b"[":
            arr: list[Any] = []
            while True:
                nxt = self.peek_token()
                if nxt is None or nxt == b"]":
                    self.read_token()
                    break
                arr.append(self.read_object(_depth + 1))
            return arr
        if tok == b"(":
            return self._read_literal_string()
        if tok == b"<":
            return self._read_hex_string()
        if tok == b"/":
            return self._read_name()
        if tok == b"true":
            return True
        if tok == b"false":
            return False
        if tok == b"null":
            return None

        # Check integer + possible indirect reference `N G R`
        try:
            int_val = int(tok)
        except ValueError:
            try:
                return float(tok)
            except ValueError:
                return tok.decode("latin-1", errors="replace")

        if int_val >= 0:
            saved = self.pos
            gen_tok = self.read_token()
            if gen_tok is not None:
                try:
                    gen_val = int(gen_tok)
                except ValueError:
                    gen_val = -1
                if gen_val >= 0:
                    r_tok = self.read_token()
                    if r_tok == b"R":
                        return IndirectRef(int_val, gen_val)
            self.pos = saved
        return int_val


def _parse_stream_body(
    data: bytes,
    stream_kw_end: int,
    stream_dict: dict[str, Any],
    length_lookup: dict[tuple[int, int], int] | None = None,
) -> PdfStream:
    """Slice raw stream bytes starting right after `stream` keyword."""
    pos = stream_kw_end
    if pos + 1 < len(data) and data[pos : pos + 2] == b"\r\n":
        pos += 2
    elif pos < len(data) and data[pos : pos + 1] in (b"\n", b"\r"):
        pos += 1

    raw_len = stream_dict.get("Length")
    declared_len: int | None = None
    if isinstance(raw_len, int):
        declared_len = raw_len
    elif isinstance(raw_len, IndirectRef) and length_lookup is not None:
        declared_len = length_lookup.get(raw_len.key)

    length_mismatch = False
    if declared_len is not None and declared_len >= 0 and pos + declared_len <= len(data):
        candidate = data[pos : pos + declared_len]
        after = data[pos + declared_len : pos + declared_len + 32]
        if re.match(rb"[\r\n\s]*endstream", after):
            raw_bytes = candidate
        else:
            # Declared length didn't land cleanly on endstream; fall back to scanning
            length_mismatch = True
            end_match = re.search(rb"(\r\n|\n|\r)?endstream", data[pos:])
            raw_bytes = data[pos : pos + end_match.start()] if end_match else data[pos:]
    else:
        if declared_len is not None:
            length_mismatch = True
        end_match = re.search(rb"(\r\n|\n|\r)?endstream", data[pos:])
        raw_bytes = data[pos : pos + end_match.start()] if end_match else data[pos:]

    return PdfStream(
        dictionary=stream_dict,
        raw_data=raw_bytes,
        length_mismatch=length_mismatch,
        declared_length=declared_len,
        actual_length=len(raw_bytes),
    )


def _parse_indirect_at(
    data: bytes,
    offset: int,
    length_lookup: dict[tuple[int, int], int] | None = None,
) -> tuple[int, int, Any, int] | None:
    """Parse `N G obj <value> endobj` starting at or near `offset`."""
    reader = _TokenReader(data, max(0, offset))
    tok1 = reader.read_token()
    tok2 = reader.read_token()
    tok3 = reader.read_token()
    if tok1 is None or tok2 is None or tok3 != b"obj":
        return None
    try:
        obj_num = int(tok1)
        gen_num = int(tok2)
    except ValueError:
        return None

    val = reader.read_object()
    reader.skip_ws_and_comments()
    nxt = reader.peek_token()
    if nxt == b"stream" and isinstance(val, dict):
        reader.read_token()
        val = _parse_stream_body(data, reader.pos, val, length_lookup=length_lookup)
    return obj_num, gen_num, val, reader.pos


def _parse_classic_xref(data: bytes, xref_offset: int) -> tuple[dict[tuple[int, int], tuple[str, int, int]], dict[str, Any]]:
    """Parse classic `xref` table and trailing `trailer <<...>>`."""
    entries: dict[tuple[int, int], tuple[str, int, int]] = {}
    reader = _TokenReader(data, xref_offset)
    tok = reader.read_token()
    if tok != b"xref":
        return entries, {}

    while True:
        reader.skip_ws_and_comments()
        nxt = reader.peek_token()
        if nxt is None or nxt == b"trailer":
            break
        start_tok = reader.read_token()
        count_tok = reader.read_token()
        if start_tok is None or count_tok is None:
            break
        try:
            start_num = int(start_tok)
            count = int(count_tok)
        except ValueError:
            break

        reader.skip_ws_and_comments()
        for i in range(count):
            # Each entry is nominally 20 bytes; match directly across LF, CRLF, or CR-only line endings
            chunk = data[reader.pos : reader.pos + 48]
            m = re.match(rb"\s*(\d{1,10})\s+(\d{1,5})\s+([nf])", chunk)
            if not m:
                break
            val1 = int(m.group(1))
            val2 = int(m.group(2))
            status = m.group(3).decode("ascii")
            entries[(start_num + i, val2)] = (status, val1, 0)
            reader.pos += m.end()

    trailer_dict: dict[str, Any] = {}
    if reader.peek_token() == b"trailer":
        reader.read_token()
        parsed = reader.read_object()
        if isinstance(parsed, dict):
            trailer_dict = parsed
    return entries, trailer_dict


def _read_be_int(buf: bytes, default: int = 0) -> int:
    if not buf:
        return default
    return int.from_bytes(buf, "big")


def _parse_xref_stream(
    data: bytes,
    xref_offset: int,
) -> tuple[dict[tuple[int, int], tuple[str, int, int]], dict[str, Any], PdfObject | None]:
    """Parse PDF 1.5+ `/Type /XRef` stream."""
    parsed = _parse_indirect_at(data, xref_offset)
    if parsed is None:
        return {}, {}, None
    obj_num, gen_num, val, _ = parsed
    if not isinstance(val, PdfStream):
        return {}, {}, None

    d = val.dictionary
    try:
        decoded = decode_stream_bytes(val.raw_data, d)
        val.decoded_data = decoded
    except FilterError as exc:
        val.decode_error = str(exc)
        return {}, d, PdfObject(obj_num, gen_num, val, xref_offset)

    w_list = d.get("W", [])
    if not isinstance(w_list, list) or len(w_list) != 3:
        return {}, d, PdfObject(obj_num, gen_num, val, xref_offset)
    w0, w1, w2 = (int(w_list[0]), int(w_list[1]), int(w_list[2]))
    entry_size = w0 + w1 + w2
    if entry_size <= 0:
        return {}, d, PdfObject(obj_num, gen_num, val, xref_offset)

    size = int(d.get("Size", 0) or 0)
    index_arr = d.get("Index", [0, size])
    if not isinstance(index_arr, list) or len(index_arr) < 2:
        index_arr = [0, size]

    entries: dict[tuple[int, int], tuple[str, int, int]] = {}
    pos = 0
    for idx in range(0, len(index_arr) - 1, 2):
        start_num = int(index_arr[idx])
        count = int(index_arr[idx + 1])
        for i in range(count):
            if pos + entry_size > len(decoded):
                break
            rec = decoded[pos : pos + entry_size]
            pos += entry_size
            f0 = _read_be_int(rec[0:w0], default=1)
            f1 = _read_be_int(rec[w0 : w0 + w1], default=0)
            f2 = _read_be_int(rec[w0 + w1 : entry_size], default=0)
            oid = start_num + i
            if f0 == 0:
                entries[(oid, f2)] = ("f", f1, 0)
            elif f0 == 1:
                entries[(oid, f2)] = ("n", f1, 0)
            elif f0 == 2:
                # Compressed in ObjStm f1 at index f2
                entries[(oid, 0)] = ("c", f1, f2)

    return entries, d, PdfObject(obj_num, gen_num, val, xref_offset)


def _unpack_objstm(objstm_obj: PdfObject, revision: int) -> list[PdfObject]:
    """Unpack compressed objects stored inside an `/Type /ObjStm` stream."""
    stream = objstm_obj.value
    if not isinstance(stream, PdfStream) or stream.decoded_data is None:
        return []
    d = stream.dictionary
    n_objs = int(d.get("N", 0) or 0)
    first_off = int(d.get("First", 0) or 0)
    if n_objs <= 0 or first_off <= 0 or first_off > len(stream.decoded_data):
        return []

    header = stream.decoded_data[:first_off]
    header_reader = _TokenReader(header)
    pairs: list[tuple[int, int]] = []
    for _ in range(n_objs):
        oid = header_reader.read_object()
        rel = header_reader.read_object()
        if isinstance(oid, int) and isinstance(rel, int):
            pairs.append((oid, rel))

    unpacked: list[PdfObject] = []
    body = stream.decoded_data
    for idx, (oid, rel_off) in enumerate(pairs):
        abs_off = first_off + rel_off
        if abs_off >= len(body):
            continue
        end_off = first_off + pairs[idx + 1][1] if idx + 1 < len(pairs) else len(body)
        sub_reader = _TokenReader(body[:end_off], abs_off)
        val = sub_reader.read_object()
        unpacked.append(
            PdfObject(
                obj_num=oid,
                gen_num=0,
                value=val,
                offset=objstm_obj.offset,
                revision=revision,
                compressed_in=objstm_obj.obj_num,
            )
        )
    return unpacked


def _collect_page_refs(
    objects: dict[tuple[int, int], PdfObject],
    root_ref: IndirectRef | None,
    warnings: list[str],
) -> list[IndirectRef]:
    if root_ref is None or root_ref.key not in objects:
        return []
    root_val = objects[root_ref.key].value
    if not isinstance(root_val, dict):
        return []
    pages_ref = root_val.get("Pages")
    if not isinstance(pages_ref, IndirectRef):
        return []

    pages: list[IndirectRef] = []
    visited: set[tuple[int, int]] = set()

    def walk(node_ref: IndirectRef) -> None:
        if node_ref.key in visited:
            warnings.append(f"Cycle detected in /Pages tree at {node_ref}")
            return
        visited.add(node_ref.key)
        node_obj = objects.get(node_ref.key)
        if node_obj is None or not isinstance(node_obj.value, dict):
            return
        node_dict = node_obj.value
        node_type = node_dict.get("Type")
        type_str = node_type.value if isinstance(node_type, PdfName) else None
        kids = node_dict.get("Kids")
        if type_str == "Page" or (type_str != "Pages" and not isinstance(kids, list)):
            pages.append(node_ref)
            return
        if isinstance(kids, list):
            for kid in kids:
                if isinstance(kid, IndirectRef):
                    walk(kid)

    walk(pages_ref)
    return pages


def parse_pdf_bytes(data: bytes, file_path: str = "<memory>") -> PdfDocument:
    """Parse raw PDF bytes into a multi-revision PdfDocument."""
    sha256 = hashlib.sha256(data).hexdigest()
    warnings: list[str] = []

    hdr_match = HEADER_RE.search(data[:4096])
    if hdr_match is None:
        raise PdfParseError("Missing %PDF- header within first 4096 bytes")

    header_offset = hdr_match.start()
    header_version = hdr_match.group(1).decode("ascii")
    leading_bytes = data[:header_offset]
    if header_offset > 0:
        warnings.append(f"Found {header_offset} leading byte(s) before %PDF- header")

    # Pre-scan integer objects to support indirect /Length references in streams
    length_lookup: dict[tuple[int, int], int] = {}
    for m in OBJ_HEADER_RE.finditer(data):
        oid = int(m.group(1))
        gen = int(m.group(2))
        reader = _TokenReader(data, m.end())
        val = reader.read_object()
        if isinstance(val, int):
            length_lookup[(oid, gen)] = val

    # Discover all revision boundaries via startxref..%%EOF pairs (or standalone %%EOF)
    startxref_matches = list(STARTXREF_RE.finditer(data))
    eof_matches = list(EOF_RE.finditer(data))
    eof_offsets = [m.start() for m in eof_matches]

    trailing_bytes = b""
    if eof_matches:
        last_end = eof_matches[-1].end()
        trailing_bytes = data[last_end:].lstrip(b"\r\n\x00 ")
        if trailing_bytes:
            warnings.append(f"Found {len(trailing_bytes)} trailing byte(s) after final %%EOF")
    else:
        warnings.append("Missing %%EOF marker")

    # Build revision slices
    rev_specs: list[tuple[int | None, int, int]] = []
    if startxref_matches:
        for m in startxref_matches:
            rev_specs.append((int(m.group(1)), m.start(), m.end()))
    elif eof_matches:
        for m in eof_matches:
            rev_specs.append((None, m.start(), m.end()))
    else:
        rev_specs.append((None, len(data), len(data)))

    active_objects: dict[tuple[int, int], PdfObject] = {}
    object_history: dict[tuple[int, int], list[PdfObject]] = {}
    revisions: list[PdfRevision] = []
    prev_slice_start = header_offset

    for rev_idx, (sxref_off, eof_pos, slice_end) in enumerate(rev_specs):
        trailer_dict: dict[str, Any] = {}
        xref_type = "missing"
        xref_entries: dict[tuple[int, int], tuple[str, int, int]] = {}
        xref_stream_obj: PdfObject | None = None

        if sxref_off is not None and 0 <= sxref_off < len(data):
            if data[sxref_off : sxref_off + 4] == b"xref":
                xref_type = "table"
                xref_entries, trailer_dict = _parse_classic_xref(data, sxref_off)
                if isinstance(trailer_dict.get("XRefStm"), int):
                    xref_type = "hybrid"
                    stm_entries, _, stm_obj = _parse_xref_stream(data, int(trailer_dict["XRefStm"]))
                    xref_entries.update(stm_entries)
                    xref_stream_obj = stm_obj
            else:
                xref_entries, trailer_dict, xref_stream_obj = _parse_xref_stream(data, sxref_off)
                if xref_stream_obj is not None:
                    xref_type = "stream"
                else:
                    warnings.append(f"Revision {rev_idx}: invalid startxref offset {sxref_off}")
        elif sxref_off is not None:
            warnings.append(f"Revision {rev_idx}: startxref offset {sxref_off} out of bounds")

        added_objs: list[tuple[int, int]] = []
        modified_objs: list[tuple[int, int]] = []
        deleted_objs: list[tuple[int, int]] = []
        rev_objs: dict[tuple[int, int], PdfObject] = {}

        # 1. Objects parsed directly within this revision's byte slice
        slice_bytes = data[prev_slice_start:slice_end]
        for m in OBJ_HEADER_RE.finditer(slice_bytes):
            abs_off = prev_slice_start + m.start(1)
            parsed = _parse_indirect_at(data, abs_off, length_lookup=length_lookup)
            if parsed is None:
                continue
            oid, gen, val, _ = parsed
            obj = PdfObject(oid, gen, val, offset=abs_off, revision=rev_idx)
            rev_objs[obj.key] = obj

        # 2. Ensure xref-referenced in-use objects are loaded if outside slice
        for (oid, gen), (status, off_or_stm, _) in xref_entries.items():
            if status == "f" and oid > 0:
                if (oid, gen) in active_objects or any(k[0] == oid for k in active_objects):
                    deleted_objs.append((oid, gen))
                # Remove deleted object from active view if same gen or older
                for existing_k in [k for k in active_objects if k[0] == oid]:
                    active_objects.pop(existing_k, None)
            elif status == "n" and (oid, gen) not in rev_objs:
                if prev_slice_start <= off_or_stm < slice_end:
                    parsed = _parse_indirect_at(data, off_or_stm, length_lookup=length_lookup)
                    if parsed is not None:
                        p_oid, p_gen, p_val, _ = parsed
                        rev_objs[(p_oid, p_gen)] = PdfObject(
                            p_oid, p_gen, p_val, offset=off_or_stm, revision=rev_idx
                        )

        if xref_stream_obj is not None and xref_stream_obj.key not in rev_objs:
            xref_stream_obj.revision = rev_idx
            rev_objs[xref_stream_obj.key] = xref_stream_obj

        # 3. Decode streams in this revision & unpack ObjStms
        objstms: list[PdfObject] = []
        for obj in list(rev_objs.values()):
            if isinstance(obj.value, PdfStream):
                if obj.value.decoded_data is None and obj.value.decode_error is None:
                    try:
                        obj.value.decoded_data = decode_stream_bytes(obj.value.raw_data, obj.value.dictionary)
                    except FilterError as exc:
                        obj.value.decode_error = str(exc)
                stm_type = obj.value.dictionary.get("Type")
                if isinstance(stm_type, PdfName) and stm_type.value == "ObjStm":
                    objstms.append(obj)

        for ostm in objstms:
            for unpacked in _unpack_objstm(ostm, revision=rev_idx):
                rev_objs[unpacked.key] = unpacked

        # 4. Record added / modified deltas against prior active objects
        for key, obj in sorted(rev_objs.items()):
            # Check if obj_num already existed in active_objects
            prior_exists = any(k[0] == key[0] for k in active_objects)
            if prior_exists:
                modified_objs.append(key)
            else:
                added_objs.append(key)
            active_objects[key] = obj
            object_history.setdefault(key, []).append(obj)

        prev_val = trailer_dict.get("Prev")
        revisions.append(
            PdfRevision(
                index=rev_idx,
                startxref=sxref_off,
                eof_offset=eof_pos,
                byte_end=slice_end,
                xref_type=xref_type,
                trailer=trailer_dict,
                added_objects=added_objs,
                modified_objects=modified_objs,
                deleted_objects=deleted_objs,
                prev_offset=int(prev_val) if isinstance(prev_val, int) else None,
            )
        )
        prev_slice_start = slice_end

    # Resolve trailer references from latest revision with a trailer (fallback scanning revisions in reverse)
    root_ref: IndirectRef | None = None
    info_ref: IndirectRef | None = None
    encrypt_ref: IndirectRef | None = None
    for rev in reversed(revisions):
        if root_ref is None and isinstance(rev.trailer.get("Root"), IndirectRef):
            root_ref = rev.trailer["Root"]
        if info_ref is None and isinstance(rev.trailer.get("Info"), IndirectRef):
            info_ref = rev.trailer["Info"]
        if encrypt_ref is None and isinstance(rev.trailer.get("Encrypt"), IndirectRef):
            encrypt_ref = rev.trailer["Encrypt"]

    is_encrypted = encrypt_ref is not None or any(
        isinstance(rev.trailer.get("Encrypt"), dict) for rev in revisions
    )
    page_refs = _collect_page_refs(active_objects, root_ref, warnings)

    return PdfDocument(
        file_path=file_path,
        file_size=len(data),
        sha256=sha256,
        header_version=header_version,
        header_offset=header_offset,
        leading_bytes=leading_bytes,
        trailing_bytes=trailing_bytes,
        eof_offsets=eof_offsets,
        revisions=revisions,
        objects=active_objects,
        object_history=object_history,
        root_ref=root_ref,
        info_ref=info_ref,
        encrypt_ref=encrypt_ref,
        page_refs=page_refs,
        parse_warnings=warnings,
        is_encrypted=is_encrypted,
    )


def parse_pdf_file(path: str | Path) -> PdfDocument:
    """Read and parse a PDF file from disk."""
    p = Path(path)
    data = p.read_bytes()
    return parse_pdf_bytes(data, file_path=str(p))
