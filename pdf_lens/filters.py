"""Zero-dependency PDF stream decompression filters and PNG/TIFF predictors."""

from __future__ import annotations

import binascii
import zlib
from typing import Any

from .models import PdfName

MAX_DECOMPRESSED_SIZE = 32 * 1024 * 1024  # 32 MiB safety cap against decompression bombs


class FilterError(Exception):
    """Raised when a PDF stream filter fails or exceeds safety bounds."""


def _as_name_list(filter_val: Any) -> list[str]:
    if filter_val is None:
        return []
    if isinstance(filter_val, PdfName):
        return [filter_val.value]
    if isinstance(filter_val, str):
        return [filter_val.lstrip("/")]
    if isinstance(filter_val, list):
        out: list[str] = []
        for item in filter_val:
            if isinstance(item, PdfName):
                out.append(item.value)
            elif isinstance(item, str):
                out.append(item.lstrip("/"))
        return out
    return []


def _as_parms_list(parms_val: Any, count: int) -> list[dict[str, Any]]:
    if parms_val is None:
        return [{} for _ in range(count)]
    if isinstance(parms_val, dict):
        return [parms_val] + [{} for _ in range(max(0, count - 1))]
    if isinstance(parms_val, list):
        result: list[dict[str, Any]] = []
        for i in range(count):
            if i < len(parms_val) and isinstance(parms_val[i], dict):
                result.append(parms_val[i])
            else:
                result.append({})
        return result
    return [{} for _ in range(count)]


def _bounded_zlib_decompress(data: bytes) -> bytes:
    decomp = zlib.decompressobj()
    chunks: list[bytes] = []
    total = 0
    pos = 0
    step = 65536
    while pos < len(data):
        piece = decomp.decompress(data[pos : pos + step], MAX_DECOMPRESSED_SIZE - total + 1)
        total += len(piece)
        if total > MAX_DECOMPRESSED_SIZE:
            raise FilterError(f"FlateDecode exceeded {MAX_DECOMPRESSED_SIZE} byte limit (possible zip bomb)")
        chunks.append(piece)
        pos += step
        if decomp.eof:
            break
    tail = decomp.flush()
    if tail:
        total += len(tail)
        if total > MAX_DECOMPRESSED_SIZE:
            raise FilterError(f"FlateDecode exceeded {MAX_DECOMPRESSED_SIZE} byte limit")
        chunks.append(tail)
    return b"".join(chunks)


def decode_flate(data: bytes) -> bytes:
    try:
        return _bounded_zlib_decompress(data)
    except zlib.error:
        # Retry with raw deflate (-15) or trimmed whitespace
        stripped = data.lstrip()
        for wbits in (15, -15):
            try:
                return zlib.decompress(stripped, wbits)[: MAX_DECOMPRESSED_SIZE + 1]
            except zlib.error:
                continue
        raise FilterError("Invalid zlib/FlateDecode stream")


def decode_ascii_hex(data: bytes) -> bytes:
    cleaned = bytearray()
    for b in data:
        if b == ord(">"):
            break
        if b in b" \t\r\n\f\x00":
            continue
        cleaned.append(b)
    if len(cleaned) % 2 == 1:
        cleaned.append(ord("0"))
    try:
        return binascii.unhexlify(bytes(cleaned))
    except binascii.Error as exc:
        raise FilterError(f"Invalid ASCIIHexDecode data: {exc}") from exc


def decode_ascii85(data: bytes) -> bytes:
    # Strip optional <~ prefix and ~> suffix
    raw = data.strip()
    if raw.startswith(b"<~"):
        raw = raw[2:]
    end_idx = raw.find(b"~>")
    if end_idx != -1:
        raw = raw[:end_idx]

    out = bytearray()
    group: list[int] = []
    for b in raw:
        if b in b" \t\r\n\f\x00":
            continue
        if b == ord("z"):
            if group:
                raise FilterError("ASCII85Decode 'z' inside partial 5-tuple")
            out.extend(b"\x00\x00\x00\x00")
            continue
        if not (33 <= b <= 117):
            raise FilterError(f"ASCII85Decode invalid byte {b}")
        group.append(b - 33)
        if len(group) == 5:
            val = 0
            for g in group:
                val = val * 85 + g
            if val > 0xFFFFFFFF:
                raise FilterError("ASCII85Decode tuple overflow")
            out.extend(val.to_bytes(4, "big"))
            group.clear()

    if group:
        if len(group) == 1:
            raise FilterError("ASCII85Decode truncated 1-byte tail")
        pad = 5 - len(group)
        group.extend([84] * pad)
        val = 0
        for g in group:
            val = val * 85 + g
        raw_bytes = val.to_bytes(4, "big")
        out.extend(raw_bytes[: 4 - pad])
    return bytes(out)


def decode_run_length(data: bytes) -> bytes:
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        length = data[i]
        i += 1
        if length == 128:
            break
        if length < 128:
            count = length + 1
            out.extend(data[i : i + count])
            i += count
        else:
            count = 257 - length
            if i >= n:
                break
            out.extend(bytes([data[i]]) * count)
            i += 1
        if len(out) > MAX_DECOMPRESSED_SIZE:
            raise FilterError("RunLengthDecode exceeded safety limit")
    return bytes(out)


def decode_lzw(data: bytes, early_change: int = 1) -> bytes:
    """Pure-Python PDF LZW decoder (MSB-first, variable 9..12-bit codes)."""
    if not data:
        return b""

    bit_pos = 0
    total_bits = len(data) * 8

    def read_bits(width: int) -> int | None:
        nonlocal bit_pos
        if bit_pos + width > total_bits:
            return None
        val = 0
        for _ in range(width):
            byte_idx = bit_pos >> 3
            bit_idx = 7 - (bit_pos & 7)
            val = (val << 1) | ((data[byte_idx] >> bit_idx) & 1)
            bit_pos += 1
        return val

    clear_code = 256
    eod_code = 257
    table: list[bytes] = [bytes([i]) for i in range(256)] + [b"", b""]
    code_size = 9
    prev: bytes | None = None
    out = bytearray()

    while True:
        code = read_bits(code_size)
        if code is None or code == eod_code:
            break
        if code == clear_code:
            table = [bytes([i]) for i in range(256)] + [b"", b""]
            code_size = 9
            prev = None
            continue

        if code < len(table):
            entry = table[code]
        elif code == len(table) and prev is not None:
            entry = prev + prev[:1]
        else:
            raise FilterError(f"Invalid LZW code {code}")

        out.extend(entry)
        if len(out) > MAX_DECOMPRESSED_SIZE:
            raise FilterError("LZWDecode exceeded safety limit")

        if prev is not None:
            if len(table) < 4096:
                table.append(prev + entry[:1])
                threshold = (1 << code_size) - early_change
                if len(table) >= threshold and code_size < 12:
                    code_size += 1
        prev = entry

    return bytes(out)


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def apply_predictor(data: bytes, parms: dict[str, Any]) -> bytes:
    """Undo TIFF (Predictor=2) or PNG (Predictor=10..15) stream prediction."""
    predictor = int(parms.get("Predictor", 1) or 1)
    if predictor <= 1:
        return data

    columns = int(parms.get("Columns", 1) or 1)
    colors = int(parms.get("Colors", 1) or 1)
    bpc = int(parms.get("BitsPerComponent", 8) or 8)
    bpp = max(1, (colors * bpc + 7) // 8)
    row_bytes = max(1, (columns * colors * bpc + 7) // 8)

    if predictor == 2:
        if bpc != 8:
            return data
        out = bytearray(data)
        for row_start in range(0, len(out), row_bytes):
            for i in range(bpp, min(row_bytes, len(out) - row_start)):
                out[row_start + i] = (out[row_start + i] + out[row_start + i - bpp]) & 0xFF
        return bytes(out)

    if 10 <= predictor <= 15:
        stride = row_bytes + 1
        if len(data) % stride != 0:
            # Handle partial trailing data defensively by trimming incomplete final row if needed
            usable = (len(data) // stride) * stride
        else:
            usable = len(data)

        out = bytearray()
        prev_row = bytearray(row_bytes)
        for offset in range(0, usable, stride):
            filter_type = data[offset]
            raw_row = data[offset + 1 : offset + stride]
            recon = bytearray(row_bytes)
            for i in range(row_bytes):
                x = raw_row[i]
                a = recon[i - bpp] if i >= bpp else 0
                b = prev_row[i]
                c = prev_row[i - bpp] if i >= bpp else 0
                if filter_type == 0:
                    recon[i] = x
                elif filter_type == 1:
                    recon[i] = (x + a) & 0xFF
                elif filter_type == 2:
                    recon[i] = (x + b) & 0xFF
                elif filter_type == 3:
                    recon[i] = (x + ((a + b) >> 1)) & 0xFF
                elif filter_type == 4:
                    recon[i] = (x + _paeth(a, b, c)) & 0xFF
                else:
                    raise FilterError(f"Unsupported PNG predictor row filter {filter_type}")
            out.extend(recon)
            prev_row = recon
        return bytes(out)

    raise FilterError(f"Unsupported Predictor value: {predictor}")


def decode_stream_bytes(raw_data: bytes, stream_dict: dict[str, Any]) -> bytes:
    """Apply the PDF stream's /Filter pipeline and /DecodeParms."""
    filters = _as_name_list(stream_dict.get("Filter"))
    if not filters:
        return raw_data
    parms_list = _as_parms_list(stream_dict.get("DecodeParms"), len(filters))

    current = raw_data
    for flt, parms in zip(filters, parms_list):
        if flt in ("FlateDecode", "Fl"):
            current = decode_flate(current)
            current = apply_predictor(current, parms)
        elif flt in ("ASCIIHexDecode", "AHx"):
            current = decode_ascii_hex(current)
        elif flt in ("ASCII85Decode", "A85"):
            current = decode_ascii85(current)
        elif flt in ("RunLengthDecode", "RL"):
            current = decode_run_length(current)
        elif flt == "LZWDecode":
            early = int(parms.get("EarlyChange", 1) if parms.get("EarlyChange") is not None else 1)
            current = decode_lzw(current, early_change=early)
            current = apply_predictor(current, parms)
        elif flt in ("DCTDecode", "JPXDecode", "CCITTFaxDecode", "JBIG2Decode"):
            # Image-specific codecs: keep raw image payload intact
            return current
        else:
            raise FilterError(f"Unsupported stream filter: /{flt}")
    return current
