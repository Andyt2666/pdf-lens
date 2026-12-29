"""Tests for zero-dependency PDF stream filters and PNG/TIFF predictors."""

import base64
import zlib

import pytest

from pdf_lens.filters import (
    MAX_DECOMPRESSED_SIZE,
    FilterError,
    apply_predictor,
    decode_ascii85,
    decode_ascii_hex,
    decode_flate,
    decode_lzw,
    decode_run_length,
    decode_stream_bytes,
)
from pdf_lens.models import PdfName
from tests.conftest import encode_png_predictor_12


def test_flate_and_chained_filters():
    original = b"BT /F1 12 Tf (Hello PDF) Tj ET"
    compressed = zlib.compress(original)
    hex_encoded = compressed.hex().encode("ascii") + b">"
    decoded = decode_stream_bytes(
        hex_encoded,
        {"Filter": [PdfName("ASCIIHexDecode"), PdfName("FlateDecode")]},
    )
    assert decoded == original


def test_ascii_hex_odd_padding():
    assert decode_ascii_hex(b"41 4>") == b"A@"


def test_ascii85_roundtrip_and_zero_shortcut():
    payload = b"\x00\x00\x00\x00Hello!"
    a85 = b"<~z" + base64.a85encode(b"Hello!") + b"~>"
    assert decode_ascii85(a85) == payload


def test_run_length_decode():
    # literal 3 bytes ('abc'), repeat 'Z' 4 times (257-4=253), EOD (128)
    rl = bytes([2]) + b"abc" + bytes([253, ord("Z"), 128])
    assert decode_run_length(rl) == b"abcZZZZ"


def _lzw_encode_simple(data: bytes) -> bytes:
    """Minimal MSB-first 9-bit LZW encoder with Clear(256) and EOD(257) for tests."""
    bits = []

    def emit(code: int, width: int = 9) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((code >> shift) & 1)

    emit(256)
    table = {bytes([i]): i for i in range(256)}
    next_code = 258
    w = b""
    for b in data:
        c = bytes([b])
        wc = w + c
        if wc in table:
            w = wc
        else:
            emit(table[w])
            if next_code < 511:
                table[wc] = next_code
                next_code += 1
            w = c
    if w:
        emit(table[w])
    emit(257)
    while len(bits) % 8 != 0:
        bits.append(0)
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte_val = 0
        for bit in bits[i : i + 8]:
            byte_val = (byte_val << 1) | bit
        out.append(byte_val)
    return bytes(out)


def test_lzw_decode():
    sample = b"TOBEORNOTTOBEORTOBEORNOT"
    encoded = _lzw_encode_simple(sample)
    assert decode_lzw(encoded) == sample


def test_png_predictor_12_and_tiff_predictor_2():
    rows = [
        b"\x01\x00\x10\x00",
        b"\x01\x00\x45\x00",
        b"\x02\x00\x05\x01",
    ]
    predicted = encode_png_predictor_12(rows)
    unfiltered = apply_predictor(predicted, {"Predictor": 12, "Columns": 4})
    assert unfiltered == b"".join(rows)

    # TIFF predictor 2 (horizontal differencing)
    tiff_encoded = bytes([10, 2, 3, 20, 5, 5])
    tiff_decoded = apply_predictor(tiff_encoded, {"Predictor": 2, "Columns": 3, "Colors": 1, "BitsPerComponent": 8})
    assert tiff_decoded == bytes([10, 12, 15, 20, 25, 30])


def test_flate_zip_bomb_protection():
    bomb = zlib.compress(b"\x00" * (MAX_DECOMPRESSED_SIZE + 4096))
    with pytest.raises(FilterError, match="limit"):
        decode_flate(bomb)
