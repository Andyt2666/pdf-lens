"""PDF page content-stream parser, graphics-state tracker, and redaction-leak detector."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any

from .models import (
    BoundingBox,
    IndirectRef,
    OpaqueRect,
    PdfDocument,
    PdfName,
    PdfStream,
    RedactionLeak,
    TextRun,
)
from .parser import _TokenReader, decode_pdf_text

IDENTITY_MATRIX = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)


def _mat_mul(m1: tuple[float, ...], m2: tuple[float, ...]) -> tuple[float, ...]:
    a1, b1, c1, d1, e1, f1 = m1
    a2, b2, c2, d2, e2, f2 = m2
    return (
        a1 * a2 + b1 * c2,
        a1 * b2 + b1 * d2,
        c1 * a2 + d1 * c2,
        c1 * b2 + d1 * d2,
        e1 * a2 + f1 * c2 + e2,
        e1 * b2 + f1 * d2 + f2,
    )


def _transform_point(m: tuple[float, ...], x: float, y: float) -> tuple[float, float]:
    return (m[0] * x + m[2] * y + m[4], m[1] * x + m[3] * y + m[5])


def _luminance(rgb: tuple[float, float, float]) -> float:
    return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2]


def _cmyk_to_rgb(c: float, m: float, y: float, k: float) -> tuple[float, float, float]:
    r = max(0.0, min(1.0, (1.0 - c) * (1.0 - k)))
    g = max(0.0, min(1.0, (1.0 - m) * (1.0 - k)))
    b = max(0.0, min(1.0, (1.0 - y) * (1.0 - k)))
    return (r, g, b)


@dataclass
class _GraphicsState:
    ctm: tuple[float, ...] = IDENTITY_MATRIX
    fill_rgb: tuple[float, float, float] = (0.0, 0.0, 0.0)
    stroke_rgb: tuple[float, float, float] = (0.0, 0.0, 0.0)
    font_name: str = ""
    font_size: float = 12.0
    render_mode: int = 0
    leading: float = 0.0
    tm: tuple[float, ...] = IDENTITY_MATRIX
    tlm: tuple[float, ...] = IDENTITY_MATRIX
    ocg_stack: list[str | None] = field(default_factory=list)

    def copy(self) -> _GraphicsState:
        return _GraphicsState(
            ctm=self.ctm,
            fill_rgb=self.fill_rgb,
            stroke_rgb=self.stroke_rgb,
            font_name=self.font_name,
            font_size=self.font_size,
            render_mode=self.render_mode,
            leading=self.leading,
            tm=self.tm,
            tlm=self.tlm,
            ocg_stack=list(self.ocg_stack),
        )


def _resolve(doc: PdfDocument, val: Any) -> Any:
    if isinstance(val, IndirectRef):
        obj = doc.objects.get(val.key)
        return obj.value if obj is not None else None
    return val


def _extract_box(doc: PdfDocument, page_dict: dict[str, Any], key: str) -> BoundingBox | None:
    raw = _resolve(doc, page_dict.get(key))
    if isinstance(raw, list) and len(raw) == 4:
        try:
            vals = [float(v) for v in raw]
            return BoundingBox(vals[0], vals[1], vals[2], vals[3]).normalized
        except (TypeError, ValueError):
            return None
    return None


def _get_hidden_ocgs(doc: PdfDocument) -> set[str]:
    hidden: set[str] = set()
    if doc.root_ref is None:
        return hidden
    root_obj = doc.objects.get(doc.root_ref.key)
    if root_obj is None or not isinstance(root_obj.value, dict):
        return hidden
    oc_props = _resolve(doc, root_obj.value.get("OCProperties"))
    if not isinstance(oc_props, dict):
        return hidden
    default_cfg = _resolve(doc, oc_props.get("D"))
    if not isinstance(default_cfg, dict):
        return hidden
    off_list = _resolve(doc, default_cfg.get("OFF"))
    if not isinstance(off_list, list):
        return hidden
    for item in off_list:
        resolved = _resolve(doc, item)
        if isinstance(resolved, dict):
            name = decode_pdf_text(resolved.get("Name"))
            if name:
                hidden.add(name)
    return hidden


def _tokenize_content_stream(data: bytes) -> list[Any]:
    """Tokenize a decoded PDF content stream into operands and operator strings."""
    reader = _TokenReader(data)
    tokens: list[Any] = []
    while True:
        reader.skip_ws_and_comments()
        if reader.pos >= reader.length:
            break
        nxt = reader.peek_token()
        if nxt is None:
            break
        if nxt in (b"<<", b"[", b"(", b"<", b"/"):
            tokens.append(reader.read_object())
        else:
            tok = reader.read_token()
            if tok is None:
                break
            if tok == b"true":
                tokens.append(True)
            elif tok == b"false":
                tokens.append(False)
            elif tok == b"null":
                tokens.append(None)
            else:
                try:
                    tokens.append(int(tok))
                except ValueError:
                    try:
                        tokens.append(float(tok))
                    except ValueError:
                        tokens.append(tok.decode("latin-1", errors="replace"))
    return tokens


def _collect_page_stream_bytes(doc: PdfDocument, page_dict: dict[str, Any]) -> bytes:
    contents = page_dict.get("Contents")
    if contents is None:
        return b""
    refs: list[Any] = contents if isinstance(contents, list) else [contents]
    chunks: list[bytes] = []
    for item in refs:
        resolved = _resolve(doc, item)
        if isinstance(resolved, PdfStream):
            payload = resolved.decoded_data if resolved.decoded_data is not None else resolved.raw_data
            chunks.append(payload)
    return b"\n".join(chunks)


def _as_float(val: Any, default: float = 0.0) -> float:
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return float(val)
    return default


def analyze_page_content(
    doc: PdfDocument,
    page_num: int,
    page_ref: IndirectRef,
    hidden_ocg_names: set[str] | None = None,
) -> tuple[list[TextRun], list[OpaqueRect], list[RedactionLeak], str]:
    """Simulate a page's content stream to extract text runs, opaque overlays, and redaction leaks."""
    page_obj = doc.objects.get(page_ref.key)
    if page_obj is None or not isinstance(page_obj.value, dict):
        return [], [], [], ""

    page_dict = page_obj.value
    page_box = _extract_box(doc, page_dict, "CropBox") or _extract_box(doc, page_dict, "MediaBox")
    if hidden_ocg_names is None:
        hidden_ocg_names = _get_hidden_ocgs(doc)

    text_runs: list[TextRun] = []
    opaque_rects: list[OpaqueRect] = []
    op_counter = 0

    def process_stream(
        stream_bytes: bytes,
        resources: dict[str, Any],
        initial_state: _GraphicsState,
        visited_forms: set[tuple[int, int]],
    ) -> None:
        nonlocal op_counter
        tokens = _tokenize_content_stream(stream_bytes)
        operands: list[Any] = []
        state = initial_state.copy()
        stack: list[_GraphicsState] = []
        path_points: list[tuple[float, float]] = []

        # Resolve page /Properties for OCG tags
        props_map: dict[str, str] = {}
        props_dict = _resolve(doc, resources.get("Properties")) if isinstance(resources, dict) else None
        if isinstance(props_dict, dict):
            for k, v in props_dict.items():
                rv = _resolve(doc, v)
                if isinstance(rv, dict):
                    nm = decode_pdf_text(rv.get("Name"))
                    if nm:
                        props_map[k] = nm

        xobject_dict = _resolve(doc, resources.get("XObject")) if isinstance(resources, dict) else None

        def emit_text(text_str: str) -> None:
            nonlocal op_counter
            if not text_str:
                return
            trm = _mat_mul(state.tm, state.ctm)
            x0, y0 = _transform_point(trm, 0.0, 0.0)
            eff_h = max(0.1, math.hypot(trm[2], trm[3]) * abs(state.font_size))
            horiz_scale = math.hypot(trm[0], trm[1])
            width_text_space = max(0.5 * abs(state.font_size), 0.52 * abs(state.font_size) * len(text_str))
            x1, y1 = _transform_point(trm, width_text_space, abs(state.font_size))
            bbox = BoundingBox(
                min(x0, x1),
                min(y0, y1) - 0.15 * eff_h,
                max(x0, x1),
                max(y0, y1),
            ).normalized
            if bbox.width < 1e-3 and horiz_scale > 0:
                bbox = BoundingBox(x0, y0, x0 + width_text_space * horiz_scale, y0 + eff_h).normalized

            active_ocg = next((o for o in reversed(state.ocg_stack) if o is not None), None)
            text_runs.append(
                TextRun(
                    page_num=page_num,
                    text=text_str,
                    bbox=bbox,
                    font_name=state.font_name,
                    font_size=eff_h,
                    fill_rgb=state.fill_rgb,
                    render_mode=state.render_mode,
                    op_index=op_counter,
                    ocg_name=active_ocg,
                )
            )
            op_counter += 1
            # Advance text matrix horizontally
            state.tm = _mat_mul((1.0, 0.0, 0.0, 1.0, width_text_space, 0.0), state.tm)

        def decode_tj_array(arr: list[Any]) -> str:
            parts: list[str] = []
            for elem in arr:
                if isinstance(elem, bytes):
                    parts.append(decode_pdf_text(elem))
                elif isinstance(elem, (int, float)) and elem < -180:
                    parts.append(" ")
            return "".join(parts)

        for tok in tokens:
            # Operators are bare strings (not PdfName, not bytes, not numbers, not lists/dicts)
            if not isinstance(tok, str):
                operands.append(tok)
                continue

            op = tok
            if op == "q":
                stack.append(state.copy())
            elif op == "Q":
                if stack:
                    state = stack.pop()
            elif op == "cm" and len(operands) >= 6:
                m = tuple(_as_float(v) for v in operands[-6:])
                state.ctm = _mat_mul(m, state.ctm)
            elif op == "BT":
                state.tm = IDENTITY_MATRIX
                state.tlm = IDENTITY_MATRIX
            elif op == "ET":
                pass
            elif op == "Tf" and len(operands) >= 2:
                fname = operands[-2]
                state.font_name = fname.value if isinstance(fname, PdfName) else str(fname)
                state.font_size = _as_float(operands[-1], 12.0)
            elif op == "Tr" and len(operands) >= 1:
                state.render_mode = int(_as_float(operands[-1], 0))
            elif op == "TL" and len(operands) >= 1:
                state.leading = _as_float(operands[-1], 0.0)
            elif op == "Tm" and len(operands) >= 6:
                m = tuple(_as_float(v) for v in operands[-6:])
                state.tm = m
                state.tlm = m
            elif op == "Td" and len(operands) >= 2:
                tx, ty = _as_float(operands[-2]), _as_float(operands[-1])
                state.tlm = _mat_mul((1.0, 0.0, 0.0, 1.0, tx, ty), state.tlm)
                state.tm = state.tlm
            elif op == "TD" and len(operands) >= 2:
                tx, ty = _as_float(operands[-2]), _as_float(operands[-1])
                state.leading = -ty
                state.tlm = _mat_mul((1.0, 0.0, 0.0, 1.0, tx, ty), state.tlm)
                state.tm = state.tlm
            elif op == "T*":
                state.tlm = _mat_mul((1.0, 0.0, 0.0, 1.0, 0.0, -state.leading), state.tlm)
                state.tm = state.tlm
            elif op == "rg" and len(operands) >= 3:
                state.fill_rgb = (
                    max(0.0, min(1.0, _as_float(operands[-3]))),
                    max(0.0, min(1.0, _as_float(operands[-2]))),
                    max(0.0, min(1.0, _as_float(operands[-1]))),
                )
            elif op == "RG" and len(operands) >= 3:
                state.stroke_rgb = (
                    max(0.0, min(1.0, _as_float(operands[-3]))),
                    max(0.0, min(1.0, _as_float(operands[-2]))),
                    max(0.0, min(1.0, _as_float(operands[-1]))),
                )
            elif op == "g" and len(operands) >= 1:
                gv = max(0.0, min(1.0, _as_float(operands[-1])))
                state.fill_rgb = (gv, gv, gv)
            elif op == "G" and len(operands) >= 1:
                gv = max(0.0, min(1.0, _as_float(operands[-1])))
                state.stroke_rgb = (gv, gv, gv)
            elif op == "k" and len(operands) >= 4:
                state.fill_rgb = _cmyk_to_rgb(
                    _as_float(operands[-4]),
                    _as_float(operands[-3]),
                    _as_float(operands[-2]),
                    _as_float(operands[-1]),
                )
            elif op == "Tj" and len(operands) >= 1:
                if isinstance(operands[-1], bytes):
                    emit_text(decode_pdf_text(operands[-1]))
            elif op == "TJ" and len(operands) >= 1:
                if isinstance(operands[-1], list):
                    emit_text(decode_tj_array(operands[-1]))
            elif op == "'" and len(operands) >= 1:
                state.tlm = _mat_mul((1.0, 0.0, 0.0, 1.0, 0.0, -state.leading), state.tlm)
                state.tm = state.tlm
                if isinstance(operands[-1], bytes):
                    emit_text(decode_pdf_text(operands[-1]))
            elif op == '"' and len(operands) >= 3:
                state.tlm = _mat_mul((1.0, 0.0, 0.0, 1.0, 0.0, -state.leading), state.tlm)
                state.tm = state.tlm
                if isinstance(operands[-1], bytes):
                    emit_text(decode_pdf_text(operands[-1]))
            elif op == "re" and len(operands) >= 4:
                rx, ry, rw, rh = (
                    _as_float(operands[-4]),
                    _as_float(operands[-3]),
                    _as_float(operands[-2]),
                    _as_float(operands[-1]),
                )
                path_points.extend([(rx, ry), (rx + rw, ry), (rx + rw, ry + rh), (rx, ry + rh)])
            elif op in ("m", "l") and len(operands) >= 2:
                path_points.append((_as_float(operands[-2]), _as_float(operands[-1])))
            elif op in ("f", "F", "f*", "B", "B*", "b", "b*"):
                if path_points:
                    xs = [_transform_point(state.ctm, px, py)[0] for px, py in path_points]
                    ys = [_transform_point(state.ctm, px, py)[1] for px, py in path_points]
                    rbox = BoundingBox(min(xs), min(ys), max(xs), max(ys)).normalized
                    if rbox.area > 1.0:
                        opaque_rects.append(
                            OpaqueRect(
                                page_num=page_num,
                                bbox=rbox,
                                fill_rgb=state.fill_rgb,
                                luminance=_luminance(state.fill_rgb),
                                op_index=op_counter,
                                source="rect",
                            )
                        )
                        op_counter += 1
                    path_points.clear()
            elif op in ("S", "s", "n"):
                path_points.clear()
            elif op == "BDC" and len(operands) >= 2:
                tag = operands[-2]
                prop = operands[-1]
                ocg_name: str | None = None
                if isinstance(tag, PdfName) and tag.value == "OC":
                    if isinstance(prop, PdfName):
                        ocg_name = props_map.get(prop.value, prop.value)
                    elif isinstance(prop, dict):
                        ocg_name = decode_pdf_text(prop.get("Name")) or None
                state.ocg_stack.append(ocg_name)
            elif op == "BMC":
                state.ocg_stack.append(None)
            elif op == "EMC":
                if state.ocg_stack:
                    state.ocg_stack.pop()
            elif op == "Do" and len(operands) >= 1 and isinstance(xobject_dict, dict):
                xname = operands[-1].value if isinstance(operands[-1], PdfName) else str(operands[-1])
                xref = xobject_dict.get(xname)
                xobj = _resolve(doc, xref)
                if isinstance(xobj, PdfStream):
                    subtype = xobj.dictionary.get("Subtype")
                    sub_val = subtype.value if isinstance(subtype, PdfName) else None
                    if sub_val == "Image":
                        p0 = _transform_point(state.ctm, 0.0, 0.0)
                        p1 = _transform_point(state.ctm, 1.0, 0.0)
                        p2 = _transform_point(state.ctm, 1.0, 1.0)
                        p3 = _transform_point(state.ctm, 0.0, 1.0)
                        xs = [p0[0], p1[0], p2[0], p3[0]]
                        ys = [p0[1], p1[1], p2[1], p3[1]]
                        ibox = BoundingBox(min(xs), min(ys), max(xs), max(ys)).normalized
                        if ibox.area > 1.0:
                            opaque_rects.append(
                                OpaqueRect(
                                    page_num=page_num,
                                    bbox=ibox,
                                    fill_rgb=(0.0, 0.0, 0.0),
                                    luminance=0.0,
                                    op_index=op_counter,
                                    source="image",
                                )
                            )
                            op_counter += 1
                    elif sub_val == "Form":
                        form_key = xref.key if isinstance(xref, IndirectRef) else None
                        if form_key is None or (form_key not in visited_forms and len(visited_forms) < 16):
                            if form_key is not None:
                                visited_forms.add(form_key)
                            sub_state = state.copy()
                            f_mat = xobj.dictionary.get("Matrix")
                            if isinstance(f_mat, list) and len(f_mat) == 6:
                                sub_state.ctm = _mat_mul(
                                    tuple(_as_float(v) for v in f_mat), sub_state.ctm
                                )
                            sub_res = _resolve(doc, xobj.dictionary.get("Resources"))
                            sub_bytes = (
                                xobj.decoded_data if xobj.decoded_data is not None else xobj.raw_data
                            )
                            process_stream(
                                sub_bytes,
                                sub_res if isinstance(sub_res, dict) else resources,
                                sub_state,
                                visited_forms,
                            )

            operands.clear()

    page_res = _resolve(doc, page_dict.get("Resources"))
    stream_bytes = _collect_page_stream_bytes(doc, page_dict)
    if stream_bytes:
        process_stream(
            stream_bytes,
            page_res if isinstance(page_res, dict) else {},
            _GraphicsState(),
            set(),
        )

    # Detect redaction leaks and hidden text
    leaks: list[RedactionLeak] = []
    for tr in text_runs:
        stripped = tr.text.strip()
        if len(stripped) < 2:
            continue

        # 1. Overlaid opaque rectangle or image drawn AFTER text
        overlaid = False
        for rect in opaque_rects:
            if rect.op_index <= tr.op_index:
                continue
            cov = tr.bbox.coverage_by(rect.bbox)
            if cov >= 0.45:
                is_dark = rect.luminance < 0.35
                is_same_color = (
                    abs(rect.fill_rgb[0] - tr.fill_rgb[0]) < 0.08
                    and abs(rect.fill_rgb[1] - tr.fill_rgb[1]) < 0.08
                    and abs(rect.fill_rgb[2] - tr.fill_rgb[2]) < 0.08
                )
                if rect.source == "image" or is_dark or is_same_color:
                    reason = "overlaid_image" if rect.source == "image" else "overlaid_opaque_rect"
                    leaks.append(
                        RedactionLeak(
                            page_num=page_num,
                            reason=reason,
                            leaked_text=stripped,
                            text_bbox=tr.bbox,
                            overlay_bbox=rect.bbox,
                            overlap_ratio=round(cov, 3),
                            details=(
                                f"Text '{stripped[:40]}' covered {cov*100:.0f}% by later "
                                f"{rect.source} (lum={rect.luminance:.2f})"
                            ),
                        )
                    )
                    overlaid = True
                    break
        if overlaid:
            continue

        # 2. Invisible text rendering mode (3 Tr)
        if tr.render_mode == 3:
            leaks.append(
                RedactionLeak(
                    page_num=page_num,
                    reason="invisible_render_mode",
                    leaked_text=stripped,
                    text_bbox=tr.bbox,
                    overlay_bbox=None,
                    overlap_ratio=0.0,
                    details=f"Text '{stripped[:40]}' rendered with invisible mode (3 Tr)",
                )
            )
            continue

        # 3. White-on-white camouflaged text (not sitting on a dark backdrop)
        if _luminance(tr.fill_rgb) > 0.96:
            has_dark_bg = any(
                r.op_index < tr.op_index and r.luminance < 0.55 and tr.bbox.coverage_by(r.bbox) >= 0.45
                for r in opaque_rects
            )
            if not has_dark_bg:
                leaks.append(
                    RedactionLeak(
                        page_num=page_num,
                        reason="white_on_white_text",
                        leaked_text=stripped,
                        text_bbox=tr.bbox,
                        overlay_bbox=None,
                        overlap_ratio=0.0,
                        details=f"Near-white text '{stripped[:40]}' on default light background",
                    )
                )
                continue

        # 4. Microscopic text (< 1.5 pt)
        if 0.0 < tr.font_size < 1.5:
            leaks.append(
                RedactionLeak(
                    page_num=page_num,
                    reason="microscopic_text",
                    leaked_text=stripped,
                    text_bbox=tr.bbox,
                    overlay_bbox=None,
                    overlap_ratio=0.0,
                    details=f"Microscopic text ({tr.font_size:.2f}pt): '{stripped[:40]}'",
                )
            )
            continue

        # 5. Off-page text outside CropBox/MediaBox
        if page_box is not None and tr.bbox.intersection_area(page_box) == 0.0:
            leaks.append(
                RedactionLeak(
                    page_num=page_num,
                    reason="off_page_text",
                    leaked_text=stripped,
                    text_bbox=tr.bbox,
                    overlay_bbox=None,
                    overlap_ratio=0.0,
                    details=f"Text '{stripped[:40]}' positioned outside page CropBox/MediaBox",
                )
            )
            continue

        # 6. Hidden Optional Content Group (OCG)
        if tr.ocg_name and tr.ocg_name in hidden_ocg_names:
            leaks.append(
                RedactionLeak(
                    page_num=page_num,
                    reason="hidden_ocg_layer",
                    leaked_text=stripped,
                    text_bbox=tr.bbox,
                    overlay_bbox=None,
                    overlap_ratio=0.0,
                    details=f"Text '{stripped[:40]}' resides inside OFF layer '{tr.ocg_name}'",
                )
            )

    full_text = " ".join(tr.text for tr in text_runs).strip()
    return text_runs, opaque_rects, leaks, full_text
