"""Render UBPet ground occupancy grid to PNG (v0.6).

Ground image is a raw 2-bit-per-cell occupancy grid, w/10 x h/10
cells, MSB-first, values 0=unknown, 1=edge/wall, 3=free (probe
2 Jan 2027). Rendered locally; floorplan never leaves HA.
"""

from __future__ import annotations

import io
import logging
from typing import Any

_LOGGER = logging.getLogger(__name__)

_SCALE = 3
# Live render 2 Jan: value 3 fills outside/unknown, value 1 is
# the mapped floor, value 0 edges (probe labels were reversed).
_COLORS = {
    0: (45, 55, 72, 255),
    1: (237, 242, 247, 255),
    2: (237, 137, 54, 255),
    3: (0, 0, 0, 0),
}
_ROOM_COLORS = [
    (245, 101, 101), (72, 187, 120), (66, 153, 225), (237, 137, 54),
    (159, 122, 234), (56, 178, 172), (237, 100, 166), (236, 201, 75),
    (104, 211, 145), (99, 179, 237), (252, 129, 129), (183, 148, 244),
]


def _points(raw: Any) -> list[tuple[float, float]]:
    pts: list[tuple[float, float]] = []
    if isinstance(raw, dict):
        raw = raw.get("points") or raw.get("path") or raw.get("polygon") or []
    if isinstance(raw, list):
        for p in raw:
            if isinstance(p, dict) and "x" in p and "y" in p:
                pts.append((float(p["x"]), float(p["y"])))
            elif isinstance(p, (list, tuple)) and len(p) >= 2:
                pts.append((float(p[0]), float(p[1])))
    return pts


def parse_areas(map_view: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalise mapView.areas (dict or list shapes) to aid+polygon."""
    areas = map_view.get("areas") or {}
    attrs = map_view.get("areaAttributes") or {}
    out: list[dict[str, Any]] = []
    items: list[tuple[Any, Any]] = []
    if isinstance(areas, dict):
        items = list(areas.items())
    elif isinstance(areas, list):
        items = [(a.get("aid", i + 1) if isinstance(a, dict) else i + 1, a)
                 for i, a in enumerate(areas)]
    for aid, raw in items:
        try:
            aid_int = int(aid)
        except (TypeError, ValueError):
            continue
        meta = attrs.get(str(aid)) or attrs.get(aid) or {}
        if not isinstance(meta, dict):
            meta = {}
        out.append({
            "aid": aid_int,
            "name": meta.get("name") or None,
            "type": meta.get("type"),
            "polygon": _points(raw),
        })
    return sorted(out, key=lambda a: a["aid"])


def render_map_png(
    ground: bytes, map_view: dict[str, Any]
) -> bytes | None:
    """Render occupancy grid + room outlines + dock. None on bad data."""
    try:
        from PIL import Image, ImageDraw
    except ImportError:  # pragma: no cover - HA ships Pillow
        _LOGGER.warning("UBPet map: Pillow unavailable")
        return None
    try:
        w = int(float(map_view.get("w") or 0))
        h = int(float(map_view.get("h") or 0))
    except (TypeError, ValueError):
        return None
    gw, gh = w // 10, h // 10
    if gw <= 0 or gh <= 0 or len(ground) < (gw * gh * 2 + 7) // 8:
        _LOGGER.warning(
            "UBPet map: ground too small (%s bytes for %sx%s)",
            len(ground), gw, gh,
        )
        return None

    img = Image.new("RGBA", (gw, gh), (0, 0, 0, 0))
    px = img.load()
    idx = 0
    for y in range(gh):
        for x in range(gw):
            byte = ground[idx >> 2]
            val = (byte >> (6 - 2 * (idx & 3))) & 0b11
            px[x, gh - 1 - y] = _COLORS.get(val, _COLORS[0])
            idx += 1
    img = img.resize((gw * _SCALE, gh * _SCALE), Image.NEAREST)
    draw = ImageDraw.Draw(img)

    def tx(x: float, y: float) -> tuple[float, float]:
        return (x / 10 * _SCALE, (gh - y / 10) * _SCALE)

    for i, area in enumerate(parse_areas(map_view)):
        pts = [tx(x, y) for x, y in area["polygon"]]
        if len(pts) >= 2:
            color = _ROOM_COLORS[i % len(_ROOM_COLORS)] + (255,)
            draw.line(pts + [pts[0]], fill=color, width=2)
            cx = sum(p[0] for p in pts) / len(pts)
            cy = sum(p[1] for p in pts) / len(pts)
            label = str(area["aid"])
            draw.ellipse([cx - 9, cy - 9, cx + 9, cy + 9],
                         fill=color)
            draw.text((cx, cy), label, fill=(255, 255, 255, 255),
                      anchor="mm")

    dock = map_view.get("dock")
    if isinstance(dock, dict) and "x" in dock and "y" in dock:
        dx, dy = tx(float(dock["x"]), float(dock["y"]))
        r = 10
        draw.ellipse([dx - r, dy - r, dx + r, dy + r],
                     fill=(255, 255, 255, 255),
                     outline=(26, 32, 44, 255), width=2)
        draw.text((dx, dy), "D", fill=(26, 32, 44, 255), anchor="mm")

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()
