import base64
import math
import struct
import tkinter as tk
import zlib

BADGE_WIDTH = 38
BADGE_HEIGHT = 16

_PNG_B64_CACHE = {}


def _encode_png_rgba(width, height, pixels):
    raw = bytearray()
    stride = width * 4
    for y in range(height):
        raw.append(0)
        start = y * stride
        raw.extend(pixels[start : start + stride])

    def chunk(tag, data):
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(raw), 9))
        + chunk(b"IEND", b"")
    )


def _blend(buf, width, x, y, r, g, b, a):
    if a <= 0.0:
        return
    a = min(1.0, a)
    idx = (y * width + x) * 4
    dr, dg, db, da = buf[idx] / 255.0, buf[idx + 1] / 255.0, buf[idx + 2] / 255.0, buf[idx + 3] / 255.0
    out_a = a + da * (1.0 - a)
    if out_a <= 0.0:
        return
    out_r = (r / 255.0 * a + dr * da * (1.0 - a)) / out_a
    out_g = (g / 255.0 * a + dg * da * (1.0 - a)) / out_a
    out_b = (b / 255.0 * a + db * da * (1.0 - a)) / out_a
    buf[idx] = int(round(out_r * 255))
    buf[idx + 1] = int(round(out_g * 255))
    buf[idx + 2] = int(round(out_b * 255))
    buf[idx + 3] = int(round(out_a * 255))


def _dist_seg(px, py, ax, ay, bx, by):
    vx, vy = bx - ax, by - ay
    wx, wy = px - ax, py - ay
    denom = vx * vx + vy * vy
    t = 0.0 if denom == 0 else max(0.0, min(1.0, (wx * vx + wy * vy) / denom))
    return math.hypot(px - (ax + t * vx), py - (ay + t * vy))


def _point_in_tri(px, py, ax, ay, bx, by, cx, cy):
    d1 = (px - bx) * (ay - by) - (ax - bx) * (py - by)
    d2 = (px - cx) * (by - cy) - (bx - cx) * (py - cy)
    d3 = (px - ax) * (cy - ay) - (cx - ax) * (py - ay)
    has_neg = (d1 < 0) or (d2 < 0) or (d3 < 0)
    has_pos = (d1 > 0) or (d2 > 0) or (d3 > 0)
    return not (has_neg and has_pos)


def _draw_warning_triangle(buf, width, height, ox, oy):
    """Draw a crisp 16x16 crimson rounded warning triangle with white exclamation mark."""
    ax, ay = ox + 8.0, oy + 2.7
    bx, by = ox + 2.4, oy + 12.6
    cx, cy = ox + 13.6, oy + 12.6
    corner_r = 1.45
    samples = 4
    inv_s2 = 1.0 / (samples * samples)
    for y in range(max(0, oy), min(height, oy + 16)):
        for x in range(max(0, ox), min(width, ox + 16)):
            tri_cov = 0
            exc_cov = 0
            for sy in range(samples):
                py = y + (sy + 0.5) / samples
                for sx in range(samples):
                    px = x + (sx + 0.5) / samples
                    inside = _point_in_tri(px, py, ax, ay, bx, by, cx, cy)
                    if not inside:
                        d = min(
                            _dist_seg(px, py, ax, ay, bx, by),
                            _dist_seg(px, py, bx, by, cx, cy),
                            _dist_seg(px, py, cx, cy, ax, ay),
                        )
                        inside = d <= corner_r
                    if inside:
                        tri_cov += 1
                    in_bar = _dist_seg(px, py, ox + 8.0, oy + 5.7, ox + 8.0, oy + 9.1) <= 0.92
                    in_dot = math.hypot(px - (ox + 8.0), py - (oy + 11.55)) <= 0.96
                    if in_bar or in_dot:
                        exc_cov += 1
            if tri_cov:
                _blend(buf, width, x, y, 220, 38, 38, tri_cov * inv_s2)  # #dc2626
            if exc_cov:
                _blend(buf, width, x, y, 255, 255, 255, exc_cov * inv_s2)


def _draw_padlock(buf, width, height, ox, oy):
    """Draw a crisp 16x16 brand-blue padlock with white keyhole."""
    samples = 4
    inv_s2 = 1.0 / (samples * samples)
    for y in range(max(0, oy), min(height, oy + 16)):
        for x in range(max(0, ox), min(width, ox + 16)):
            shackle_cov = 0
            body_cov = 0
            hole_cov = 0
            for sy in range(samples):
                py = y + (sy + 0.5) / samples
                for sx in range(samples):
                    px = x + (sx + 0.5) / samples
                    in_shackle = False
                    if py <= oy + 5.6:
                        dist = math.hypot(px - (ox + 8.0), py - (oy + 5.6))
                        in_shackle = 1.95 <= dist <= 3.65
                    elif py <= oy + 7.6:
                        if abs(px - (ox + 5.2)) <= 0.85 or abs(px - (ox + 10.8)) <= 0.85:
                            in_shackle = True
                    rx = max(ox + 4.7 - px, 0.0, px - (ox + 11.3))
                    ry = max(oy + 8.7 - py, 0.0, py - (oy + 12.5))
                    in_body = math.hypot(rx, ry) <= 1.5
                    in_hole = (
                        math.hypot(px - (ox + 8.0), py - (oy + 10.0)) <= 1.05
                        or _dist_seg(px, py, ox + 8.0, oy + 10.2, ox + 8.0, oy + 11.8) <= 0.62
                    )
                    if in_shackle and not in_body:
                        shackle_cov += 1
                    if in_body:
                        body_cov += 1
                        if in_hole:
                            hole_cov += 1
            if shackle_cov:
                _blend(buf, width, x, y, 36, 99, 186, shackle_cov * inv_s2)  # #2463ba
            if body_cov:
                _blend(buf, width, x, y, 36, 99, 186, body_cov * inv_s2)  # #2463ba
            if hole_cov:
                _blend(buf, width, x, y, 255, 255, 255, hole_cov * inv_s2)


def _badge_png_b64(key):
    cached = _PNG_B64_CACHE.get(key)
    if cached is not None:
        return cached
    buf = bytearray(BADGE_WIDTH * BADGE_HEIGHT * 4)
    if key == "error_lock":
        _draw_warning_triangle(buf, BADGE_WIDTH, BADGE_HEIGHT, 1, 0)
        _draw_padlock(buf, BADGE_WIDTH, BADGE_HEIGHT, 19, 0)
    elif key == "error":
        _draw_warning_triangle(buf, BADGE_WIDTH, BADGE_HEIGHT, 19, 0)
    elif key == "lock":
        _draw_padlock(buf, BADGE_WIDTH, BADGE_HEIGHT, 19, 0)
    encoded = base64.b64encode(_encode_png_rgba(BADGE_WIDTH, BADGE_HEIGHT, buf)).decode("ascii")
    _PNG_B64_CACHE[key] = encoded
    return encoded


def build_status_icons(master):
    """Build Tk PhotoImage badges keyed by 'none', 'lock', 'error', 'error_lock'."""
    return {
        key: tk.PhotoImage(master=master, data=_badge_png_b64(key))
        for key in ("none", "lock", "error", "error_lock")
    }
