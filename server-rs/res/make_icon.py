#!/usr/bin/env python3
"""產生 res/app.ico：藍色盾牌加白色勾（與視窗裡的圖示同一個形狀）。只用 Python 標準庫。

用法：python3 -I res/make_icon.py res/app.ico [預覽.png]
每個尺寸以 8x8 超取樣算覆蓋率，ICO 內每個尺寸存成 PNG（Windows Vista 起支援）。
"""
import struct
import sys
import zlib

SS = 8  # 超取樣倍數

# 盾牌外框（24x24 座標，與 ui/theme.slint 的 Icons.shield 相同，稍微放大填滿）
def cubic(p0, p1, p2, p3, n=24):
    out = []
    for i in range(1, n + 1):
        t = i / n
        a = (1 - t) ** 3
        b = 3 * (1 - t) ** 2 * t
        c = 3 * (1 - t) * t * t
        d = t ** 3
        out.append((a * p0[0] + b * p1[0] + c * p2[0] + d * p3[0], a * p0[1] + b * p1[1] + c * p2[1] + d * p3[1]))
    return out


def shield():
    pts = [(12.0, 1.2), (21.0, 4.4), (21.0, 11.0)]
    pts += cubic((21.0, 11.0), (21.0, 16.6), (17.2, 21.3), (12.0, 23.0))
    pts += cubic((12.0, 23.0), (6.8, 21.3), (3.0, 16.6), (3.0, 11.0))
    pts += [(3.0, 4.4)]
    return pts


def thick_polyline(pts, w):
    """粗線（圓頭、圓角）拆成多個凸多邊形：每段一個矩形、每個點一個圓。"""
    import math

    polys = []
    h = w / 2
    for (x0, y0), (x1, y1) in zip(pts, pts[1:]):
        dx, dy = x1 - x0, y1 - y0
        L = math.hypot(dx, dy)
        nx, ny = -dy / L * h, dx / L * h
        polys.append([(x0 + nx, y0 + ny), (x1 + nx, y1 + ny), (x1 - nx, y1 - ny), (x0 - nx, y0 - ny)])
    for x, y in pts:
        polys.append([(x + h * math.cos(a * math.pi / 16), y + h * math.sin(a * math.pi / 16)) for a in range(32)])
    return polys


def coverage(polys, size):
    """回傳 size*size 的覆蓋率（0..SS*SS），多個多邊形取聯集（偶奇規則逐一填，再 OR）。"""
    n = size * SS
    scale = n / 24.0
    grid = bytearray(n * n)
    for poly in polys:
        P = [(x * scale, y * scale) for x, y in poly]
        ys = [p[1] for p in P]
        y0, y1 = max(0, int(min(ys))), min(n - 1, int(max(ys)) + 1)
        for row in range(y0, y1 + 1):
            yc = row + 0.5
            xs = []
            for (ax, ay), (bx, by) in zip(P, P[1:] + P[:1]):
                if (ay <= yc < by) or (by <= yc < ay):
                    xs.append(ax + (yc - ay) * (bx - ax) / (by - ay))
            xs.sort()
            base = row * n
            for i in range(0, len(xs) - 1, 2):
                a = max(0, int(xs[i] + 0.5))
                b = min(n, int(xs[i + 1] + 0.5))
                if b > a:
                    grid[base + a : base + b] = b"\x01" * (b - a)
    cov = [0] * (size * size)
    for row in range(n):
        y = row // SS
        base = row * n
        line = grid[base : base + n]
        for x in range(size):
            cov[y * size + x] += sum(line[x * SS : (x + 1) * SS])
    return cov


def render(size):
    full = SS * SS
    sh = coverage([shield()], size)
    ck = coverage(thick_polyline([(7.6, 12.3), (10.7, 15.4), (16.6, 9.0)], 2.9 if size >= 32 else 3.4), size)
    top, bot = (0x2B, 0x8C, 0xEE), (0x00, 0x4E, 0xA8)  # 上淺下深的藍
    px = bytearray()
    for y in range(size):
        t = y / max(1, size - 1)
        base = tuple(round(top[i] + (bot[i] - top[i]) * t) for i in range(3))
        px.append(0)  # PNG 每列的濾波位元組
        for x in range(size):
            a = sh[y * size + x] / full
            c = min(ck[y * size + x] / full, a)
            rgb = tuple(round(base[i] * (1 - c) + 255 * c) for i in range(3))
            px += bytes(rgb) + bytes([round(a * 255)])
    return png(size, size, bytes(px))


def png(w, h, raw):
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)

    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


def main():
    out = sys.argv[1]
    sizes = [16, 20, 24, 32, 40, 48, 64, 256]
    images = [(s, render(s)) for s in sizes]
    head = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries = b""
    data = b""
    for s, img in images:
        entries += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(img), offset + len(data))
        data += img
    with open(out, "wb") as f:
        f.write(head + entries + data)
    if len(sys.argv) > 2:
        with open(sys.argv[2], "wb") as f:
            f.write(dict(images)[256])


if __name__ == "__main__":
    main()
