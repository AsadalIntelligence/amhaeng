#!/usr/bin/env python3
"""Render the amhaeng GitHub social preview (1280x640) in pure code.

No image-generation model. Map data is downloaded on first run and is not committed.
Data : Natural Earth 1:50m (public domain) GeoJSON from nvkelso/natural-earth-vector,
       stored in scripts/cache/natural-earth (see fetch_data() for the URLs).
Fonts: Inter, IBM Plex Mono, Noto Sans CJK KR (all SIL OFL 1.1), stored in scripts/fonts.
       Those font files stay on the machine that renders. They are not part of the git tree.
Deps : Pillow only.   Optional: pngquant / oxipng on PATH for size.

    Usage (from the repo root): python scripts/make_social_preview.py [a|b|all]
Chosen variant a is written to .github/social-preview.png.
"""
import json
import math
import os
import random
import shutil
import subprocess
import sys

from PIL import Image, ImageDraw, ImageFont, ImageFilter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DATA = os.path.join(HERE, "cache", "natural-earth")
FONTS = os.path.join(HERE, "fonts")
W, H, S = 1280, 640, 2          # output size, supersample factor
CHOSEN = "a"                    # variant copied to .github/social-preview.png
PREVIEW = os.path.join(ROOT, ".github", "social-preview.png")

# palette (one accent: amber)
BG = (10, 14, 20)
LAND = (22, 31, 43)
BORDER = (40, 52, 66)
COAST = (84, 102, 122)
GRAT = (22, 30, 40)
TXT = (214, 221, 229)
DIM = (112, 126, 142)
FAINT = (70, 82, 96)
ACC = (232, 163, 61)

BASE = "https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/"
FILES = ["ne_50m_admin_0_countries", "ne_50m_land", "ne_50m_populated_places_simple"]


def fetch_data():
    import urllib.request
    os.makedirs(DATA, exist_ok=True)
    for f in FILES:
        p = os.path.join(DATA, f + ".geojson")
        if not os.path.exists(p):
            urllib.request.urlretrieve(BASE + f + ".geojson", p)


# ---------------------------------------------------------------- projection
def make_proj(lon0, lat0, scale_deg, anchor):
    """Lambert conformal conic (std. parallels 30/55). scale_deg = px per degree near lat0.
    anchor = screen px (x,y) where (lon0, lat0) lands."""
    p1, p2 = math.radians(30), math.radians(55)
    n = math.log(math.cos(p1) / math.cos(p2)) / math.log(
        math.tan(math.pi / 4 + p2 / 2) / math.tan(math.pi / 4 + p1 / 2))
    F = math.cos(p1) * math.tan(math.pi / 4 + p1 / 2) ** n / n
    def rho(lat: float) -> float:
        return F / math.tan(math.pi / 4 + math.radians(lat) / 2) ** n
    r0 = rho(lat0)
    k = scale_deg * 180 / math.pi

    def proj(lon, lat):
        th = n * math.radians(lon - lon0)
        x = rho(lat) * math.sin(th)
        y = r0 - rho(lat) * math.cos(th)
        return anchor[0] + k * x, anchor[1] - k * y
    return proj


# ---------------------------------------------------------------- helpers
def font(name, size, wght=None):
    path = os.path.join(FONTS, name)
    f = ImageFont.truetype(path, int(size * S))
    if wght:
        f.set_variation_by_axes([14, wght])
    return f


def lerp(a, b, t):
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


def rings(geom):
    t = geom["type"]
    polys = geom["coordinates"] if t == "MultiPolygon" else [geom["coordinates"]]
    for poly in polys:
        for i, ring in enumerate(poly):
            yield i, ring


def bez(p0, p1, p2, n=60):
    return [((1 - t) ** 2 * p0[0] + 2 * (1 - t) * t * p1[0] + t * t * p2[0],
             (1 - t) ** 2 * p0[1] + 2 * (1 - t) * t * p1[1] + t * t * p2[1])
            for t in (i / n for i in range(n + 1))]


def arc(a, b, bow=0.18, n=60):
    """quadratic arc between screen points a,b, bowed to the 'north' side."""
    mx, my = (a[0] + b[0]) / 2, (a[1] + b[1]) / 2
    dx, dy = b[0] - a[0], b[1] - a[1]
    d = math.hypot(dx, dy)
    nx, ny = dy / d, -dx / d
    if ny > 0:
        nx, ny = -nx, -ny
    c = (mx + nx * d * bow, my + ny * d * bow)
    return bez(a, c, b, n)


def stroke(layer, pts, color, alpha0, alpha1, width=1.0):
    d = ImageDraw.Draw(layer)
    n = len(pts) - 1
    for i in range(n):
        a = alpha0 + (alpha1 - alpha0) * i / max(n - 1, 1)
        d.line([(pts[i][0] * S, pts[i][1] * S), (pts[i + 1][0] * S, pts[i + 1][1] * S)],
               fill=color + (int(a),), width=max(1, int(width * S)))


def dot(layer, p, r, color, alpha=255, ring=False):
    d = ImageDraw.Draw(layer)
    x, y = p[0] * S, p[1] * S
    if ring:
        d.ellipse([x - r * S, y - r * S, x + r * S, y + r * S], outline=color + (alpha,), width=S)
    else:
        d.ellipse([x - r * S, y - r * S, x + r * S, y + r * S], fill=color + (alpha,))


def text(layer, xy, s, f, color, alpha=255, track=0.0, anchor="la"):
    d = ImageDraw.Draw(layer)
    x, y = xy[0] * S, xy[1] * S
    if not track:
        d.text((x, y), s, font=f, fill=color + (alpha,), anchor=anchor)
        return
    if anchor[0] == "r":
        x -= sum(f.getlength(c) + track * S for c in s) - track * S
    for c in s:
        d.text((x, y), c, font=f, fill=color + (alpha,), anchor="l" + anchor[1])
        x += f.getlength(c) + track * S


# ---------------------------------------------------------------- mosaic portraits
def silhouette(seed):
    """Generic abstract head-and-shoulders on a 64px canvas, then 8x8 block-averaged."""
    rnd = random.Random(seed)
    im = Image.new("L", (64, 64), 40)
    d = ImageDraw.Draw(im)
    for y in range(64):                                  # soft backdrop
        d.line([(0, y), (64, y)], fill=34 + int(26 * y / 64))
    cx = 32 + rnd.choice([-1, 0, 1])
    d.ellipse([cx - 22, 40, cx + 22, 96], fill=118)      # shoulders
    d.rectangle([cx - 5, 30, cx + 5, 46], fill=150)      # neck
    hw, hh = 12 + rnd.randint(0, 2), 15 + rnd.randint(0, 2)
    d.ellipse([cx - hw, 12, cx + hw, 12 + 2 * hh], fill=176)   # head
    hair = rnd.choice(["cap", "side", "none", "tall"])
    if hair == "cap":
        d.pieslice([cx - hw - 1, 10, cx + hw + 1, 12 + 2 * hh - 6], 180, 360, fill=78)
    elif hair == "side":
        d.pieslice([cx - hw - 2, 9, cx + hw + 1, 12 + 2 * hh - 8], 170, 330, fill=70)
    elif hair == "tall":
        d.pieslice([cx - hw - 1, 6, cx + hw + 1, 12 + 2 * hh - 10], 180, 360, fill=66)
    small = im.resize((8, 8), Image.BOX)                 # 8x8 mosaic
    px = small.load()
    for y in range(8):
        for x in range(8):
            px[x, y] = max(0, min(255, px[x, y] + rnd.randint(-9, 9)))
    return small


def portrait(seed, size):
    g = silhouette(seed)
    lo, hi = (12, 18, 26), (190, 202, 214)
    im = Image.new("RGB", (8, 8))
    for y in range(8):
        for x in range(8):
            im.putpixel((x, y), lerp(lo, hi, g.getpixel((x, y)) / 200))
    return im.resize((int(size * S), int(size * S)), Image.NEAREST)


# ---------------------------------------------------------------- cards
CARDS = {
    "dprk": dict(id="SUBJ-0417", claimed="Seoul, KR · Backend Eng.",
                 obs=["login TZ UTC+8", "payee ≠ account holder"], seed=7),
    "cn":   dict(id="SUBJ-0263", claimed="Austin, US · Full-stack",
                 obs=["remote desktop on call", "resume text reused"], seed=21),
    "ru":   dict(id="SUBJ-0391", claimed="Berlin, DE · DevOps",
                 obs=["ID check by third party", "VPN exit ≠ claimed city"], seed=12),
}


def card(layer, x, y, c, w=226):
    """small dossier card at top-left (x,y); returns (w,h)."""
    f9 = font("IBMPlexMono-Regular.ttf", 9)
    f9m = font("IBMPlexMono-Medium.ttf", 9)
    h = 78
    d = ImageDraw.Draw(layer)
    d.rectangle([x * S, y * S, (x + w) * S, (y + h) * S], fill=(12, 17, 24, 232),
                outline=FAINT + (255,), width=S)
    d.line([(x * S, y * S), ((x + 14) * S, y * S)], fill=ACC + (255,), width=2 * S)
    text(layer, (x + 8, y + 6), c["id"], f9, DIM, track=0.4)
    text(layer, (x + w - 8, y + 6), "UNVERIFIED", f9m, ACC, track=0.4, anchor="ra")
    d.line([((x + 8) * S, (y + 19) * S), ((x + w - 8) * S, (y + 19) * S)], fill=BORDER + (255,), width=S)
    layer.paste(portrait(c["seed"], 40), (int((x + 8) * S), int((y + 27) * S)))
    d.rectangle([(x + 8) * S, (y + 27) * S, (x + 8 + 40) * S, (y + 27 + 40) * S],
                outline=FAINT + (255,), width=S)
    tx = x + 58
    rows = [("CLAIMED", c["claimed"], TXT), ("OBSERVED", c["obs"][0], TXT),
            ("", c["obs"][1], TXT), ("STATUS", "REVIEW", ACC)]
    ry = y + 25
    for lab, val, col in rows:
        if lab:
            text(layer, (tx, ry), lab, f9, DIM, track=0.2)
        text(layer, (tx + 52, ry), val, f9m if col == ACC else f9, col)
        ry += 11.5
    return w, h


# ---------------------------------------------------------------- scene
def load_geo():
    cs = json.load(open(os.path.join(DATA, "ne_50m_admin_0_countries.geojson")))["features"]
    land = json.load(open(os.path.join(DATA, "ne_50m_land.geojson")))["features"]
    pp = json.load(open(os.path.join(DATA, "ne_50m_populated_places_simple.geojson")))["features"]
    return cs, land, pp


CITIES = {  # name: (lon, lat)  -- gazetteer coordinates
    "Pyongyang": (125.75, 39.02), "Seoul": (126.98, 37.57), "Busan": (129.07, 35.18),
    "Shenyang": (123.43, 41.80), "Dandong": (124.39, 40.12), "Beijing": (116.41, 39.90),
    "Vladivostok": (131.89, 43.12), "Tokyo": (139.69, 35.69), "Harbin": (126.64, 45.76),
    "Khabarovsk": (135.08, 48.48), "Shanghai": (121.47, 31.23), "Osaka": (135.50, 34.69),
    "Changchun": (125.32, 43.82), "Ulaanbaatar": (106.92, 47.92), "Dalian": (121.62, 38.91),
    "Wonsan": (127.45, 39.15), "Chongjin": (129.77, 41.79), "Tianjin": (117.2, 39.12),
    "Qingdao": (120.38, 36.07), "Sapporo": (141.35, 43.06),
}


def render(variant):
    cs, land, pp = load_geo()
    if variant == "a":      # centred peninsula, cards to the right
        proj = make_proj(127.0, 38.0, 33.0, (600, 340))
    else:                   # peninsula left, arcs fan to the right
        proj = make_proj(127.0, 38.0, 37.0, (300, 370))

    # --- graticule + land
    base = Image.new("RGBA", (W * S, H * S), BG + (255,))
    d = ImageDraw.Draw(base)
    for lon in range(60, 200, 10):
        pts = [proj(lon, la / 2) for la in range(20, 150)]
        d.line([(x * S, y * S) for x, y in pts], fill=GRAT + (255,), width=S)
    for lat in range(10, 80, 10):
        pts = [proj(lo / 2, lat) for lo in range(120, 360)]
        d.line([(x * S, y * S) for x, y in pts], fill=GRAT + (255,), width=S)

    def inview(ring):
        xs = [proj(p[0], p[1]) for p in ring[::max(1, len(ring) // 40)]]
        return any(-200 < x < W + 200 and -200 < y < H + 200 for x, y in xs)

    for f in land:
        for i, r in rings(f["geometry"]):
            if inview(r):
                d.polygon([(proj(x, y)[0] * S, proj(x, y)[1] * S) for x, y in r], fill=LAND + (255,))
    for f in cs:
        for i, r in rings(f["geometry"]):
            if inview(r):
                d.line([(proj(x, y)[0] * S, proj(x, y)[1] * S) for x, y in r], fill=BORDER + (255,), width=S)
    for f in land:
        for i, r in rings(f["geometry"]):
            if inview(r):
                d.line([(proj(x, y)[0] * S, proj(x, y)[1] * S) for x, y in r], fill=COAST + (255,), width=S)

    L = Image.new("RGBA", (W * S, H * S), (0, 0, 0, 0))

    # --- country labels
    flab = font("IBMPlexMono-Regular.ttf", 9)
    labels = [("CHINA", (113.5, 38.0)), ("RUSSIA", (131.5, 49.5)), ("MONGOLIA", (106.5, 46.2)),
              ("NORTH KOREA", (127.3, 40.15)), ("SOUTH KOREA", (127.9, 36.2)), ("JAPAN", (137.2, 37.6))]
    for s, (lo, la) in labels:
        x, y = proj(lo, la)
        text(L, (x, y), s, flab, FAINT if s not in ("NORTH KOREA", "SOUTH KOREA") else DIM,
             track=1.6, anchor="ma")

    # --- background nodes (large cities in view, from Natural Earth places)
    pts = []
    for f in pp:
        pr = f["properties"]
        if pr["pop_max"] and pr["pop_max"] > 1_500_000:
            lo, la = pr["longitude"], pr["latitude"]
            x, y = proj(lo, la)
            if 20 < x < W - 20 and 20 < y < H - 20:
                pts.append((x, y))
    for p in pts:
        dot(L, p, 1.2, DIM, 120)

    # --- network
    P = {k: proj(*v) for k, v in CITIES.items()}
    hub = P["Seoul"]
    # faint mesh between neighbouring named cities
    mesh = [("Pyongyang", "Dandong"), ("Dandong", "Shenyang"), ("Shenyang", "Beijing"),
            ("Shenyang", "Changchun"), ("Changchun", "Harbin"), ("Pyongyang", "Wonsan"),
            ("Wonsan", "Chongjin"), ("Chongjin", "Vladivostok"), ("Vladivostok", "Khabarovsk"),
            ("Dalian", "Qingdao"), ("Qingdao", "Shanghai"), ("Busan", "Osaka"), ("Osaka", "Tokyo"),
            ("Tokyo", "Sapporo"), ("Beijing", "Tianjin"), ("Dandong", "Dalian")]
    for a, b in mesh:
        stroke(L, [P[a], P[b]], FAINT, 150, 150, 1)
    # accent arcs from the peninsula to cities
    spokes = ["Pyongyang", "Shenyang", "Dandong", "Beijing", "Vladivostok", "Tokyo", "Harbin",
              "Shanghai", "Khabarovsk", "Osaka", "Ulaanbaatar", "Dalian"]
    for k in spokes:
        a = P["Pyongyang"] if k in ("Shenyang", "Dandong", "Beijing", "Harbin", "Dalian", "Ulaanbaatar") else hub
        if k in ("Vladivostok", "Khabarovsk"):
            a = P["Pyongyang"]
        stroke(L, arc(a, P[k], 0.16), ACC, 150, 70, 1)
    # arcs leaving the frame toward remote employers
    exits = {
        "a": [((-10, 150), "→ EU"), ((-10, 330), "← MOSCOW"), ((1290, 230), "→ US WEST"),
              ((1290, 470), "→ US EAST"), ((760, 650), "→ SEA"), ((1290, 90), "→ CA")],
        "b": [((-10, 110), "← EU"), ((1290, 130), "→ US WEST"), ((1290, 300), "→ US EAST"),
              ((1290, 470), "→ UK/EU"), ((700, 650), "→ SEA"), ((-10, 300), "← MOSCOW")],
    }[variant]
    src_for = {0: "Beijing", 1: "Ulaanbaatar", 2: "Tokyo", 3: "Tokyo", 4: "Shanghai", 5: "Khabarovsk"}
    flb = font("IBMPlexMono-Regular.ttf", 8.5)
    for i, ((ex, ey), lab) in enumerate(exits):
        s = P[src_for[i]]
        pts_ = arc(s, (ex, ey), 0.12, 80)
        stroke(L, pts_, ACC, 120, 15, 1)
        inside = [q for q in pts_ if 34 < q[0] < W - 34 and 26 < q[1] < H - 26]
        if len(inside) < 5:
            continue
        q = inside[-1]
        dot(L, q, 1.6, ACC, 200)
        if q[0] >= W - 120:
            text(L, (q[0] - 8, q[1] - 5), lab, flb, FAINT, track=0.8, anchor="ra")
        elif q[0] <= 36:
            text(L, (q[0] + 8, q[1] - 5), lab, flb, FAINT, track=0.8, anchor="la")
        else:
            text(L, (q[0], q[1] - 15), lab, flb, FAINT, track=0.8, anchor="ma")

    # --- nodes
    for k, p in P.items():
        if k in ("Seoul", "Pyongyang"):
            continue
        dot(L, p, 2.0, TXT, 235)
    for k in ("Pyongyang", "Seoul"):
        dot(L, P[k], 5.5, ACC, 70, ring=True)
        dot(L, P[k], 2.8, ACC, 255)
    fcity = font("IBMPlexMono-Regular.ttf", 8.5)
    for k, (dx, dy, anc) in {"Shenyang": (-6, -12, "ra"), "Dandong": (-6, 4, "ra"),
                             "Vladivostok": (7, -4, "la"), "Beijing": (-6, -12, "ra"),
                             "Tokyo": (6, 3, "la"), "Pyongyang": (-8, 3, "ra"), "Wonsan": (7, -11, "la"),
                             "Seoul": (-8, -2, "ra")}.items():
        text(L, (P[k][0] + dx, P[k][1] + dy), k.upper(), fcity, DIM, track=0.6, anchor=anc)

    # --- cards + leader lines
    spots = {"a": {"ru": (948, 40), "cn": (948, 148), "dprk": (948, 256)},
             "b": {"ru": (850, 56), "cn": (930, 168), "dprk": (850, 280)}}[variant]
    anchor_node = {"dprk": "Wonsan", "cn": "Shenyang", "ru": "Vladivostok"}
    CW, CH = 226, 78
    for key, (cx, cy) in spots.items():
        n = P[anchor_node[key]]
        # leader: from node to nearest card edge midpoint, elbow
        ex = cx if n[0] < cx else cx + CW
        ey = cy + CH / 2
        dy = ey - n[1]
        sgn = 1 if ex > n[0] else -1
        kx = n[0] + sgn * abs(dy)                            # 45-degree elbow, then horizontal
        if (kx - ex) * sgn < -12:
            stroke(L, [n, (kx, ey), (ex, ey)], TXT, 95, 95, 1)
        else:
            stroke(L, [n, (ex, ey)], TXT, 95, 95, 1)
        dot(L, n, 3.6, ACC, 255, ring=True)
        dot(L, n, 1.6, ACC, 255)
    for key, (cx, cy) in spots.items():
        card(L, cx, cy, CARDS[key], CW)

    # --- title scrim + title block
    t_xy = (48, 470) if variant == "a" else (48, 44)
    # soft local scrim behind the title block only
    m = Image.new("L", (W * S, H * S), 0)
    cy = t_xy[1] + 62
    ImageDraw.Draw(m).ellipse([-120 * S, (cy - 120) * S, 520 * S, (cy + 120) * S], fill=170)
    m = m.filter(ImageFilter.GaussianBlur(70 * S))
    scrim = Image.new("RGBA", (W * S, H * S), BG + (0,))
    scrim.putalpha(m)
    final = Image.alpha_composite(base, L)
    final = Image.alpha_composite(final, scrim)
    T = Image.new("RGBA", (W * S, H * S), (0, 0, 0, 0))
    fw = font("Inter-Variable.ttf", 46, 650)
    fko = ImageFont.truetype(os.path.join(FONTS, "NotoSansKR-amhaeng-subset.otf"), 22 * S)
    ftag = font("Inter-Variable.ttf", 17, 400)
    fsm = font("IBMPlexMono-Regular.ttf", 10.5)
    x, y = t_xy
    text(T, (x, y), "amhaeng", fw, (238, 242, 246))
    wd = fw.getlength("amhaeng") / S
    ImageDraw.Draw(T).text(((x + wd + 10) * S, (y + 30) * S), "암행", font=fko, fill=DIM + (255,), anchor="ls")
    ImageDraw.Draw(T).rectangle([x * S, (y + 66) * S, (x + 22) * S, (y + 67.5) * S], fill=ACC + (255,))
    text(T, (x, y + 78), "Verify the claim, not the accent.", ftag, TXT)
    text(T, (x, y + 106), "Open-source MCP server  ·  ASADAL Intelligence", fsm, DIM, track=0.3)
    final = Image.alpha_composite(final, T).convert("RGB")
    return final.resize((W, H), Image.LANCZOS)


def optimise(src, dst, colors=48):
    tmp = dst + ".tmp.png"
    shutil.copy(src, tmp)
    pq = shutil.which("pngquant") or os.path.join(HERE, ".venv/bin/pngquant")
    if os.path.exists(pq):
        subprocess.run([pq, "--force", "--quality=70-95", "--speed", "1", str(colors),
                        "--output", dst, tmp], check=True)
    else:
        Image.open(tmp).quantize(colors, dither=Image.NONE).save(dst, optimize=True)
    ox = shutil.which("oxipng")
    if ox:
        subprocess.run([ox, "-o", "4", "--strip", "all", dst], check=False)
    os.remove(tmp)


if __name__ == "__main__":
    fetch_data()
    which = sys.argv[1] if len(sys.argv) > 1 else "a"
    for v in ("a", "b"):
        if which in (v, "all"):
            raw = os.path.join(HERE, "cache", f"_raw_v2{v}.png")
            os.makedirs(os.path.dirname(raw), exist_ok=True)
            render(v).save(raw)
            out = PREVIEW if v == CHOSEN else os.path.join(HERE, "cache", f"social-preview-v2{v}.png")
            optimise(raw, out)
            os.remove(raw)
            print(out, os.path.getsize(out))
