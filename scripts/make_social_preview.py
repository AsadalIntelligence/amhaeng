"""Generate the GitHub social preview for amhaeng.

Reproducible: one seed, Pillow, and numpy. No network.

Brand
  background  #0B0B0C
  text        #F4F3EF
  accent      #58111A

The picture is mostly empty black, with a soft wine-colored ink wash
and a sparse graph on the right. Run: python scripts/make_social_preview.py
"""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFilter, ImageFont

WIDTH = 1280
HEIGHT = 640
SEED = 20261208
PADDING = 72

BG = (0x0B, 0x0B, 0x0C)
INK = (0xF4, 0xF3, 0xEF)
WINE = (0x58, 0x11, 0x1A)

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / ".github" / "social-preview.png"

# Hand-placed so the graph stays sparse and clear of the type.
# Coordinates are in the 1280x640 frame, inset past the 40px safe margin.
NODES: list[tuple[float, float]] = [
    (1044, 124),
    (902, 184),
    (1172, 196),
    (1008, 268),
    (824, 318),
    (1196, 332),
    (948, 398),
    (1112, 374),
    (1032, 492),
    (868, 534),
    (1172, 514),
    (1224, 156),
    (990, 572),
]
EDGES: list[tuple[int, int]] = [
    (0, 1),
    (0, 2),
    (1, 3),
    (2, 3),
    (3, 6),
    (4, 6),
    (6, 7),
    (7, 5),
    (2, 5),
    (6, 8),
    (8, 9),
    (8, 10),
    (7, 8),
]
ACCENT_NODES = {0, 3, 8}

FONT_CANDIDATES = {
    "serif": [
        "/usr/share/fonts/truetype/noto/NotoSerif-Regular.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSerif-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf",
    ],
    "serif-italic": [
        "/usr/share/fonts/truetype/noto/NotoSerif-Italic.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSerif-Italic.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSerif-Italic.ttf",
    ],
    "sans": [
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ],
    "mono": [
        "/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Regular.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    ],
}


def mix(a: tuple[int, int, int], b: tuple[int, int, int], t: float) -> tuple[int, int, int]:
    return tuple(int(round(a[i] + (b[i] - a[i]) * t)) for i in range(3))


def load_font(kind: str, size: int) -> ImageFont.FreeTypeFont:
    for path in FONT_CANDIDATES[kind]:
        if Path(path).is_file():
            return ImageFont.truetype(path, size=size)
    raise SystemExit(f"no font for {kind}; looked in {FONT_CANDIDATES[kind]}")


def _brush(mask: np.ndarray, x: np.ndarray, y: np.ndarray) -> None:
    """One broken horizontal stroke, faint enough to read as a dry brush."""
    steps = 64
    ts = np.linspace(0.0, 1.0, steps)
    xs = 780 + 430 * ts + np.sin(ts * np.pi) * 16
    ys = 168 + 70 * ts + np.sin(ts * np.pi * 2.0) * 8
    pressure = np.sin(ts * np.pi) ** 0.65
    pressure[(ts > 0.38) & (ts < 0.47)] *= 0.05
    pressure[(ts > 0.70) & (ts < 0.77)] *= 0.15
    acc = np.zeros_like(mask)
    for i in range(steps):
        p = float(pressure[i])
        if p < 0.05:
            continue
        rx = 26.0 * (0.4 + 0.8 * p)
        ry = max(2.5, rx * 0.38)
        acc += np.exp(-((((x - xs[i]) / rx) ** 2) + (((y - ys[i]) / ry) ** 2))) * p
    mask += np.clip(acc / 5.5, 0.0, 1.0) * 0.16


def ink_alpha(rng: np.random.Generator) -> np.ndarray:
    """Wine wash and a dry brush on the right. The type sits on flat black."""
    y, x = np.mgrid[0:HEIGHT, 0:WIDTH]
    x = x.astype(np.float32)
    y = y.astype(np.float32)
    mask = np.zeros((HEIGHT, WIDTH), dtype=np.float32)

    blooms = (
        (1020, 210, 340, 200, 0.56, 2.4),
        (900, 470, 210, 130, 0.32, 5.1),
        (1188, 96, 170, 120, 0.24, 1.2),
    )
    for cx, cy, rx, ry, amp, phase in blooms:
        nx = (x - cx) / rx
        ny = (y - cy) / ry
        ang = np.arctan2(ny, nx)
        wobble = 1.0 + 0.20 * np.sin(2.6 * ang + phase) + 0.09 * np.sin(5.2 * ang - phase)
        r2 = (nx / wobble) ** 2 + (ny / wobble) ** 2
        mask += np.exp(-r2 * 1.45) * amp

    _brush(mask, x, y)

    noise = rng.random((HEIGHT // 8, WIDTH // 8), dtype=np.float32)
    grain = Image.fromarray((noise * 255).astype(np.uint8), mode="L")
    grain = grain.resize((WIDTH, HEIGHT), Image.Resampling.BICUBIC)
    grain = grain.filter(ImageFilter.GaussianBlur(radius=5))
    n = np.asarray(grain).astype(np.float32) / 255.0
    mask *= 0.82 + 0.18 * n

    # Mottled rim, like ink bleeding into paper. The middle of the wash stays quiet.
    rim_src = rng.random((HEIGHT // 5, WIDTH // 5), dtype=np.float32)
    rim = Image.fromarray((rim_src * 255).astype(np.uint8), mode="L")
    rim = rim.resize((WIDTH, HEIGHT), Image.Resampling.BICUBIC)
    rim = rim.filter(ImageFilter.GaussianBlur(radius=1.4))
    hn = np.asarray(rim).astype(np.float32) / 255.0
    edge = np.clip(mask * 3.2, 0.0, 1.0) * (1.0 - np.clip((mask - 0.12) * 2.4, 0.0, 1.0))
    mask *= np.clip(1.0 - edge * (hn - 0.5) * 0.85, 0.35, 1.25)

    mist = np.exp(-((y - 300.0) / 190.0) ** 2) * np.clip((x - 720.0) / 380.0, 0.0, 1.0)
    mask += mist * 0.045

    fade = np.clip((x - 720.0) / 160.0, 0.0, 1.0)
    return np.clip(mask * fade, 0.0, 1.0)


def paint_ground(rng: np.random.Generator) -> Image.Image:
    alpha = ink_alpha(rng)
    img = np.empty((HEIGHT, WIDTH, 3), dtype=np.float32)
    img[:] = BG
    wine = np.array(WINE, dtype=np.float32)
    a = (alpha * 0.88)[..., None]
    img = img * (1.0 - a) + wine * a

    # A whisper of warm gray in the wash, so the stain is not a flat fill.
    y, x = np.mgrid[0:HEIGHT, 0:WIDTH]
    fog = np.exp(-((y - 240.0) / 200.0) ** 2) * np.exp(-((x - 1040.0) / 280.0) ** 2)
    fog = (fog * 0.045).astype(np.float32)
    ink = np.array(INK, dtype=np.float32)
    img = img * (1.0 - fog[..., None]) + ink * fog[..., None]

    # Fine grain only where there is wash, so the flat black still compresses.
    grain = rng.normal(0.0, 1.15, size=(HEIGHT, WIDTH)).astype(np.float32) * np.clip(alpha * 1.4, 0.0, 1.0)
    img = np.clip(img + grain[..., None], 0, 255)
    return Image.fromarray(img.astype(np.uint8), mode="RGB")


def paint_graph(base: Image.Image) -> Image.Image:
    """Thin topology, drawn at 2x so the lines stay smooth when scaled down."""
    scale = 2
    layer = Image.new("RGBA", (WIDTH * scale, HEIGHT * scale), (0, 0, 0, 0))
    draw = ImageDraw.Draw(layer)
    line = mix(WINE, INK, 0.48)
    line_dim = mix(WINE, INK, 0.30)
    node = mix(WINE, INK, 0.62)
    accent = mix(WINE, INK, 0.70)

    def p(pt: tuple[float, float]) -> tuple[float, float]:
        return (pt[0] * scale, pt[1] * scale)

    for i, j in EDGES:
        a = NODES[i]
        b = NODES[j]
        span = ((a[0] - b[0]) ** 2 + (a[1] - b[1]) ** 2) ** 0.5
        color = line if span < 230 else line_dim
        draw.line([p(a), p(b)], fill=(*color, 150), width=2)

    for idx, (x, y) in enumerate(NODES):
        isolated = idx >= 11
        radius = 2.2 if isolated else (4.6 if idx in ACCENT_NODES else 3.1)
        r = radius * scale
        cx, cy = p((x, y))
        fill = (*accent, 210) if idx in ACCENT_NODES else (*node, 150 if isolated else 185)
        draw.ellipse((cx - r, cy - r, cx + r, cy + r), fill=fill)

    small = layer.resize((WIDTH, HEIGHT), Image.Resampling.LANCZOS)
    return Image.alpha_composite(base.convert("RGBA"), small).convert("RGB")


def ink_bounds(
    text: str,
    font: ImageFont.FreeTypeFont,
    tracking: float,
) -> tuple[float, float, float, float]:
    """Bounds relative to a baseline at y=0 and a left origin at x=0."""
    cursor = 0.0
    left = top = right = bottom = 0.0
    for i, ch in enumerate(text):
        bbox = font.getbbox(ch, anchor="ls")
        gl, gt = cursor + bbox[0], float(bbox[1])
        gr, gb = cursor + bbox[2], float(bbox[3])
        if i == 0:
            left, top, right, bottom = gl, gt, gr, gb
        else:
            left, top = min(left, gl), min(top, gt)
            right, bottom = max(right, gr), max(bottom, gb)
        cursor += font.getlength(ch) + tracking
    return left, top, right, bottom


def draw_tracked(
    draw: ImageDraw.ImageDraw,
    x: float,
    baseline: float,
    text: str,
    font: ImageFont.FreeTypeFont,
    fill: tuple[int, int, int],
    tracking: float,
) -> tuple[float, float, float, float]:
    cursor = x
    for ch in text:
        draw.text((cursor, baseline), ch, font=font, fill=fill, anchor="ls")
        cursor += font.getlength(ch) + tracking
    gl, gt, gr, gb = ink_bounds(text, font, tracking)
    return x + gl, baseline + gt, x + gr, baseline + gb


def paint_text(img: Image.Image) -> tuple[Image.Image, tuple[float, float, float, float]]:
    draw = ImageDraw.Draw(img)
    kicker_font = load_font("sans", 16)
    title_font = load_font("serif", 108)
    tag_font = load_font("serif-italic", 30)
    cmd_font = load_font("mono", 16)

    kicker = "ASADAL Intelligence"
    title = "amhaeng"
    tag = "Verify the claim, not the accent."
    cmd = "uvx amhaeng"

    k_box = ink_bounds(kicker, kicker_font, 1.8)
    t_box = ink_bounds(title, title_font, 0.6)
    g_box = ink_bounds(tag, tag_font, 0.15)
    c_box = ink_bounds(cmd, cmd_font, 0.3)

    gap_kicker = 20
    gap_rule = 18
    rule_h = 2
    gap_tag = 18
    gap_cmd = 30
    block_h = (
        (k_box[3] - k_box[1])
        + gap_kicker
        + (t_box[3] - t_box[1])
        + gap_rule
        + rule_h
        + gap_tag
        + (g_box[3] - g_box[1])
        + gap_cmd
        + (c_box[3] - c_box[1])
    )
    top = max(float(PADDING), (HEIGHT - block_h) / 2 - 8)
    x = 88.0

    kicker_baseline = top - k_box[1]
    title_baseline = kicker_baseline + k_box[3] + gap_kicker - t_box[1]
    rule_top = title_baseline + t_box[3] + gap_rule
    tag_baseline = rule_top + rule_h + gap_tag - g_box[1]
    cmd_baseline = tag_baseline + g_box[3] + gap_cmd - c_box[1]

    quiet = mix(BG, INK, 0.74)
    rose = mix(WINE, INK, 0.58)
    boxes = [
        draw_tracked(draw, x, kicker_baseline, kicker, kicker_font, quiet, 1.8),
        draw_tracked(draw, x, title_baseline, title, title_font, INK, 0.6),
    ]
    draw.rectangle((x, rule_top, x + 52, rule_top + rule_h), fill=rose)
    boxes.append((x, rule_top, x + 52, rule_top + rule_h))
    boxes.append(draw_tracked(draw, x, tag_baseline, tag, tag_font, INK, 0.15))
    boxes.append(draw_tracked(draw, x, cmd_baseline, cmd, cmd_font, rose, 0.3))

    left = min(b[0] for b in boxes)
    ink_top = min(b[1] for b in boxes)
    right = max(b[2] for b in boxes)
    bottom = max(b[3] for b in boxes)
    return img, (left, ink_top, right, bottom)


def assert_frame(box: tuple[float, float, float, float]) -> None:
    left, top, right, bottom = box
    if left < 40 or top < 40 or right > WIDTH - 40 or bottom > HEIGHT - 40:
        raise SystemExit(f"text leaves the 40px safe area: {box}")
    for x, y in NODES:
        if x < 40 or y < 40 or x > WIDTH - 40 or y > HEIGHT - 40:
            raise SystemExit(f"node leaves the 40px safe area: {(x, y)}")
    if right > 760:
        raise SystemExit(f"text collides with the graph: right edge {right}")


def main() -> None:
    rng = np.random.default_rng(SEED)
    img = paint_ground(rng)
    img = paint_graph(img)
    img, box = paint_text(img)
    assert_frame(box)
    if img.size != (WIDTH, HEIGHT):
        raise SystemExit(f"unexpected size {img.size}")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    img.save(OUT, format="PNG", optimize=True)
    size = OUT.stat().st_size
    if size >= 1_000_000:
        raise SystemExit(f"{OUT} is {size} bytes, over the 1 MB limit")
    print(f"wrote {OUT} {WIDTH}x{HEIGHT} {size} bytes text_box={tuple(round(v, 1) for v in box)}")


if __name__ == "__main__":
    sys.exit(main())
