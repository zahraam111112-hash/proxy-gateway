#!/usr/bin/env python3
"""Generate the ProxGate app icon (assets/proxgate.png + assets/proxgate.ico).

A dark rounded square with a glowing shield and a fast lightning/route glyph
in the teal→sky palette used by the UI. Drawn at 1024px and downsampled for
crisp edges on every Windows icon size.
"""
from __future__ import annotations

import math
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageChops

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "assets"

SHIELD = [
    (512, 138), (772, 232), (772, 512),
    (704, 676), (512, 884), (320, 676),
    (252, 512), (252, 232),
]
BOLT = [
    (574, 278), (366, 548), (498, 548), (432, 772),
    (676, 468), (534, 468), (604, 278),
]


def vertical_gradient(size: int, top: tuple, bottom: tuple) -> Image.Image:
    img = Image.new("RGBA", (size, size))
    px = img.load()
    for y in range(size):
        t = y / (size - 1)
        color = tuple(int(top[i] + (bottom[i] - top[i]) * t) for i in range(4))
        for x in range(size):
            px[x, y] = color
    return img


def diagonal_gradient(size: int, a: tuple, b: tuple, c: tuple) -> Image.Image:
    img = Image.new("RGBA", (size, size))
    px = img.load()
    for y in range(size):
        for x in range(size):
            t = (x + y) / (2.0 * (size - 1))
            if t < 0.5:
                u = t / 0.5
                color = tuple(int(a[i] + (b[i] - a[i]) * u) for i in range(4))
            else:
                u = (t - 0.5) / 0.5
                color = tuple(int(b[i] + (c[i] - b[i]) * u) for i in range(4))
            px[x, y] = color
    return img


def build(size: int = 1024) -> Image.Image:
    # Workspace at requested size (designed on 1024 coordinates)
    S = size
    scale = S / 1024.0
    canvas = Image.new("RGBA", (S, S), (0, 0, 0, 0))

    def sc(points):
        return [(x * scale, y * scale) for x, y in points]

    # --- outer rounded square with dark diagonal gradient
    mask = Image.new("L", (S, S), 0)
    pad = int(24 * scale)
    radius = int(228 * scale)
    ImageDraw.Draw(mask).rounded_rectangle((pad, pad, S - pad, S - pad), radius=radius, fill=255)
    bg = diagonal_gradient(S, (16, 48, 62, 255), (10, 25, 37, 255), (6, 11, 18, 255))
    canvas.paste(bg, (0, 0), mask)

    # subtle inner border
    border = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    bd = ImageDraw.Draw(border)
    inset = int(50 * scale)
    bd.rounded_rectangle((inset, inset, S - inset, S - inset), radius=int(204 * scale),
                         outline=(45, 212, 191, 48), width=max(1, int(6 * scale)))
    canvas = Image.alpha_composite(canvas, Image.composite(border, Image.new("RGBA", (S, S), (0, 0, 0, 0)), mask))

    # ambient glow behind shield
    glow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    gd.polygon(sc([(512, 170), (740, 255), (740, 505), (678, 650), (512, 830), (346, 650), (284, 505), (284, 255)]),
               fill=(45, 212, 191, 90))
    glow = glow.filter(ImageFilter.GaussianBlur(int(46 * scale)))
    canvas = Image.alpha_composite(canvas, Image.composite(glow, Image.new("RGBA", (S, S), (0, 0, 0, 0)), mask))

    # shield fill gradient clipped to polygon
    shield_mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(shield_mask).polygon(sc(SHIELD), fill=255)
    shield_bg = vertical_gradient(S, (20, 58, 70, 255), (8, 19, 30, 255))
    shield_layer = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    shield_layer.paste(shield_bg, (0, 0), shield_mask)
    canvas = Image.alpha_composite(canvas, shield_layer)

    # shield outline: soft outer glow + crisp gradient stroke
    outline = Image.new("L", (S, S), 0)
    od = ImageDraw.Draw(outline)
    od.line(sc(SHIELD + [SHIELD[0]]), fill=255, width=max(2, int(22 * scale)), joint="curve")
    outline_glow = outline.filter(ImageFilter.GaussianBlur(int(18 * scale)))
    grad_teal = Image.new("RGBA", (S, S))
    grad_teal.putalpha(outline)
    stroke_gradient = diagonal_gradient(S, (94, 234, 212, 255), (45, 212, 191, 255), (56, 189, 248, 255))
    stroke_gradient.putalpha(outline)
    glow_col = Image.new("RGBA", (S, S), (45, 212, 191, 0))
    glow_col.putalpha(outline_glow.point(lambda v: int(v * 0.55)))
    canvas = Image.alpha_composite(canvas, glow_col)
    canvas = Image.alpha_composite(canvas, stroke_gradient)

    # lightning glyph with glow
    bolt_glow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(bolt_glow).polygon(sc(BOLT), fill=(56, 189, 248, 160))
    bolt_glow = bolt_glow.filter(ImageFilter.GaussianBlur(int(26 * scale)))
    canvas = Image.alpha_composite(canvas, bolt_glow)

    bolt_mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(bolt_mask).polygon(sc(BOLT), fill=255)
    bolt_grad = vertical_gradient(S, (236, 255, 251, 255), (56, 189, 248, 255))
    bolt_grad.putalpha(bolt_mask)
    canvas = Image.alpha_composite(canvas, bolt_grad)

    # small glossy highlight on upper-left corner
    gloss = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    gld = ImageDraw.Draw(gloss)
    gld.ellipse((int(70 * scale), int(40 * scale), int(600 * scale), int(330 * scale)),
                fill=(255, 255, 255, 18))
    gloss = gloss.filter(ImageFilter.GaussianBlur(int(30 * scale)))
    canvas = Image.alpha_composite(canvas, Image.composite(gloss, Image.new("RGBA", (S, S), (0, 0, 0, 0)), mask))

    # keep outermost corners transparent
    final_mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(final_mask).rounded_rectangle((pad, pad, S - pad, S - pad), radius=radius, fill=255)
    out = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    out.paste(canvas, (0, 0), final_mask)
    return out


def main() -> int:
    ASSETS.mkdir(parents=True, exist_ok=True)
    master = build(1024)
    png = master.resize((512, 512), Image.LANCZOS)
    png.save(ASSETS / "proxgate.png", format="PNG", optimize=True)
    ico = master.resize((256, 256), Image.LANCZOS)
    ico.save(ASSETS / "proxgate.ico", format="ICO",
             sizes=[(16, 16), (20, 20), (24, 24), (32, 32), (40, 40), (48, 48),
                    (64, 64), (128, 128), (256, 256)])
    print("wrote", ASSETS / "proxgate.png", ASSETS / "proxgate.ico")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
