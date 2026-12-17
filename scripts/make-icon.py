"""Pwnix Analyzer icon: a trace (lines of code) with the time cursor through it. Lines left of
the cursor (already run) are bright, the rest dim. Writes desktop/icon/icon.svg, icon.png,
icon.ico and web/public/favicon.svg. Run: python scripts/make-icon.py"""

import os
from PIL import Image, ImageDraw

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "desktop", "icon")

# geometry on a 64-unit grid
TILE = (2, 2, 62, 62, 13)
TOP, BOTTOM = (0x2c, 0x3d, 0x5c), (0x14, 0x1a, 0x26)
BARS = [(12, 16, 40), (12, 26, 30), (12, 36, 44), (12, 46, 17)]    # x, y, length; height 5
BAR_H = 5
LIT, DIM = (0xe6, 0xec, 0xf5), (0x6b, 0x78, 0x8f)
CUR_X, CUR_TOP, CUR_BOTTOM, CUR_W = 34, 12, 56, 3.5
ACCENT = (0x37, 0x94, 0xff)


def svg():
    bars_lit = "".join('<rect x="%d" y="%d" width="%d" height="%d" rx="2.5"/>' % (x, y, w, BAR_H) for x, y, w in BARS)
    return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="g" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#%02x%02x%02x"/><stop offset="1" stop-color="#%02x%02x%02x"/>
    </linearGradient>
    <clipPath id="past"><rect x="0" y="0" width="%g" height="64"/></clipPath>
    <clipPath id="future"><rect x="%g" y="0" width="64" height="64"/></clipPath>
  </defs>
  <rect x="2" y="2" width="60" height="60" rx="13" fill="url(#g)"/>
  <g fill="#%02x%02x%02x" clip-path="url(#future)">%s</g>
  <g fill="#%02x%02x%02x" clip-path="url(#past)">%s</g>
  <rect x="%g" y="%d" width="%g" height="%d" rx="1.5" fill="#%02x%02x%02x"/>
  <path d="M %g 7 H %g L %g 14.5 Z" fill="#%02x%02x%02x"/>
</svg>
""" % (*TOP, *BOTTOM, CUR_X, CUR_X, *DIM, bars_lit, *LIT, bars_lit,
       CUR_X - CUR_W / 2, CUR_TOP, CUR_W, CUR_BOTTOM - CUR_TOP, *ACCENT,
       CUR_X - 6, CUR_X + 6, CUR_X, *ACCENT)


def render(size):
    ss = 8
    S = size * ss
    k = S / 64.0
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    # tile with a vertical gradient
    grad = Image.new("RGBA", (S, S))
    gd = ImageDraw.Draw(grad)
    for y in range(S):
        f = y / (S - 1)
        gd.line([(0, y), (S, y)], fill=tuple(int(TOP[i] + (BOTTOM[i] - TOP[i]) * f) for i in range(3)) + (255,))
    mask = Image.new("L", (S, S), 0)
    x0, y0, x1, y1, r = TILE
    ImageDraw.Draw(mask).rounded_rectangle([x0 * k, y0 * k, x1 * k, y1 * k], radius=r * k, fill=255)
    img.paste(grad, (0, 0), mask)
    d = ImageDraw.Draw(img)
    cut = CUR_X * k
    for x, y, w in BARS:
        box = [x * k, y * k, (x + w) * k, (y + BAR_H) * k]
        layer = Image.new("RGBA", (S, S), (0, 0, 0, 0))
        ImageDraw.Draw(layer).rounded_rectangle(box, radius=2.5 * k, fill=DIM + (255,))
        lit = Image.new("RGBA", (S, S), (0, 0, 0, 0))
        ImageDraw.Draw(lit).rounded_rectangle(box, radius=2.5 * k, fill=LIT + (255,))
        lit = lit.crop((0, 0, int(cut), S))
        layer.paste(lit, (0, 0), lit)
        img.alpha_composite(layer)
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([(CUR_X - CUR_W / 2) * k, CUR_TOP * k, (CUR_X + CUR_W / 2) * k, CUR_BOTTOM * k],
                        radius=1.5 * k, fill=ACCENT + (255,))
    d.polygon([((CUR_X - 6) * k, 7 * k), ((CUR_X + 6) * k, 7 * k), (CUR_X * k, 14.5 * k)], fill=ACCENT + (255,))
    return img.resize((size, size), Image.LANCZOS)


def main():
    os.makedirs(OUT, exist_ok=True)
    s = svg()
    with open(os.path.join(OUT, "icon.svg"), "w") as f:
        f.write(s)
    pub = os.path.join(ROOT, "web", "public")
    os.makedirs(pub, exist_ok=True)
    with open(os.path.join(pub, "favicon.svg"), "w") as f:
        f.write(s)
    big = render(512)
    big.save(os.path.join(OUT, "icon.png"))
    sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
    imgs = [render(n) for n in sizes]
    imgs[-1].save(os.path.join(OUT, "icon.ico"), sizes=[(n, n) for n in sizes], append_images=imgs[:-1])
    print("wrote", OUT)


if __name__ == "__main__":
    main()
