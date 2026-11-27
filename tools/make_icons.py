"""Generates assets/icon.ico, assets/icon-active.ico and assets/logo.png.

The mark: a velvet tile with two brass stanchions and a rope between them.
The "active" variant adds a bright status dot for the tray.
Run:  python tools/make_icons.py
"""
from pathlib import Path
from PIL import Image, ImageDraw, ImageFilter

ROOT = Path(__file__).resolve().parent.parent
S = 1024  # supersampled canvas

VELVET_TOP = (196, 38, 72)
VELVET_BOT = (104, 14, 42)
BRASS = (240, 192, 92)
BRASS_DARK = (176, 122, 40)
ROPE = (255, 232, 178)


def lerp(a, b, t):
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


def tile():
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    grad = Image.new("RGBA", (S, S))
    gd = ImageDraw.Draw(grad)
    for y in range(S):
        gd.line([(0, y), (S, y)], fill=lerp(VELVET_TOP, VELVET_BOT, y / S) + (255,))
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).rounded_rectangle([40, 40, S - 40, S - 40], radius=220, fill=255)
    img.paste(grad, (0, 0), mask)
    # soft top sheen
    sheen = Image.new("L", (S, S), 0)
    ImageDraw.Draw(sheen).ellipse([-200, -620, S + 200, 430], fill=46)
    sheen = Image.composite(sheen, Image.new("L", (S, S), 0), mask).filter(ImageFilter.GaussianBlur(30))
    img = Image.composite(Image.new("RGBA", (S, S), (255, 255, 255, 255)), img, sheen)
    img.putalpha(mask)
    return img


def stanchions(d: ImageDraw.ImageDraw):
    for cx in (290, 734):
        # pole
        d.rounded_rectangle([cx - 34, 330, cx + 34, 790], radius=30, fill=BRASS)
        d.rectangle([cx + 6, 340, cx + 30, 780], fill=BRASS_DARK)
        # ball top
        d.ellipse([cx - 78, 222, cx + 78, 378], fill=BRASS)
        d.ellipse([cx - 44, 248, cx + 6, 298], fill=(255, 236, 190))
        # base
        d.rounded_rectangle([cx - 120, 770, cx + 120, 836], radius=32, fill=BRASS)
    # rope: a sagging catenary between the two ball tops
    pts = []
    for i in range(0, 401):
        t = i / 400
        x = 290 + (734 - 290) * t
        y = 320 + 230 * (1 - (2 * t - 1) ** 2)
        pts.append((x, y))
    for p in pts:
        d.ellipse([p[0] - 36, p[1] - 36, p[0] + 36, p[1] + 36], fill=ROPE)


def make(active: bool) -> Image.Image:
    img = tile()
    d = ImageDraw.Draw(img)
    stanchions(d)
    if active:
        r = 170
        cx, cy = S - 190, S - 190
        d.ellipse([cx - r - 34, cy - r - 34, cx + r + 34, cy + r + 34], fill=(20, 17, 23, 255))
        d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=(61, 220, 132, 255))
    return img


def save_ico(img: Image.Image, path: Path):
    sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
    frames = [img.resize((s, s), Image.LANCZOS) for s in sizes]
    frames[-1].save(path, format="ICO", sizes=[(s, s) for s in sizes], append_images=frames[:-1])


if __name__ == "__main__":
    assets = ROOT / "assets"
    assets.mkdir(exist_ok=True)
    base = make(False)
    save_ico(base, assets / "icon.ico")
    save_ico(make(True), assets / "icon-active.ico")
    base.resize((256, 256), Image.LANCZOS).save(assets / "logo.png")
    print("icons written to", assets)
