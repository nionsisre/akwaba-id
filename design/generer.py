"""Akwaba ID brand assets: mark, wordmark and lockups on a Fibonacci grid, Laterite palette.

Run: python design/generer.py  (needs fontTools and Pillow; IBM Plex Sans, SIL OFL 1.1, for the wordmark).
Writes design/out/svg/*.svg and design/out/png/*.png, favicon.ico and site.webmanifest.
"""
import json, math, pathlib, re, shutil, subprocess
from fontTools.ttLib import TTFont
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.pens.boundsPen import BoundsPen

ICI = pathlib.Path(__file__).resolve().parent
OUT = ICI / "out"
FONTS = pathlib.Path.home() / "Library/Fonts"
PHI = (1 + 5 ** 0.5) / 2

# Laterite palette
CHARCOAL = "#1E1A17"   # warm anthracite
BONE = "#EFE6D8"       # bone
LATERITE = "#C2512E"   # red laterite earth
LATERITE_LIGHT = "#E0714C"  # laterite on dark backgrounds (contrast)


def mark(bg=CHARCOAL, fg=BONE, key=LATERITE, small=False, maskable=False):
    """The A and keyhole on an 89 grid. small: favicon drawing (stroke 13, keyhole 21).
    maskable: full-bleed square, content inside the 80 % safe zone."""
    s, r_key, stem, base = (13, 10.5, 8, 72) if small else (8, 6.5, 13, 72)
    apex, H, B, cx = 17, 55, 55, 44.5
    yc = 61 if small else apex + H / PHI   # small: keyhole lowered so that it clears the thicker legs
    body = (f'<path d="M{cx - B / 2} {base} {cx} {apex} {cx + B / 2} {base}" fill="none" stroke="{fg}" '
            f'stroke-width="{s}" stroke-linejoin="round" stroke-linecap="round"/>'
            f'<circle cx="{cx}" cy="{yc:.3f}" r="{r_key}" fill="{key}"/>'
            f'<path d="M{cx - r_key * 0.38:.3f} {yc + r_key * 0.62:.3f}h{r_key * 0.76:.3f}l{r_key * 0.23:.3f} {stem}'
            f'h{-r_key * 1.22:.3f}z" fill="{key}"/>')
    if maskable == "apple":
        return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 89 89"><rect width="89" height="89" fill="{bg}"/>{body}</svg>')
    if maskable:
        return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 89 89"><rect width="89" height="89" fill="{bg}"/>'
                f'<g transform="translate(8.9 8.9) scale(.8)">{body}</g></svg>')
    rect = f'<rect width="89" height="89" rx="21" fill="{bg}"/>' if bg else ""
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 89 89">{rect}{body}</svg>'


class Mot:
    """Text set in a TrueType font, as SVG path data, scaled so that the cap height equals `cap`."""
    def __init__(self, fichier):
        self.f = TTFont(fichier)
        self.gs = self.f.getGlyphSet()
        self.cmap = self.f.getBestCmap()
        self.cap = self.f["OS/2"].sCapHeight
        self.hmtx = self.f["hmtx"]
        self.kern = self._kern()

    def _kern(self):
        # GPOS pair kerning is not read here; IBM Plex's default spacing is used (declared).
        return {}

    def chemin(self, texte, x0, base, cap):
        k = cap / self.cap
        out, x = [], 0.0
        for ch in texte:
            g = self.cmap[ord(ch)]
            pen = SVGPathPen(self.gs)
            self.gs[g].draw(TransformPen(pen, (k, 0, 0, -k, x0 + x * k, base)))
            out.append(re.sub(r"\d+\.\d+", lambda m: f"{float(m.group()):.2f}".rstrip("0").rstrip("."), pen.getCommands()))
            x += self.hmtx[g][0]
        return " ".join(out), x * k


def lockup(theme="clair", vertical=False):
    word = CHARCOAL if theme == "clair" else BONE
    idc = LATERITE if theme == "clair" else LATERITE_LIGHT
    semi = Mot(FONTS / "IBMPlexSans-SemiBold.ttf")
    bold = Mot(FONTS / "IBMPlexSans-Bold.ttf")
    icon = mark()
    inner = icon.split(">", 1)[1].rsplit("</svg>", 1)[0]
    if not vertical:
        # icon 89 ; gap 21 ; cap height 34 ; word space 13 ; baseline centres the caps on the icon
        cap, gap, sp = 34, 21, 13
        base = (89 + cap) / 2
        p1, w1 = semi.chemin("Akwaba", 89 + gap, base, cap)
        p2, w2 = bold.chemin("ID", 89 + gap + w1 + sp, base, cap)
        W = math.ceil(89 + gap + w1 + sp + w2 + 2)
        return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} 89"><g>{inner}</g>'
                f'<path d="{p1}" fill="{word}"/><path d="{p2}" fill="{idc}"/></svg>')
    # vertical: icon 89 centred, gap 21, cap height 21
    cap, gap, sp = 21, 21, 8
    _, w1 = semi.chemin("Akwaba", 0, 0, cap)
    _, w2 = bold.chemin("ID", 0, 0, cap)
    tw = w1 + sp + w2
    W = math.ceil(max(89, tw) + 2)
    x0 = (W - tw) / 2
    base = 89 + gap + cap
    p1, _ = semi.chemin("Akwaba", x0, base, cap)
    p2, _ = bold.chemin("ID", x0 + w1 + sp, base, cap)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {math.ceil(base + 8)}">'
            f'<g transform="translate({(W - 89) / 2} 0)">{inner}</g>'
            f'<path d="{p1}" fill="{word}"/><path d="{p2}" fill="{idc}"/></svg>')


def social():
    """Repository social preview, 1280 by 640: dark lockup, promise, then what it is built on."""
    W, H = 1280, 640
    reg = Mot(FONTS / "IBMPlexSans-Regular.ttf")
    med = Mot(FONTS / "IBMPlexSans-Medium.ttf")
    logo = lockup("sombre")
    lw = float(re.search(r'viewBox="0 0 ([\d.]+) 89"', logo).group(1))
    k = 2
    inner = logo.split(">", 1)[1].rsplit("</svg>", 1)[0]
    lx, ly = (W - lw * k) / 2, 160
    lignes = []
    for texte, police, cap, base, couleur in (
            ("The identity provider whose authorization is proved.", reg, 30, 420, BONE),
            ("OpenID Connect  \u00b7  Rust  \u00b7  Lean 4  \u00b7  passkeys  \u00b7  post-quantum", med, 21, 492, LATERITE_LIGHT)):
        _, w = police.chemin(texte, 0, 0, cap)
        d, _ = police.chemin(texte, (W - w) / 2, base, cap)
        lignes.append(f'<path d="{d}" fill="{couleur}"/>')
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}"><rect width="{W}" height="{H}" fill="{CHARCOAL}"/>'
            f'<g transform="translate({lx:.2f} {ly}) scale({k})">{inner}</g>{"".join(lignes)}</svg>')


CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"


def png(svg_path, png_path, w, h):
    html = OUT / "_rendu.html"
    html.write_text(f'<!DOCTYPE html><html><body style="margin:0;background:transparent">'
                    f'<img src="{svg_path.resolve().as_uri()}" width="{w}" height="{h}" style="display:block"></body></html>')
    subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=1",
                    "--default-background-color=00000000", f"--window-size={w},{h}", f"--screenshot={png_path}",
                    html.as_uri()], check=True, capture_output=True)


def main():
    sv, pn = OUT / "svg", OUT / "png"
    sv.mkdir(parents=True, exist_ok=True); pn.mkdir(parents=True, exist_ok=True)
    files = {
        "akwaba-id-mark.svg": mark(),
        "akwaba-id-mark-small.svg": mark(small=True),
        "akwaba-id-mark-maskable.svg": mark(maskable=True),
        "akwaba-id-mark-apple.svg": mark(maskable="apple"),
        "akwaba-id-mark-mono-dark.svg": mark(bg=None, fg=CHARCOAL, key=CHARCOAL),
        "akwaba-id-mark-mono-light.svg": mark(bg=None, fg=BONE, key=BONE),
        "akwaba-id-logo.svg": lockup("clair"),
        "akwaba-id-logo-dark.svg": lockup("sombre"),
        "akwaba-id-logo-vertical.svg": lockup("clair", vertical=True),
        "akwaba-id-logo-vertical-dark.svg": lockup("sombre", vertical=True),
    }
    for n, s in files.items():
        (sv / n).write_text(s)
    for sz in (16, 32, 48):
        png(sv / "akwaba-id-mark-small.svg", pn / f"favicon-{sz}.png", sz, sz)
    for sz in (180, 192, 512):
        png(sv / "akwaba-id-mark.svg", pn / f"icon-{sz}.png", sz, sz)
    png(sv / "akwaba-id-mark-maskable.svg", pn / "icon-maskable-512.png", 512, 512)
    png(sv / "akwaba-id-mark-apple.svg", pn / "apple-touch-icon.png", 180, 180)   # opaque, iOS rounds it itself
    for n in ("akwaba-id-logo", "akwaba-id-logo-dark"):
        vb = files[f"{n}.svg"].split('viewBox="0 0 ')[1].split('"')[0].split()
        w, h = int(vb[0]), int(vb[1])
        png(sv / f"{n}.svg", pn / f"{n}.png", w * 4, h * 4)
    from PIL import Image
    (sv / "social-preview.svg").write_text(social())
    png(sv / "social-preview.svg", pn / "social-preview.png", 1280, 640)
    imgs = [Image.open(pn / f"favicon-{s}.png").convert("RGBA") for s in (16, 32, 48)]
    imgs[2].save(OUT / "favicon.ico", sizes=[(16, 16), (32, 32), (48, 48)], append_images=imgs[:2])
    (OUT / "site.webmanifest").write_text(json.dumps({
        "name": "Akwaba ID", "short_name": "Akwaba ID", "theme_color": CHARCOAL, "background_color": CHARCOAL,
        "icons": [{"src": "icon-192.png", "sizes": "192x192", "type": "image/png"},
                  {"src": "icon-512.png", "sizes": "512x512", "type": "image/png"},
                  {"src": "icon-maskable-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"}]},
        indent=1))
    (OUT / "_rendu.html").unlink()
    serveur(files)


def serveur(files):
    """Assets embedded in the server binary (crates/server/assets)."""
    dst = ICI.parent / "crates/server/assets"
    dst.mkdir(exist_ok=True)
    # Inline logo for the pages: colours come from CSS classes, so it follows the light and dark themes.
    logo = files["akwaba-id-logo.svg"]
    logo = logo.replace('<svg xmlns="http://www.w3.org/2000/svg"',
                        '<svg xmlns="http://www.w3.org/2000/svg" class="logo" role="img" aria-label="Akwaba ID"', 1)
    logo = logo.replace(f'fill="{CHARCOAL}"/><path d="M17', 'class="tile"/><path d="M17', 1)
    logo = logo.replace(f'stroke="{BONE}"', 'class="roof"', 1)
    head, word = logo.split("</g>", 1)
    word = word.replace(f'fill="{CHARCOAL}"', 'class="word"').replace(f'fill="{LATERITE}"', 'class="id"')
    head = head.replace(f'fill="{LATERITE}"', 'class="key"')
    (dst / "logo.svg").write_text(head + "</g>" + word)
    (dst / "icon.svg").write_text(files["akwaba-id-mark-small.svg"])
    shutil.copy(OUT / "favicon.ico", dst / "favicon.ico")
    shutil.copy(OUT / "png/apple-touch-icon.png", dst / "apple-touch-icon.png")


if __name__ == "__main__":
    main()
