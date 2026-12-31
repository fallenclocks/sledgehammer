#!/usr/bin/env python3
"""Draws the logo, banner and diagrams of README.md as SVG files in docs/art.

All of it is drawn here from plain shapes: no font files, no pictures and nothing from a
game. The banner and the logo have their own background and suit both GitHub themes. Each
diagram is written twice, for the light and for the dark theme.

Usage: python3 scripts/readme-art.py     (run from the repository root)
"""

import math
import random
from pathlib import Path
from xml.sax.saxutils import escape

OUT = Path(__file__).resolve().parent.parent / "docs" / "art"
SANS = "-apple-system,BlinkMacSystemFont,'Segoe UI','Noto Sans',Helvetica,Arial,sans-serif"
MONO = "ui-monospace,SFMono-Regular,'SF Mono',Menlo,Consolas,'Liberation Mono',monospace"

LIGHT = {
    "ink": "#1f2328", "soft": "#59636e", "card": "#ffffff", "line": "#d1d9e0",
    "panel": "#f6f8fa", "ember": "#d9541e", "ember_bg": "#fff1ea", "ember_line": "#f0b89d",
    "steel": "#3d5a80", "steel_bg": "#edf3fa", "steel_line": "#b3c7de", "rest": "#d1d9e0",
}
DARK = {
    "ink": "#f0f6fc", "soft": "#9198a1", "card": "#0d1117", "line": "#3d444d",
    "panel": "#151b23", "ember": "#ff7a3d", "ember_bg": "#2b1810", "ember_line": "#7a3d20",
    "steel": "#8fb4dc", "steel_bg": "#131f2e", "steel_line": "#34506e", "rest": "#3d444d",
}

# --- the wordmark -----------------------------------------------------------------------
# Letters as strokes on a grid 3 wide and 5 high (M is 4 wide), with cut corners.
GLYPHS = {
    "S": (3, "M3.5 0H.8L0 .8V1.7L.8 2.5H2.2L3 3.3V4.2L2.2 5H-.5"),
    "L": (3, "M0 -.7V5H3.5"),
    "E": (3, "M3.5 0H0V5H3.5M0 2.5H3"),
    "D": (3, "M0 0H2.2L3 .8V4.2L2.2 5H0Z"),
    "G": (3, "M3.5 0H.8L0 .8V4.2L.8 5H3V2.6H1.6"),
    "H": (3, "M0 -.7V5.7M3 -.7V5.7M0 2.5H3"),
    "A": (3, "M0 5.7V.8L.8 0H2.2L3 .8V5.7M0 3.2H3"),
    "M": (4, "M0 5.7V0H.5L2 2.4L3.5 0H4V5.7"),
    "R": (3, "M0 5.7V0H2.2L3 .8V2.1L2.2 2.9H0M1.6 2.9L3 5.7"),
}


def wordmark(x, y, width, color):
    word, gap = "SLEDGEHAMMER", 2.35
    units = sum(GLYPHS[c][0] + gap for c in word) - gap + 1.4
    s = width / units
    parts, at = [], 0.7
    for c in word:
        w, d = GLYPHS[c]
        parts.append(f'<path transform="translate({at:.2f} .7)" d="{d}"/>')
        at += w + gap
    return (f'<g transform="translate({x} {y}) scale({s:.4f})" fill="none" stroke="{color}" '
            f'stroke-width="1.4" stroke-linejoin="miter">{"".join(parts)}</g>')


# --- the mark: a hammer that breaks a block of bytes open -----------------------------------
DEFS = """<defs>
<linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#1b212b"/><stop offset="1" stop-color="#0c0f14"/></linearGradient>
<linearGradient id="steel" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#f4f7fa"/><stop offset=".5" stop-color="#b9c4d0"/><stop offset="1" stop-color="#7d8a99"/></linearGradient>
<linearGradient id="grip" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#5b6675"/><stop offset="1" stop-color="#39424e"/></linearGradient>
<linearGradient id="hot" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ffc24b"/><stop offset="1" stop-color="#f4511e"/></linearGradient>
<radialGradient id="glow"><stop offset="0" stop-color="#ff7a2e" stop-opacity=".55"/><stop offset="1" stop-color="#ff7a2e" stop-opacity="0"/></radialGradient>
</defs>"""


def hammer():
    """Head around 0,0 with its face to the left, handle down."""
    return ('<rect x="-9" y="20" width="18" height="150" rx="5" fill="url(#grip)"/>'
            '<path d="M-9 118h18M-9 130h18M-9 142h18M-9 154h18" stroke="#ff7a3d" stroke-width="4"/>'
            '<path d="M-50 -30H50L60 -20V20L50 30H-50Z" fill="url(#steel)"/>'
            '<path d="M-50 -30H-62L-68 -24V24L-62 30H-50Z" fill="url(#hot)"/>'
            '<path d="M-14 -30H14V30H-14Z" fill="#fff" opacity=".28"/>')


def cell(x, y, size, fill, opacity=1.0, turn=0):
    t = f' transform="rotate({turn} {x + size / 2:.1f} {y + size / 2:.1f})"' if turn else ""
    o = f' opacity="{opacity:.2f}"' if opacity < 1 else ""
    return f'<rect x="{x:.1f}" y="{y:.1f}" width="{size}" height="{size}" rx="{size * .2:.1f}" fill="{fill}"{o}{t}/>'


HOT = ["#ffd166", "#ff9f45", "#ff7a3d", "#e2521c"]


def mark():
    """The logo, 240 by 240."""
    out = ['<circle cx="72" cy="150" r="86" fill="url(#glow)"/>']
    for row in range(3):
        for col in range(6):
            x, y = 24 + col * 25, 158 + row * 25
            d = math.hypot(x + 10 - 78, y - 158)
            fill = HOT[min(3, int(d / 17))] if d < 62 else "#3a4554"
            if (row, col) in ((0, 1), (0, 2)):
                continue  # knocked out by the blow
            out.append(cell(x, y, 20, fill))
    for x, y, size, fill, turn in ((22, 116, 16, HOT[1], 24), (40, 88, 11, HOT[0], 50),
                                   (12, 84, 8, HOT[2], 15), (112, 136, 12, HOT[2], 35)):
        out.append(cell(x, y, size, fill, 1, turn))
    out.append(f'<g transform="translate(118 92) rotate(-52)">{hammer()}</g>')
    return "".join(out)


def logo():
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 240 240" role="img" aria-label="Sledgehammer logo">'
            f'{DEFS}<rect width="240" height="240" rx="52" fill="url(#bg)"/>{mark()}</svg>\n')


def banner():
    w, h = 1280, 400
    rnd = random.Random(7)
    grid = []
    # A field of bytes: dim, and lit around the place where the hammer lands.
    hit = (930, 292)
    for row in range(17):
        for col in range(54):
            x, y = 4 + col * 24, -2 + row * 24
            d = math.hypot(x - hit[0], y - hit[1])
            if d < 40 or (870 < x < 1096 and y > 250):
                continue  # the logo's own block stands here
            glow = max(0.0, 1 - d / 330)
            if rnd.random() < glow ** 2 * .75:
                grid.append(cell(x, y, 16, HOT[min(3, int(d / 75))], .25 + .5 * glow))
            else:
                grid.append(cell(x, y, 16, "#8fa3b8", .025 + rnd.random() * .05))
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" role="img" '
            'aria-label="Sledgehammer: find how a game works, hook it safely, survive its patches">'
            f'{DEFS}<clipPath id="r"><rect width="{w}" height="{h}" rx="20"/></clipPath>'
            '<linearGradient id="fade"><stop offset="0" stop-color="#12161d"/><stop offset=".5" stop-color="#12161d" stop-opacity=".9"/><stop offset=".75" stop-color="#12161d" stop-opacity="0"/></linearGradient>'
            f'<g clip-path="url(#r)"><rect width="{w}" height="{h}" fill="url(#bg)"/>{"".join(grid)}'
            f'<rect width="{w}" height="{h}" fill="url(#fade)"/>'
            f'<g transform="translate(846 52) scale(1.36)">{mark()}</g></g>'
            f'{wordmark(64, 118, 700, "#f4f7fa")}'
            '<rect x="64" y="226" width="72" height="6" fill="url(#hot)"/>'
            f'<g font-family="{SANS}"><text x="64" y="284" font-size="30" font-weight="600" fill="#f4f7fa">Find how a game works. Hook it safely.</text>'
            '<text x="64" y="324" font-size="30" font-weight="600" fill="#ff9f45">Survive its patches.</text></g></svg>\n')


# --- diagrams ---------------------------------------------------------------------------
def text(x, y, s, size, fill, weight=400, anchor="start", mono=False):
    f = f' font-family="{MONO}"' if mono else ""
    return (f'<text x="{x}" y="{y}" font-size="{size}" fill="{fill}" font-weight="{weight}" '
            f'text-anchor="{anchor}"{f}>{escape(s)}</text>')


def box(x, y, w, h, fill, line, rx=10, dash=False):
    d = ' stroke-dasharray="6 5"' if dash else ""
    return f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" stroke="{line}" stroke-width="1.5"{d}/>'


def arrow(points, color):
    d = "M" + "L".join(f"{x} {y}" for x, y in points)
    (x0, y0), (x1, y1) = points[-2:]
    a = math.degrees(math.atan2(y1 - y0, x1 - x0))
    return (f'<path d="{d}" fill="none" stroke="{color}" stroke-width="2"/>'
            f'<path d="M0 0L-10 -5.5V5.5Z" transform="translate({x1} {y1}) rotate({a:.0f})" fill="{color}"/>')


def crate(x, y, w, name, what, c, tone):
    return (box(x, y, w, 58, c["card"], c[tone + "_line"], 8)
            + text(x + 14, y + 25, name, 16, c[tone], 700, mono=True)
            + text(x + 14, y + 45, what, 14, c["soft"]))


def svg(w, h, label, body):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" role="img" aria-label="{escape(label)}" '
            f'font-family="{SANS}">{body}</svg>\n')


def architecture(c):
    o = []
    # Left: what runs in the game.
    o.append(text(20, 28, "In the player's game", 19, c["ink"], 700))
    o.append(box(20, 44, 436, 54, c["panel"], c["line"]))
    o.append(text(238, 77, "Mods", 17, c["ink"], 600, "middle"))
    o.append(arrow([(238, 98), (238, 122)], c["soft"]))
    o.append(box(20, 124, 436, 70, c["panel"], c["line"]))
    o.append(text(238, 153, "The framework, such as FableExt", 17, c["ink"], 600, "middle"))
    o.append(text(238, 177, "its own mod API, IDs and error codes", 14, c["soft"], 400, "middle"))
    o.append(arrow([(238, 194), (238, 218)], c["soft"]))
    o.append(box(20, 220, 436, 332, c["ember_bg"], c["ember_line"], 14))
    o.append(text(36, 248, "Sledgehammer runtime", 17, c["ember"], 700))
    left = [("proxy", "loads in as a DLL"), ("gate", "no online, no anti-cheat"),
            ("rt", "starts up in stages"), ("scan", "finds the addresses"),
            ("hook", "hooks functions"), ("io", "frames, files, saves"),
            ("seh", "contains mod crashes"), ("abi", "shared status values")]
    for i, (n, d) in enumerate(left):
        o.append(crate(36 + (i % 2) * 206, 264 + (i // 2) * 70, 198, n, d, c, "ember"))
    o.append(arrow([(238, 552), (238, 576)], c["soft"]))
    # Right: the developer's PC.
    o.append(text(544, 28, "On the developer's PC, never shipped", 19, c["ink"], 700))
    o.append(box(544, 44, 436, 508, c["steel_bg"], c["steel_line"], 14, True))
    groups = [
        ("Ways in", [("desktop", "the Windows app"), ("mcp", "tools for your AI model")]),
        ("Work out", [("discover", "the command line tool"), ("autopilot", "runs an AI's session"),
                      ("index", "reads the program file"), ("goals", "what to look for next")]),
        ("Check", [("emu", "calls code in a copy"), ("recorder", "records what ran"),
                   ("trace", "reads the recording"), ("diff", "matches two builds")]),
    ]
    y = 74
    for title, crates in groups:
        o.append(text(560, y, title, 15, c["steel"], 700))
        for i, (n, d) in enumerate(crates):
            o.append(crate(560 + (i % 2) * 206, y + 10 + (i // 2) * 66, 198, n, d, c, "steel"))
        y += 10 + ((len(crates) + 1) // 2) * 66 + 44
    # The one thing that crosses over.
    o.append(arrow([(544, 159), (458, 159)], c["ember"]))
    o.append(text(500, 130, "reviewed", 13, c["ember"], 700, "middle"))
    o.append(text(500, 148, "IDs", 13, c["ember"], 700, "middle"))
    # The game.
    o.append(box(20, 578, 960, 54, c["panel"], c["line"]))
    o.append(text(500, 611, "The game: Windows x64, single player, files on disk never changed", 17, c["ink"], 600, "middle"))
    o.append(arrow([(755, 578), (755, 554)], c["soft"]))
    o.append(text(767, 571, "studies it", 13, c["soft"]))
    return svg(1000, 650, "Sledgehammer's runtime sits between a framework and the game. The developer tools stay on "
               "the developer's PC and hand over only reviewed IDs.", "".join(o))


def update_test(c):
    # docs/LIVING-WORLD-DETAILS.md, "Matching versions": both program files, names hidden. In the
    # blind test the rules were written down before the older version was scanned. The later
    # rules were improved on these same three versions.
    groups = [("Blind test", "rules fixed before version 2.21 was scanned", "ember",
               [("2.21 to 2.31", 1473, 4, 221), ("2.21 to 2.51", 1344, 10, 331)]),
              ("Improved since", "not blind: improved on these same versions", "steel",
               [("2.21 to 2.31", 1519, 6, 173), ("2.21 to 2.51", 1420, 15, 250)])]
    o = [text(20, 30, "Found again after a real game update, with the names hidden", 19, c["ink"], 700),
         text(20, 54, "Cyberpunk 2077, classes that could be checked", 15, c["soft"])]
    x0, full, y = 150, 700, 92
    for title, note, tone, rows in groups:
        o.append(text(20, y, title, 16, c[tone], 700))
        o.append(text(x0 + 16, y, note, 15, c["soft"]))
        y += 14
        for name, right, wrong, lost in rows:
            total = right + wrong + lost
            a = full * right / total
            o.append(text(20, y + 23, name, 16, c["ink"], 600))
            o.append(f'<rect x="{x0}" y="{y}" width="{a:.1f}" height="34" rx="4" fill="{c[tone]}"/>')
            o.append(f'<rect x="{x0 + a + 2:.1f}" y="{y}" width="{full - a - 2:.1f}" height="34" rx="4" fill="{c["rest"]}"/>')
            o.append(text(x0 + full + 14, y + 25, f"{100 * right / total:.0f}%", 22, c["ink"], 700))
            o.append(text(x0, y + 52, f"{right:,} right", 14, c["soft"]))
            o.append(text(x0 + full, y + 52, f"{lost} not found, {wrong} wrong", 14, c["soft"], 400, "end"))
            y += 64
        y += 24
    return svg(940, y - 18, "Classes found again. Blind test: 87% from 2.21 to 2.31 and 80% from 2.21 to 2.51. "
               "Improved since, not blind: 89% and 84%.", "".join(o))


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    files = {"logo.svg": logo(), "banner.svg": banner()}
    for theme, c in (("light", LIGHT), ("dark", DARK)):
        files[f"architecture-{theme}.svg"] = architecture(c)
        files[f"update-test-{theme}.svg"] = update_test(c)
    for name, body in files.items():
        (OUT / name).write_text(body, encoding="utf-8", newline="\n")
        print(f"{name}: {len(body):,} bytes")


if __name__ == "__main__":
    main()
