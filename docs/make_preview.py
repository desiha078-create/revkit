#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Render the repo social card (1280x640) with Pillow. No browser needed."""
import os
from PIL import Image, ImageDraw, ImageFont

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "preview.png")
W, H = 1280, 640
BG = (13, 17, 23)
FG = (230, 237, 243)
DIM = (139, 148, 158)
ACCENT = (56, 189, 248)
WARN = (251, 191, 36)

FONTS = r"C:\Windows\Fonts"
def font(name, size):
    for cand in (name, "segoeui.ttf", "arial.ttf"):
        p = os.path.join(FONTS, cand)
        if os.path.exists(p):
            try:
                return ImageFont.truetype(p, size)
            except Exception:
                continue
    return ImageFont.load_default()

mono = lambda s: font("consola.ttf", s)
sans = lambda s: font("seguisb.ttf", s) if os.path.exists(os.path.join(FONTS, "seguisb.ttf")) else font("segoeui.ttf", s)

img = Image.new("RGB", (W, H), BG)
d = ImageDraw.Draw(img)

# subtle top rule
d.rectangle([0, 0, W, 6], fill=ACCENT)

d.text((70, 78), "revkit", font=sans(76), fill=FG)
d.text((70, 176), "a reverse-engineering CLI that tells you", font=sans(34), fill=DIM)
d.text((70, 218), "what it failed to parse", font=sans(34), fill=DIM)

# code block
bx, by, bw, bh = 70, 300, 780, 240
d.rounded_rectangle([bx, by, bx + bw, by + bh], radius=12, outline=(48, 54, 61), width=2, fill=(22, 27, 34))
lines = [
    ('"coverage": {', FG),
    ('    "overall": "partial",', WARN),
    ('    "missing": ["resource_payloads"]', ACCENT),
    ('},', FG),
    ('"next_probes": ["revkit strings FILE"]', DIM),
]
y = by + 22
for text, color in lines:
    d.text((bx + 24, y), text, font=mono(24), fill=color)
    y += 40

# right side facts
rx = 900
d.text((rx, 300), "6 formats", font=sans(30), fill=FG)
d.text((rx, 344), "PE ELF Mach-O", font=mono(20), fill=DIM)
d.text((rx, 372), "APK ASAR WASM", font=mono(20), fill=DIM)
d.text((rx, 424), "0 dependencies", font=sans(30), fill=FG)
d.text((rx, 468), "one .py file", font=mono(20), fill=DIM)
d.text((rx, 520), "7 MCP tools", font=sans(30), fill=ACCENT)

d.text((70, 580), "github.com/desiha078-create/revkit", font=mono(22), fill=DIM)

img.save(OUT, "PNG")
print("wrote", OUT, os.path.getsize(OUT), "bytes")
