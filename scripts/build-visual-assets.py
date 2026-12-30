#!/usr/bin/env python3
"""WireGuard Plus editorial visual asset pipeline.

Reads docs/assets/src/tokens.json as the single source of truth, generates:
  - docs/assets/src/tokens.css
  - docs/assets/logo.svg (faithful vector trace of docs/assets/logo.png)
  - docs/assets/arch-light.svg & docs/assets/arch-dark.svg (brand-aligned Swiss schematic)
  - docs/assets/banner.webp (surgical max-resolution update of banner.png -> "6 Languages")
  - docs/assets/social-preview.png (1280x640 mastered at 2x via Chrome + PowerShell)

Provides reusable --frame and --gif (GIF / animated WebP) modes.
"""

from __future__ import annotations

import argparse
import html
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Iterable

from PIL import Image, ImageDraw, ImageFont

REPO_ROOT = Path(__file__).resolve().parent.parent
ASSETS_DIR = REPO_ROOT / "docs" / "assets"
SRC_DIR = ASSETS_DIR / "src"
TOKENS_JSON = SRC_DIR / "tokens.json"
TOKENS_CSS = SRC_DIR / "tokens.css"
SOCIAL_HTML = SRC_DIR / "social-preview.html"
FRAME_HTML = SRC_DIR / "screenshot-frame.html"
BANNER_MASTER = ASSETS_DIR / "banner.png"
LOGO_MASTER = ASSETS_DIR / "logo.png"

FORBIDDEN_SVG_PATTERNS = [
    r"<linearGradient\b",
    r"<radialGradient\b",
    r"<filter\b",
    r"\bfeGaussianBlur\b",
    r"drop-shadow\s*\(",
]

EM_DASH = "\u2014"


def load_tokens() -> dict:
    return json.loads(TOKENS_JSON.read_text(encoding="utf-8"))


def generate_tokens_css(tokens: dict) -> str:
    typo = tokens["typography"]
    radius = tokens["radius"]
    brand = tokens["brand"]
    light = tokens["themes"]["light"]
    dark = tokens["themes"]["dark"]

    lines = [
        "/* Generated from docs/assets/src/tokens.json by scripts/build-visual-assets.py */",
        ":root {",
        f"  --wgp-font-family: {typo['fontFamily']};",
        f"  --wgp-tracking-display: {typo['trackingDisplay']};",
        f"  --wgp-tracking-tight: {typo['trackingTight']};",
        f"  --wgp-radius-frame: {radius['frame']}px;",
        f"  --wgp-radius-node: {radius['node']}px;",
        f"  --wgp-radius-media: {radius['media']}px;",
        f"  --wgp-brand-blue: {brand['blue']};",
        f"  --wgp-brand-emerald-dark: {brand['emeraldDark']};",
        f"  --wgp-brand-emerald-light: {brand['emeraldLight']};",
        f"  --wgp-light-bg: {light['bg']};",
        f"  --wgp-light-surface: {light['surface']};",
        f"  --wgp-light-ink: {light['ink']};",
        f"  --wgp-light-muted: {light['muted']};",
        f"  --wgp-light-border: {light['border']};",
        f"  --wgp-light-direct: {light['directLine']};",
        f"  --wgp-dark-bg: {dark['bg']};",
        f"  --wgp-dark-surface: {dark['surface']};",
        f"  --wgp-dark-ink: {dark['ink']};",
        f"  --wgp-dark-muted: {dark['muted']};",
        f"  --wgp-dark-border: {dark['border']};",
        f"  --wgp-dark-direct: {dark['directLine']};",
        "}",
        "",
    ]
    return "\n".join(lines)


def build_logo_svg(tokens: dict) -> str:
    """Faithful transparent-background vector trace of docs/assets/logo.png (512x512).

    Drawn directly in original logo.png pixel coordinates (centered around 255.5, 255.5)
    and scaled cleanly into the 128x128 viewBox so every angle, gap, crease, and plus
    proportion matches the real app icon without any container box behind it.
    """
    blue = tokens["brand"]["blue"]
    emerald = tokens["brand"]["emeraldDark"]
    w = tokens["assets"]["logo"]["width"]
    h = tokens["assets"]["logo"]["height"]

    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!-- WireGuard Plus Brand Mark (faithful vector trace of docs/assets/logo.png) -->
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="WireGuard Plus logo">
  <title>WireGuard Plus</title>

  <g id="brand-mark" transform="translate(64 64) scale(0.415) translate(-255.5 -255.5)">
    <!-- Outer open cobalt shield (breaks cleanly at left plane entry and right plus gap) -->
    <g id="outer-shield" fill="none" stroke="{blue}" stroke-width="12" stroke-linejoin="miter" stroke-miterlimit="4" stroke-linecap="butt">
      <path d="M 365 217 L 365 162 L 255.5 123.5 L 146 162 L 146 244 C 146 312 189 354 255.5 387.5 C 309 361 344 328 358 291"/>
    </g>

    <!-- Inner concentric open emerald shield (aligned gaps for plane and plus) -->
    <g id="inner-shield" fill="none" stroke="{emerald}" stroke-width="12" stroke-linejoin="miter" stroke-miterlimit="4" stroke-linecap="butt">
      <path d="M 339.5 217 L 339.5 182 L 255.5 152.5 L 171.5 182 L 171.5 231"/>
      <path d="M 176 266 C 186 303 212 330 255.5 352.5 C 287 336 310 315 322 291"/>
    </g>

    <!-- Cobalt paper plane entering from the left outer shield wall -->
    <g id="paper-plane" fill="{blue}">
      <polygon points="145,244 307,189 221,257 192,245 147,262"/>
      <polygon points="307,189 279,302 250,278 232,297 236,267 288,209"/>
    </g>

    <!-- Crisp rectangular emerald plus mark aligned with inner shield right wall -->
    <g id="plus-mark" fill="{emerald}">
      <rect x="333" y="229" width="13" height="51"/>
      <rect x="314" y="248" width="51" height="13"/>
    </g>
  </g>
</svg>
"""


def build_arch_svg(tokens: dict, mode: str) -> str:
    """Pure boxless Swiss editorial schematic showing split-tunnel isolation."""
    theme = tokens["themes"][mode]
    font = tokens["typography"]["svgFontFamily"]
    w = tokens["assets"]["arch"]["width"]
    h = tokens["assets"]["arch"]["height"]
    blue = theme["blue"]
    emerald = theme["emerald"]
    rule = theme["border"]
    direct = theme["directLine"]

    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!-- WireGuard Plus Split-Tunnel Schematic ({mode}, Swiss editorial boxless, from docs/assets/src/tokens.json) -->
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="WireGuard Plus split-tunnel routing schematic">
  <title>WireGuard Plus Split-Tunnel Routing ({mode})</title>

  <g id="canvas">
    <rect x="0" y="0" width="{w}" height="{h}" fill="{theme['bg']}"/>
  </g>

  <g id="header" font-family="{font}">
    <text x="48" y="38" font-size="11.5" font-weight="700" letter-spacing="1.6" fill="{theme['ink']}">SPLIT-TUNNEL ARCHITECTURE</text>
    <text x="1152" y="38" font-size="11.5" font-weight="500" letter-spacing="1.2" text-anchor="end" fill="{theme['muted']}">TELEGRAM ISOLATED  &#183;  SYSTEM DIRECT</text>
    <line x1="48" y1="54" x2="1152" y2="54" stroke="{rule}" stroke-width="1"/>
  </g>

  <!-- Track 01: Telegram encrypted path (no boxes, anchored by typographic alignment + thin signal lines) -->
  <g id="track-telegram" font-family="{font}">
    <text x="48" y="128" font-size="12" font-weight="700" letter-spacing="1" fill="{blue}">01</text>

    <g id="node-telegram">
      <text x="86" y="128" font-size="22" font-weight="700" letter-spacing="-0.4" fill="{theme['ink']}">Telegram</text>
      <text x="86" y="154" font-size="13.5" font-weight="400" fill="{theme['muted']}">Windows &#183; Android</text>
    </g>

    <g id="flow-to-proxy">
      <circle cx="268" cy="133" r="4" fill="{blue}"/>
      <line x1="272" y1="133" x2="430" y2="133" stroke="{blue}" stroke-width="2"/>
      <polygon points="426,127.5 438,133 426,138.5" fill="{blue}"/>
      <text x="352" y="118" font-size="11.5" font-weight="500" letter-spacing="0.3" text-anchor="middle" fill="{theme['muted']}">SOCKS5 &#183; Wintun</text>
    </g>

    <g id="node-proxy">
      <rect x="454" y="102" width="3" height="62" fill="{blue}"/>
      <text x="472" y="128" font-size="22" font-weight="700" letter-spacing="-0.4" fill="{theme['ink']}">WireGuard Plus</text>
      <text x="472" y="154" font-size="13.5" font-weight="400" fill="{theme['muted']}">Userspace &#183; AWG 1.5 &#183; MASQUE</text>
    </g>

    <g id="flow-to-exit">
      <circle cx="726" cy="133" r="4" fill="{emerald}"/>
      <line x1="730" y1="133" x2="892" y2="133" stroke="{emerald}" stroke-width="2"/>
      <polygon points="888,127.5 900,133 888,138.5" fill="{emerald}"/>
      <text x="812" y="118" font-size="11.5" font-weight="500" letter-spacing="0.3" text-anchor="middle" fill="{theme['muted']}">Encrypted UDP / H3</text>
    </g>

    <g id="node-exit">
      <text x="916" y="128" font-size="22" font-weight="700" letter-spacing="-0.4" fill="{theme['ink']}">Encrypted Exit</text>
      <text x="916" y="154" font-size="13.5" font-weight="400" fill="{theme['muted']}">Your Peer or WARP &#183; Chats &amp; Calls</text>
    </g>
  </g>

  <g id="divider">
    <line x1="48" y1="204" x2="1152" y2="204" stroke="{rule}" stroke-width="1"/>
  </g>

  <!-- Track 02: Direct untouched system traffic -->
  <g id="track-direct" font-family="{font}">
    <text x="48" y="268" font-size="12" font-weight="700" letter-spacing="1" fill="{theme['muted']}">02</text>

    <g id="node-other-apps">
      <text x="86" y="268" font-size="19" font-weight="600" letter-spacing="-0.2" fill="{theme['muted']}">Browser &#183; Games &#183; Tailscale</text>
      <text x="86" y="292" font-size="13" font-weight="400" fill="{theme['muted']}">Everything else on your device</text>
    </g>

    <g id="flow-direct">
      <circle cx="386" cy="272" r="3.5" fill="{direct}"/>
      <line x1="390" y1="272" x2="544" y2="272" stroke="{direct}" stroke-width="1.5" stroke-dasharray="5 5"/>
      <text x="640" y="276" font-size="12.5" font-weight="500" letter-spacing="0.4" text-anchor="middle" fill="{theme['muted']}">Direct &#183; Untouched</text>
      <line x1="736" y1="272" x2="892" y2="272" stroke="{direct}" stroke-width="1.5" stroke-dasharray="5 5"/>
      <polygon points="888,267 900,272 888,277" fill="{direct}"/>
    </g>

    <g id="node-internet">
      <text x="916" y="268" font-size="19" font-weight="600" letter-spacing="-0.2" fill="{theme['ink']}">Normal Internet</text>
      <text x="916" y="292" font-size="13" font-weight="400" fill="{theme['muted']}">No VPN Slot &#183; Zero System Conflict</text>
    </g>
  </g>
</svg>
"""


def build_banner_webp(tokens: dict, qa_dir: Path | None = None) -> Path:
    """Surgically replace 'English & Arabic' with '6 Languages' inside banner.png master.

    Master docs/assets/banner.png (7680x3840) stays untouched. Local gradient background
    is smoothly bilinear-interpolated across only the patched word box, then downsampled
    to crisp 4K (3840x1920) WebP Q95.
    """
    if not BANNER_MASTER.exists():
        raise FileNotFoundError(f"Banner master missing: {BANNER_MASTER}")

    spec = tokens["assets"]["banner"]
    out_webp = ASSETS_DIR / "banner.webp"

    with Image.open(BANNER_MASTER) as src:
        img = src.convert("RGB")

    # Verified coordinates on 7680x3840 banner.png master:
    # 'English & Arabic' spans x=2582..3225, y=2659..2747; cap-height 'M' is y=2663..2725 (63px).
    px_x0, px_x1 = 2560, 3260
    px_y0, px_y1 = 2642, 2762
    cap_target = 63
    baseline_y = 2725
    text_start_x = 2582
    text_color = (148, 163, 184)  # #94A3B8 sampled from MIT Open Source

    # Smooth vertical+horizontal background gradient interpolation from untouched rows above & below
    pix = img.load()
    span_y = px_y1 - px_y0
    for x in range(px_x0, px_x1):
        # Average 6 clean rows above and below to eliminate any dithering noise
        top_rgb = [sum(pix[x, px_y0 - 1 - k][c] for k in range(6)) / 6.0 for c in range(3)]
        bot_rgb = [sum(pix[x, px_y1 + 1 + k][c] for k in range(6)) / 6.0 for c in range(3)]
        for y in range(px_y0, px_y1 + 1):
            t = (y - px_y0) / span_y
            pix[x, y] = tuple(round(top_rgb[c] * (1.0 - t) + bot_rgb[c] * t) for c in range(3))

    # Pick exact font size so 'L' cap-height matches 63px in banner.png
    font_path = Path(r"C:\Windows\Fonts\segoeuisl.ttf")
    if not font_path.exists():
        font_path = Path(r"C:\Windows\Fonts\segoeui.ttf")

    best_font = ImageFont.truetype(str(font_path), 88)
    for sz in range(78, 102):
        cand = ImageFont.truetype(str(font_path), sz)
        bbox = cand.getbbox("L")
        if (bbox[3] - bbox[1]) >= cap_target:
            best_font = cand
            break

    # Draw '6 Languages' anchored strictly to baseline_y (alpha-blended via mask for razor-sharp AA)
    text_str = "6 Languages"
    ascent, _descent = best_font.getmetrics()
    draw_y = baseline_y - ascent
    overlay = Image.new("RGBA", (px_x1 - px_x0, px_y1 - px_y0 + 20), (0, 0, 0, 0))
    odraw = ImageDraw.Draw(overlay)
    # Use ~0.92 opacity to match the slightly muted visual weight of the original banner footer text
    odraw.text((text_start_x - px_x0, draw_y - px_y0), text_str, font=best_font, fill=(*text_color, 238))
    img.paste(overlay.convert("RGB"), (px_x0, px_y0), overlay.split()[3])

    # Replace old Windows & Android mockup screens with crisp v2.2.1 UIs while preserving
    # the exact original window titlebar, outer borders, and phone bezel overlap.
    win_demo_path = ASSETS_DIR / "windows-demo-en-v221.webp"
    android_dlg_path = ASSETS_DIR / "screens" / "android-dialog-en-v221.webp"
    if win_demo_path.exists() and android_dlg_path.exists():
        # Exact bezel bounds measured on 7680x3840 banner.png master:
        #   Windows inner content area: (3666, 742, 6882, 2927) = 3216x2185, bottom corner r=46
        #   Android outer bezel bounds: (6090, 792, 7446, 3420) = 1356x2628, outer corner r=124
        #   Android inner glass screen: (6140, 842, 7397, 3371) = 1257x2529, inner corner r=76
        win_box = (3666, 742, 6882, 2927)
        win_w, win_h = win_box[2] - win_box[0], win_box[3] - win_box[1]
        ph_outer = (6090, 792, 7446, 3420)
        ph_ow, ph_oh = ph_outer[2] - ph_outer[0], ph_outer[3] - ph_outer[1]
        ph_inner = (6140, 842, 7397, 3371)
        ph_iw, ph_ih = ph_inner[2] - ph_inner[0], ph_inner[3] - ph_inner[1]

        # 1. Preserve original phone bezel layer (with crisp antialiased outer rounded mask)
        phone_bezel = img.crop(ph_outer).convert("RGB")
        ph_outer_mask = Image.new("L", (ph_ow * 2, ph_oh * 2), 0)
        ImageDraw.Draw(ph_outer_mask).rounded_rectangle(
            [0, 0, ph_ow * 2 - 1, ph_oh * 2 - 1], radius=124 * 2, fill=255
        )
        ph_outer_mask = ph_outer_mask.resize((ph_ow, ph_oh), Image.Resampling.LANCZOS)

        # 2. Paste crisp v2.2.1 Windows Desktop UI (Frame 0 of lossless 4K windows-demo-en-v221.webp)
        with Image.open(win_demo_path) as wsrc:
            wsrc.seek(0)
            win_ui = wsrc.convert("RGB")
        win_resized = win_ui.resize((win_w, win_h), Image.Resampling.LANCZOS)
        win_mask = Image.new("L", (win_w * 2, win_h * 2), 0)
        wmd = ImageDraw.Draw(win_mask)
        # Square top edges (meet titlebar hairline at y=742), rounded bottom corners (r=46)
        wmd.rounded_rectangle([0, -120, win_w * 2 - 1, win_h * 2 - 1], radius=46 * 2, fill=255)
        win_mask = win_mask.resize((win_w, win_h), Image.Resampling.LANCZOS)
        img.paste(win_resized, (win_box[0], win_box[1]), win_mask)

        # 3. Restore original phone bezel cleanly on top of Windows bottom-right corner
        img.paste(phone_bezel, (ph_outer[0], ph_outer[1]), ph_outer_mask)

        # 4. Paste crisp v2.2.1 Android in-Telegram dialog inside phone glass (caption bar cropped off)
        with Image.open(android_dlg_path) as asrc:
            ad = asrc.convert("RGB")
        # Crop off bottom caption footer (starts around y=2314 hairline) and outer 1px edge border
        ad_crop = ad.crop((24, 24, ad.width - 24, 2306))
        bg_col = ad_crop.getpixel((10, 10))
        ph_canvas = Image.new("RGB", (ph_iw, ph_ih), bg_col)
        new_h = round(ad_crop.height * (ph_iw / ad_crop.width))
        if new_h <= ph_ih:
            ad_fit = ad_crop.resize((ph_iw, new_h), Image.Resampling.LANCZOS)
            y_off = (ph_ih - new_h) // 2
            ph_canvas.paste(ad_fit, (0, y_off))
        else:
            new_w = round(ad_crop.width * (ph_ih / ad_crop.height))
            ad_fit = ad_crop.resize((new_w, ph_ih), Image.Resampling.LANCZOS)
            ph_canvas.paste(ad_fit, ((ph_iw - new_w) // 2, 0))

        ph_inner_mask = Image.new("L", (ph_iw * 2, ph_ih * 2), 0)
        ImageDraw.Draw(ph_inner_mask).rounded_rectangle(
            [0, 0, ph_iw * 2 - 1, ph_ih * 2 - 1], radius=76 * 2, fill=255
        )
        ph_inner_mask = ph_inner_mask.resize((ph_iw, ph_ih), Image.Resampling.LANCZOS)
        img.paste(ph_canvas, (ph_inner[0], ph_inner[1]), ph_inner_mask)

    # Save at FULL native 8K (7680x3840) lossless WebP (zero downsampling, zero chroma blur)
    if (img.width, img.height) != (spec["width"], spec["height"]):
        out_img = img.resize((spec["width"], spec["height"]), Image.Resampling.LANCZOS)
    else:
        out_img = img
    use_lossless = bool(spec.get("lossless", False))
    out_img.save(out_webp, format="WEBP", lossless=use_lossless, quality=spec["quality"], method=4)

    if qa_dir is not None:
        qa_dir.mkdir(parents=True, exist_ok=True)
        # Re-open ACTUAL decoded banner.webp to verify 1:1 8K lossless sharpness
        with Image.open(out_webp) as dec:
            dec_rgb = dec.convert("RGB")
            dec_rgb.crop((2320, 2580, 3360, 2820)).save(qa_dir / "qa-banner-patch-zoom.png", format="PNG", optimize=True)
            dec_rgb.crop((4100, 820, 7250, 2900)).resize((1575, 1040), Image.Resampling.LANCZOS).save(
                qa_dir / "qa-banner-mockups-zoom.png", format="PNG", optimize=True
            )
            dec_rgb.resize((1600, 800), Image.Resampling.LANCZOS).save(
                qa_dir / "qa-banner-full.png", format="PNG", optimize=True
            )

    return out_webp


def build_logo_compare_png(logo_svg_png: Path, out_png: Path) -> None:
    """Side-by-side comparison: real docs/assets/logo.png vs traced docs/assets/logo.svg."""
    card = 320
    pad = 40
    gap = 40
    W = pad * 2 + card * 2 + gap
    H = pad * 2 + card + 48
    canvas = Image.new("RGB", (W, H), "#19232D")
    draw = ImageDraw.Draw(canvas)
    try:
        font = ImageFont.truetype(r"C:\Windows\Fonts\segoeui.ttf", 18)
    except OSError:
        font = ImageFont.load_default()

    # Left: real app logo.png cropped tight
    with Image.open(LOGO_MASTER) as real_im:
        real_im = real_im.convert("RGB").resize((card, card), Image.Resampling.LANCZOS)
        canvas.paste(real_im, (pad, pad))

    # Right: newly traced logo.svg rendered on matching #19232D bg
    with Image.open(logo_svg_png) as vec_im:
        vec_im = vec_im.convert("RGBA").resize((card, card), Image.Resampling.LANCZOS)
        bg = Image.new("RGBA", (card, card), "#19232D")
        bg.alpha_composite(vec_im)
        canvas.paste(bg.convert("RGB"), (pad + card + gap, pad))

    draw.rectangle([pad, pad, pad + card, pad + card], outline="#2D3D4F", width=1)
    draw.rectangle([pad + card + gap, pad, pad + card * 2 + gap, pad + card], outline="#2D3D4F", width=1)
    draw.text((pad + 60, pad + card + 16), "ORIGINAL logo.png", fill="#9CA3AF", font=font)
    draw.text((pad + card + gap + 68, pad + card + 16), "TRACED logo.svg", fill="#9CA3AF", font=font)
    out_png.parent.mkdir(parents=True, exist_ok=True)
    canvas.save(out_png, format="PNG", optimize=True)


def _safe_rmtree(path: Path, retries: int = 3, delay_s: float = 0.4) -> None:
    for attempt in range(retries):
        time.sleep(delay_s)
        try:
            shutil.rmtree(path, ignore_errors=False)
            return
        except OSError:
            if attempt == retries - 1:
                shutil.rmtree(path, ignore_errors=True)


def _make_writable_work_dir(prefix: str) -> Path:
    base_root = Path(os.environ.get("LOCALAPPDATA") or str(REPO_ROOT)) / "wgplus_visual_tmp"
    if " " in str(base_root):
        base_root = REPO_ROOT / ".tmp-visual-render"
    work_dir = base_root / f"{prefix}-{uuid.uuid4().hex[:8]}"
    os.makedirs(work_dir, exist_ok=True)
    return work_dir


def _make_logo_sheet_html(logo_svg: Path, bg_hex: str, total_w: int, total_h: int) -> str:
    sizes = [16, 32, 128, 256]
    gap = 40
    pad_x = 48
    pad_top = 48
    is_dark = bg_hex.lower().startswith("#0")
    label_color = "#9CA3AF" if is_dark else "#525866"
    svg_uri = logo_svg.resolve().as_uri()
    items = "\n".join(
        f'<div class="item"><div class="box"><img src="{svg_uri}" width="{s}" height="{s}" alt=""></div><span>{s}px</span></div>'
        for s in sizes
    )
    return f"""<!doctype html>
<html>
<head>
<meta charset="utf-8">
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  html, body {{
    width: {total_w}px;
    height: {total_h}px;
    overflow: hidden;
    background: {bg_hex};
    font-family: 'Segoe UI Variable Display', 'Bahnschrift', 'Noto Sans', sans-serif;
  }}
  .row {{
    display: flex;
    align-items: flex-end;
    gap: {gap}px;
    padding: {pad_top}px {pad_x}px 0 {pad_x}px;
  }}
  .item {{
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 16px;
  }}
  .box {{
    height: {max(sizes)}px;
    display: flex;
    align-items: center;
    justify-content: center;
  }}
  img {{ display: block; }}
  span {{ font-size: 13px; color: {label_color}; font-weight: 500; }}
</style>
</head>
<body><div class="row">{items}</div></body>
</html>
"""


def _make_svg_wrapper_html(svg_path: Path, width: int, height: int, bg: str) -> str:
    svg_uri = svg_path.resolve().as_uri()
    return f"""<!doctype html>
<html>
<head>
<meta charset="utf-8">
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  html, body {{ width: {width}px; height: {height}px; overflow: hidden; background: {bg}; }}
  img {{ display: block; width: {width}px; height: {height}px; }}
</style>
</head>
<body><img src="{svg_uri}" width="{width}" height="{height}" alt=""></body>
</html>
"""


def prepare_jobs(
    tokens: dict,
    manifest_path: Path,
    single_test: bool = False,
    qa_dir: Path | None = None,
    frame_spec: tuple[Path, Path, str, str, str, int] | None = None,
) -> Path:
    """Write tokens.css, semantic SVGs, banner.webp, and render manifest JSON (zero Chrome spawned)."""
    TOKENS_CSS.write_text(generate_tokens_css(tokens), encoding="utf-8")
    (ASSETS_DIR / "logo.svg").write_text(build_logo_svg(tokens), encoding="utf-8")
    (ASSETS_DIR / "arch-light.svg").write_text(build_arch_svg(tokens, "light"), encoding="utf-8")
    (ASSETS_DIR / "arch-dark.svg").write_text(build_arch_svg(tokens, "dark"), encoding="utf-8")

    if frame_spec is None:
        bw_out = build_banner_webp(tokens, qa_dir=qa_dir if not single_test else None)
        print(f"[banner] Built {bw_out} ({bw_out.stat().st_size} bytes)")

    work_dir = _make_writable_work_dir("jobs")
    jobs: list[dict] = []

    if frame_spec is not None:
        in_img, out_path, title, subtitle, theme, canvas_width = frame_spec
        if not in_img.exists():
            raise FileNotFoundError(f"Input screenshot not found: {in_img}")
        with Image.open(in_img) as src_img:
            src_w, src_h = src_img.size
        inner_w = max(320, canvas_width - 96)
        inner_h = min(860, round(inner_w * (src_h / src_w)))
        canvas_height = inner_h + 194
        tpl = FRAME_HTML.read_text(encoding="utf-8")
        rendered = (
            tpl.replace("{{THEME}}", theme)
            .replace("{{TITLE}}", html.escape(title))
            .replace("{{SUBTITLE}}", html.escape(subtitle))
            .replace("{{TOKENS_CSS_URL}}", TOKENS_CSS.resolve().as_uri())
            .replace("{{IMAGE_URL}}", in_img.resolve().as_uri())
            .replace("{{CANVAS_WIDTH}}", str(canvas_width))
            .replace("{{CANVAS_HEIGHT}}", str(canvas_height))
        )
        frame_html = work_dir / "frame.html"
        frame_html.write_text(rendered, encoding="utf-8")
        fmt = "WEBP" if out_path.suffix.lower() == ".webp" else "PNG"
        jobs.append(
            {
                "name": "frame",
                "url": frame_html.resolve().as_uri(),
                "width": canvas_width,
                "height": canvas_height,
                "scale": 2,
                "raw_png": str(work_dir / "frame-raw.png"),
                "final_out": str(out_path.resolve()),
                "final_width": canvas_width,
                "final_height": canvas_height,
                "format": fmt,
            }
        )
    else:
        sp = tokens["assets"]["socialPreview"]
        jobs.append(
            {
                "name": "social-preview",
                "url": SOCIAL_HTML.resolve().as_uri(),
                "width": sp["width"],
                "height": sp["height"],
                "scale": sp["scale"],
                "raw_png": str(work_dir / "social-raw.png"),
                "final_out": str((ASSETS_DIR / "social-preview.png").resolve()),
                "final_width": sp["width"],
                "final_height": sp["height"],
                "format": "PNG",
            }
        )

        if qa_dir is not None and not single_test:
            qa_dir.mkdir(parents=True, exist_ok=True)
            # Logo multi-size sheets (light & dark)
            sizes = [16, 32, 128, 256]
            lw = 48 * 2 + sum(sizes) + 40 * (len(sizes) - 1)
            lh = 48 + max(sizes) + 64
            for mode in ("light", "dark"):
                logo_html = work_dir / f"logo-{mode}.html"
                logo_html.write_text(
                    _make_logo_sheet_html(ASSETS_DIR / "logo.svg", tokens["themes"][mode]["bg"], lw, lh),
                    encoding="utf-8",
                )
                jobs.append(
                    {
                        "name": f"qa-logo-{mode}",
                        "url": logo_html.resolve().as_uri(),
                        "width": lw,
                        "height": lh,
                        "scale": 2,
                        "raw_png": str(work_dir / f"logo-{mode}-raw.png"),
                        "final_out": str((qa_dir / f"qa-logo-{mode}.png").resolve()),
                        "final_width": lw,
                        "final_height": lh,
                        "format": "PNG",
                    }
                )

            # Single high-res logo.svg render on matching #19232D background for side-by-side comparison
            cmp_html = work_dir / "logo-cmp.html"
            cmp_html.write_text(
                _make_svg_wrapper_html(ASSETS_DIR / "logo.svg", 512, 512, "#19232D"),
                encoding="utf-8",
            )
            jobs.append(
                {
                    "name": "logo-vec-512",
                    "url": cmp_html.resolve().as_uri(),
                    "width": 512,
                    "height": 512,
                    "scale": 2,
                    "raw_png": str(work_dir / "logo-vec-512-raw.png"),
                    "final_out": str(work_dir / "logo-vec-512.png"),
                    "final_width": 512,
                    "final_height": 512,
                    "format": "PNG",
                }
            )

            aw, ah = tokens["assets"]["arch"]["width"], tokens["assets"]["arch"]["height"]
            for mode in ("light", "dark"):
                ah_path = work_dir / f"arch-{mode}.html"
                ah_path.write_text(
                    _make_svg_wrapper_html(ASSETS_DIR / f"arch-{mode}.svg", aw, ah, tokens["themes"][mode]["bg"]),
                    encoding="utf-8",
                )
                jobs.append(
                    {
                        "name": f"qa-arch-{mode}",
                        "url": ah_path.resolve().as_uri(),
                        "width": aw,
                        "height": ah,
                        "scale": 2,
                        "raw_png": str(work_dir / f"arch-{mode}-raw.png"),
                        "final_out": str((qa_dir / f"qa-arch-{mode}.png").resolve()),
                        "final_width": aw,
                        "final_height": ah,
                        "format": "PNG",
                    }
                )

    manifest = {
        "work_dir": str(work_dir),
        "qa_dir": str(qa_dir.resolve()) if (qa_dir is not None and not single_test and frame_spec is None) else None,
        "mode": "frame" if frame_spec is not None else ("single-test" if single_test else "all"),
        "jobs": jobs,
    }
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"[prepare] Wrote {len(jobs)} job(s) to {manifest_path}")
    return manifest_path


def finalize_jobs(tokens: dict, manifest_path: Path) -> None:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    work_dir = Path(manifest["work_dir"])
    try:
        for job in manifest["jobs"]:
            raw_png = Path(job["raw_png"])
            final_out = Path(job["final_out"])
            if not raw_png.exists() or raw_png.stat().st_size == 0:
                raise RuntimeError(f"Missing raw PNG for job '{job['name']}': {raw_png}")
            final_out.parent.mkdir(parents=True, exist_ok=True)
            with Image.open(raw_png) as img:
                rgb = img.convert("RGB")
                target = (job["final_width"], job["final_height"])
                if rgb.size != target:
                    rgb = rgb.resize(target, Image.Resampling.LANCZOS)
                if job["format"] == "WEBP":
                    rgb.save(final_out, format="WEBP", quality=92, method=6)
                else:
                    rgb.save(final_out, format="PNG", optimize=True)
            print(f"[finalize] {job['name']} -> {final_out} ({final_out.stat().st_size} bytes)")

        if manifest.get("qa_dir"):
            qa_dir = Path(manifest["qa_dir"])
            cmp_vec = work_dir / "logo-vec-512.png"
            if cmp_vec.exists():
                cmp_out = qa_dir / "qa-logo-compare.png"
                build_logo_compare_png(cmp_vec, cmp_out)
                print(f"[qa] {cmp_out} ({cmp_out.stat().st_size} bytes)")
            sp_src = ASSETS_DIR / "social-preview.png"
            sp_copy = qa_dir / "qa-social-preview.png"
            shutil.copy2(sp_src, sp_copy)
            sp_thumb = qa_dir / "qa-social-preview-300px.png"
            with Image.open(sp_src) as img:
                th = round(img.height * (300 / img.width))
                img.convert("RGB").resize((300, th), Image.Resampling.LANCZOS).save(
                    sp_thumb, format="PNG", optimize=True
                )
            print(f"[qa] {sp_copy} ({sp_copy.stat().st_size} bytes)")
            print(f"[qa] {sp_thumb} ({sp_thumb.stat().st_size} bytes)")

        if manifest.get("mode") != "frame":
            verify_all(tokens)
    finally:
        if work_dir.exists():
            _safe_rmtree(work_dir, retries=3, delay_s=0.2)


def _load_frames(frames_dir: Path) -> list[Image.Image]:
    exts = {".png", ".jpg", ".jpeg", ".webp"}
    paths = sorted(p for p in frames_dir.iterdir() if p.is_file() and p.suffix.lower() in exts)
    if not paths:
        raise FileNotFoundError(f"No image frames found in {frames_dir}")
    frames: list[Image.Image] = []
    for p in paths:
        with Image.open(p) as im:
            frames.append(im.convert("RGB").copy())
    return frames


def _resize_frames(frames: list[Image.Image], max_width: int) -> list[Image.Image]:
    out: list[Image.Image] = []
    for im in frames:
        if im.width > max_width:
            ratio = max_width / im.width
            new_size = (max_width, max(1, round(im.height * ratio)))
            out.append(im.resize(new_size, Image.Resampling.LANCZOS))
        else:
            out.append(im.copy())
    return out


def export_animation(
    frames_dir: Path,
    out_path: Path,
    fps: int = 12,
    max_width: int = 960,
    max_kb: int = 2048,
) -> Path:
    if fps <= 0:
        raise ValueError("fps must be > 0")
    frames = _load_frames(frames_dir)
    duration_ms = max(20, round(1000 / fps))
    max_bytes = max_kb * 1024
    suffix = out_path.suffix.lower()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    if suffix == ".gif":
        for scale in (1.0, 0.9, 0.8, 0.7, 0.6):
            target_w = max(64, round(min(max_width, frames[0].width) * scale))
            resized = _resize_frames(frames, target_w)
            for colors in (256, 192, 128, 96, 64):
                quantized = [
                    im.quantize(colors=colors, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.FLOYDSTEINBERG)
                    for im in resized
                ]
                quantized[0].save(
                    out_path,
                    format="GIF",
                    save_all=True,
                    append_images=quantized[1:],
                    duration=duration_ms,
                    loop=0,
                    disposal=2,
                    optimize=True,
                )
                if out_path.stat().st_size <= max_bytes:
                    return out_path
        return out_path

    if suffix == ".webp":
        for scale in (1.0, 0.9, 0.8, 0.7, 0.6):
            target_w = max(64, round(min(max_width, frames[0].width) * scale))
            resized = _resize_frames(frames, target_w)
            for quality in (88, 78, 70, 60, 50):
                resized[0].save(
                    out_path,
                    format="WEBP",
                    save_all=True,
                    append_images=resized[1:],
                    duration=duration_ms,
                    loop=0,
                    quality=quality,
                    method=6,
                )
                if out_path.stat().st_size <= max_bytes:
                    return out_path
        return out_path

    raise ValueError(f"Unsupported animation format: {out_path.suffix} (use .gif or .webp)")


def _check_text_rules(path: Path) -> list[str]:
    errors: list[str] = []
    text = path.read_text(encoding="utf-8")
    if EM_DASH in text:
        errors.append(f"{path}: contains forbidden U+2014 em-dash")
    if path.suffix.lower() == ".svg":
        try:
            ET.fromstring(text)
        except ET.ParseError as exc:
            errors.append(f"{path}: invalid XML ({exc})")
        for pat in FORBIDDEN_SVG_PATTERNS:
            if re.search(pat, text, flags=re.IGNORECASE):
                errors.append(f"{path}: contains forbidden SVG pattern {pat}")
        if not re.search(r'<g\s+id="[^"]+"', text):
            errors.append(f"{path}: missing semantic <g id=\"...\"> layers")
    return errors


def verify_all(tokens: dict) -> None:
    errors: list[str] = []

    expected_svgs = {
        ASSETS_DIR / "logo.svg": (tokens["assets"]["logo"]["width"], tokens["assets"]["logo"]["height"]),
        ASSETS_DIR / "arch-light.svg": (tokens["assets"]["arch"]["width"], tokens["assets"]["arch"]["height"]),
        ASSETS_DIR / "arch-dark.svg": (tokens["assets"]["arch"]["width"], tokens["assets"]["arch"]["height"]),
    }

    for svg_path, (ew, eh) in expected_svgs.items():
        if not svg_path.exists():
            errors.append(f"Missing SVG: {svg_path}")
            continue
        errors.extend(_check_text_rules(svg_path))
        content = svg_path.read_text(encoding="utf-8")
        if f'viewBox="0 0 {ew} {eh}"' not in content:
            errors.append(f"{svg_path}: expected viewBox 0 0 {ew} {eh}")
        if f'width="{ew}" height="{eh}"' not in content:
            errors.append(f"{svg_path}: expected width={ew} height={eh}")

    for src_file in sorted(SRC_DIR.iterdir()):
        if src_file.is_file() and src_file.suffix.lower() in {".json", ".css", ".html", ".md", ".svg"}:
            errors.extend(_check_text_rules(src_file))

    sp_path = ASSETS_DIR / "social-preview.png"
    sp_spec = tokens["assets"]["socialPreview"]
    if not sp_path.exists():
        errors.append(f"Missing {sp_path}")
    else:
        with Image.open(sp_path) as img:
            if img.size != (sp_spec["width"], sp_spec["height"]):
                errors.append(f"{sp_path}: got size {img.size}, expected {(sp_spec['width'], sp_spec['height'])}")
        size = sp_path.stat().st_size
        if size >= sp_spec["maxBytes"]:
            errors.append(f"{sp_path}: size {size} exceeds cap {sp_spec['maxBytes']}")

    banner_path = ASSETS_DIR / "banner.webp"
    b_spec = tokens["assets"]["banner"]
    if not banner_path.exists():
        errors.append(f"Missing {banner_path}")
    else:
        with Image.open(banner_path) as img:
            if img.size != (b_spec["width"], b_spec["height"]):
                errors.append(f"{banner_path}: got size {img.size}, expected {(b_spec['width'], b_spec['height'])}")

    if SOCIAL_HTML.exists():
        raw_html = SOCIAL_HTML.read_text(encoding="utf-8")
        body_match = re.search(r"<body[^>]*>(.*)</body>", raw_html, flags=re.DOTALL | re.IGNORECASE)
        if body_match:
            body = re.sub(r"<svg.*?</svg>", " ", body_match.group(1), flags=re.DOTALL | re.IGNORECASE)
            body = re.sub(r"<!--.*?-->", " ", body, flags=re.DOTALL)
            body = re.sub(r"<[^>]+>", " ", body)
            body = html.unescape(body)
            words = [tok for tok in re.split(r"\s+", body) if re.search(r"[A-Za-z0-9]", tok)]
            if len(words) > 15:
                errors.append(f"social-preview.html has {len(words)} words (max 15): {words}")
            print(f"[check] social-preview word count: {len(words)} -> {' '.join(words)}")

    if errors:
        print("VERIFICATION FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        sys.exit(1)

    print("[check] All visual asset assertions passed.")


def main(argv: Iterable[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="WireGuard Plus editorial visual asset pipeline")
    parser.add_argument("--prepare", type=Path, help="Generate tokens/SVGs/banner/HTML wrappers and emit Chrome manifest JSON")
    parser.add_argument("--finalize", type=Path, help="Post-process raw PNGs from manifest JSON and run assertions")
    parser.add_argument("--single-test", action="store_true", help="Render ONLY social-preview.png once as a smoke test")
    parser.add_argument("--qa-dir", type=Path, help="Output directory for QA preview PNGs")
    parser.add_argument("--frame", nargs=2, metavar=("IN_IMG", "OUT_FILE"), help="Wrap a screenshot in screenshot-frame.html")
    parser.add_argument("--title", default="WireGuard Plus", help="Frame title for --frame")
    parser.add_argument("--subtitle", default="", help="Optional frame subtitle for --frame")
    parser.add_argument("--theme", choices=("dark", "light"), default="dark", help="Frame theme for --frame")
    parser.add_argument("--width", type=int, default=1440, help="Frame canvas width for --frame")
    parser.add_argument("--gif", nargs=2, metavar=("FRAMES_DIR", "OUT_FILE"), help="Export looping GIF or animated WebP")
    parser.add_argument("--fps", type=int, default=12, help="Frames per second for --gif")
    parser.add_argument("--max-width", type=int, default=960, help="Max width for --gif")
    parser.add_argument("--max-kb", type=int, default=2048, help="Target max file size in KB for --gif")
    parser.add_argument("--verify", action="store_true", help="Run assertions on generated assets")

    args = parser.parse_args(list(argv) if argv is not None else None)
    tokens = load_tokens()

    if args.prepare:
        fspec = None
        if args.frame:
            fspec = (Path(args.frame[0]), Path(args.frame[1]), args.title, args.subtitle, args.theme, args.width)
        prepare_jobs(tokens, args.prepare, single_test=args.single_test, qa_dir=args.qa_dir, frame_spec=fspec)
        return
    if args.finalize:
        finalize_jobs(tokens, args.finalize)
        return
    if args.gif:
        frames_dir, out_file = Path(args.gif[0]), Path(args.gif[1])
        out = export_animation(frames_dir, out_file, fps=args.fps, max_width=args.max_width, max_kb=args.max_kb)
        with Image.open(out) as im:
            n_frames = getattr(im, "n_frames", 1)
            print(f"[gif] {out} ({im.size[0]}x{im.size[1]}, {n_frames} frames, {out.stat().st_size} bytes)")
        return
    if args.verify:
        verify_all(tokens)
        return
    parser.print_help()


if __name__ == "__main__":
    main()
