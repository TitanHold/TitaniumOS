#!/usr/bin/env python3
"""Generate TitaniumOS splash frames, wallpapers, logos, and user avatar."""

from __future__ import annotations

import argparse
import io
import math
import subprocess
from pathlib import Path
from PIL import Image, ImageDraw

# Official TitaniumOS.org dark palette
BG_HEX = "#0d1015"
SURFACE_HEX = "#141922"
SURFACE_ALT_HEX = "#1b222e"
PRIMARY_HEX = "#1f4e79"
ACCENT_HEX = "#6ea8de"
INK_HEX = "#eef2f7"
MUTED_HEX = "#9aa7b8"
OK_HEX = "#4cc38a"
BORDER_HEX = "#263142"

BG_RGB = (0x0D, 0x10, 0x15)
SURFACE_RGB = (0x14, 0x19, 0x22)
PRIMARY_RGB = (0x1F, 0x4E, 0x79)
ACCENT_RGB = (0x6E, 0xA8, 0xDE)
INK_RGB = (0xEE, 0xF2, 0xF7)
OK_RGB = (0x4C, 0xC3, 0x8A)


def render_svg_rgba(svg_path: Path, width: int, height: int) -> Image.Image:
    """Rasterize an SVG to an exact-size RGBA Pillow image via rsvg-convert."""
    res = subprocess.run(
        ["rsvg-convert", "-w", str(width), "-h", str(height), str(svg_path)],
        check=True,
        capture_output=True,
    )
    img = Image.open(io.BytesIO(res.stdout)).convert("RGBA")
    if img.size != (width, height):
        img = img.resize((width, height), Image.Resampling.LANCZOS)
    return img


def render_svg_bytes_rgba(svg_text: str, width: int, height: int) -> Image.Image:
    """Rasterize an inline SVG document to an exact-size RGBA Pillow image via rsvg-convert."""
    res = subprocess.run(
        ["rsvg-convert", "-w", str(width), "-h", str(height)],
        input=svg_text.encode("utf-8"),
        check=True,
        capture_output=True,
    )
    img = Image.open(io.BytesIO(res.stdout)).convert("RGBA")
    if img.size != (width, height):
        img = img.resize((width, height), Image.Resampling.LANCZOS)
    return img


def build_splash_svg(frame: int) -> str:
    """Build 322x83 SVG for a single TitaniumOS frecon splash frame (scales cleanly to 2x)."""
    # Fade in wordmark over frames 1..4; progress bar grows across frames 1..13
    text_opacity = 1.0 if frame >= 4 else round(0.45 + 0.55 * (frame / 4.0), 3)
    dot_opacity = 1.0 if frame >= 5 else round(0.40 + 0.60 * (frame / 5.0), 3)
    bar_w = 180
    fill_w = max(8, int(round(bar_w * (frame / 13.0))))
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 322 83" width="322" height="83">
  <rect width="322" height="83" fill="{BG_HEX}"/>
  <g transform="translate(18, 12.5) scale(0.90625)">
    <polygon points="32,4 56,18 56,46 32,60 8,46 8,18" fill="{PRIMARY_HEX}" stroke="{ACCENT_HEX}" stroke-width="2.5"/>
    <polygon points="32,12 49,22 49,42 32,52 15,42 15,22" fill="{SURFACE_HEX}" stroke="{MUTED_HEX}" stroke-width="1.5"/>
    <path d="M21 25h22v4.5h-8.5V43h-5V29.5H21V25z" fill="{INK_HEX}"/>
    <circle cx="43.5" cy="39.5" r="2.5" fill="{OK_HEX}" fill-opacity="{dot_opacity}"/>
  </g>
  <text x="92" y="42" fill="{INK_HEX}" fill-opacity="{text_opacity}"
        font-family="DejaVu Sans, Liberation Sans, Noto Sans, sans-serif"
        font-size="24" font-weight="700" letter-spacing="-0.3">TitaniumOS</text>
  <rect x="92" y="54" width="{bar_w}" height="3" rx="1.5" fill="{BORDER_HEX}"/>
  <rect x="92" y="54" width="{fill_w}" height="3" rx="1.5" fill="{OK_HEX}"/>
</svg>
"""


def generate_splash_frames(out_dir: Path, _mark_svg: Path) -> None:
    """Generate 13 RGB (color_type=2, no alpha) boot_splash_frame PNGs at 1x and 2x."""
    specs = [
        ("100_percent", 322, 83),
        ("200_percent", 644, 166),
    ]
    for subdir, width, height in specs:
        target = out_dir / "splash" / subdir
        target.mkdir(parents=True, exist_ok=True)
        for frame in range(1, 14):
            canvas = render_svg_bytes_rgba(build_splash_svg(frame), width, height)
            # Frecon splash frames must be 8-bit RGB (color_type=2, no alpha)
            rgb = canvas.convert("RGB")
            rgb.save(target / f"boot_splash_frame{frame:02d}.png", format="PNG", optimize=True)


def generate_wallpapers(out_dir: Path, mark_svg: Path) -> None:
    """Generate dark machined-titanium JPEG wallpapers (large=3840x2160, small=1920x1080)."""
    wp_dir = out_dir / "wallpaper"
    wp_dir.mkdir(parents=True, exist_ok=True)

    for label, width, height in [("large", 3840, 2160), ("small", 1920, 1080)]:
        # Build smooth vertical/radial titanium gradient using a compact 256x144 grid upscaled
        gw, gh = 256, 144
        grad = Image.new("RGB", (gw, gh))
        px = grad.load()
        for y in range(gh):
            ny = y / (gh - 1)
            for x in range(gw):
                nx = x / (gw - 1)
                dist = math.hypot((nx - 0.5) * 1.4, ny - 0.45)
                glow = max(0.0, 1.0 - dist * 1.15)
                r = int(BG_RGB[0] + glow * (SURFACE_RGB[0] - BG_RGB[0] + 10))
                g = int(BG_RGB[1] + glow * (SURFACE_RGB[1] - BG_RGB[1] + 16))
                b = int(BG_RGB[2] + glow * (PRIMARY_RGB[2] - BG_RGB[2]) * 0.25)
                px[x, y] = (min(255, r), min(255, g), min(255, b))
        bg = grad.resize((width, height), Image.Resampling.BICUBIC).convert("RGBA")

        # Subtle architectural grid lines + centered geometric TitaniumOS watermark
        overlay = Image.new("RGBA", (width, height), (0, 0, 0, 0))
        draw = ImageDraw.Draw(overlay, "RGBA")
        step = width // 24
        for gx in range(step, width, step):
            draw.line([(gx, 0), (gx, height)], fill=(0x6E, 0xA8, 0xDE, 10), width=1)
        for gy in range(step, height, step):
            draw.line([(0, gy), (width, gy)], fill=(0x6E, 0xA8, 0xDE, 10), width=1)
        bg.alpha_composite(overlay)

        mark_dim = int(min(width, height) * 0.16)
        mark = render_svg_rgba(mark_svg, mark_dim, mark_dim)
        # Soften mark slightly so desktop icons/text remain crisp
        r_ch, g_ch, b_ch, a_ch = mark.split()
        a_ch = a_ch.point(lambda v: int(v * 0.85))
        mark = Image.merge("RGBA", (r_ch, g_ch, b_ch, a_ch))
        bg.alpha_composite(mark, ((width - mark_dim) // 2, (height - mark_dim) // 2))

        final_rgb = bg.convert("RGB")
        buf = io.BytesIO()
        final_rgb.save(buf, format="JPEG", quality=92, subsampling=0)
        jpg_bytes = buf.getvalue()
        for prefix in ("oem", "default", "guest", "child"):
            (wp_dir / f"{prefix}_{label}.jpg").write_bytes(jpg_bytes)


def generate_logos_and_avatar(out_dir: Path, mark_svg: Path, favicon_svg: Path) -> None:
    """Generate exact-size RGBA PNG logos, 384x384 user avatar, and dark/theme SVGs."""
    logo_dir = out_dir / "logos"
    logo_dir.mkdir(parents=True, exist_ok=True)

    # Product logos: use favicon.svg for 16px/24px crispness, titanium-mark.svg for >=32px
    for size in (16, 24, 32, 48, 64, 80, 96, 128, 160, 192, 256, 512):
        src_svg = favicon_svg if size <= 24 else mark_svg
        img = render_svg_rgba(src_svg, size, size)
        img.save(logo_dir / f"icon_{size}.png", format="PNG", optimize=True)

    # TitaniumOS wordmark PNGs (replaces Google wordmark rid=11346 in 100%/200% paks)
    wordmark_svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 90 34" width="90" height="34" fill="none">'
        f'<g transform="translate(1, 6) scale(0.34375)">'
        f'<polygon points="32,4 56,18 56,46 32,60 8,46 8,18" fill="{PRIMARY_HEX}" stroke="{ACCENT_HEX}" stroke-width="3"/>'
        f'<polygon points="32,12 49,22 49,42 32,52 15,42 15,22" fill="{SURFACE_HEX}" stroke="{MUTED_HEX}" stroke-width="2"/>'
        f'<path d="M21 25h22v4.5h-8.5V43h-5V29.5H21V25z" fill="{INK_HEX}"/>'
        f'<circle cx="43.5" cy="39.5" r="2.5" fill="{OK_HEX}"/>'
        f'</g>'
        f'<text x="24" y="20.5" fill="{ACCENT_HEX}" '
        f'font-family="DejaVu Sans, Liberation Sans, Noto Sans, sans-serif" '
        f'font-size="9.8" font-weight="700" letter-spacing="-0.25">TitaniumOS</text>'
        f'</svg>\n'
    )
    for w, h, out_name in [(90, 34, "wordmark_90x34.png"), (180, 68, "wordmark_180x68.png")]:
        img = render_svg_bytes_rgba(wordmark_svg, w, h)
        img.save(logo_dir / out_name, format="PNG", optimize=True)

    # 171x32 and 342x64 TitaniumOS wordmarks (replaces IDR_PRODUCT_LOGO 37214 & IDR_PRODUCT_LOGO_WHITE 37215)
    for variant, text_hex in [("light", PRIMARY_HEX), ("dark", INK_HEX)]:
        ver_wordmark_svg = (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 171 32" width="171" height="32" fill="none">'
            f'<g transform="translate(2, 2) scale(0.4375)">'
            f'<polygon points="32,4 56,18 56,46 32,60 8,46 8,18" fill="{PRIMARY_HEX}" stroke="{ACCENT_HEX}" stroke-width="3"/>'
            f'<polygon points="32,12 49,22 49,42 32,52 15,42 15,22" fill="{SURFACE_HEX}" stroke="{MUTED_HEX}" stroke-width="2"/>'
            f'<path d="M21 25h22v4.5h-8.5V43h-5V29.5H21V25z" fill="{INK_HEX}"/>'
            f'<circle cx="43.5" cy="39.5" r="2.5" fill="{OK_HEX}"/>'
            f'</g>'
            f'<text x="38" y="23" fill="{text_hex}" '
            f'font-family="DejaVu Sans, Liberation Sans, Noto Sans, sans-serif" '
            f'font-size="20" font-weight="700" letter-spacing="-0.4">TitaniumOS</text>'
            f'</svg>\n'
        )
        for w, h, out_name in [
            (171, 32, f"wordmark_171x32_{variant}.png"),
            (342, 64, f"wordmark_342x64_{variant}.png"),
        ]:
            img = render_svg_bytes_rgba(ver_wordmark_svg, w, h)
            img.save(logo_dir / out_name, format="PNG", optimize=True)

    # product_logo_48.png alias
    (logo_dir / "product_logo_48.png").write_bytes((logo_dir / "icon_48.png").read_bytes())

    # 384x384 TitaniumUser avatar (circular #141922 badge with #263142 ring + mark)
    av_size = 384
    avatar = Image.new("RGBA", (av_size, av_size), (0, 0, 0, 0))
    ad = ImageDraw.Draw(avatar, "RGBA")
    ad.ellipse([8, 8, av_size - 8, av_size - 8], fill=(*SURFACE_RGB, 255), outline=(*ACCENT_RGB, 255), width=6)
    inner_mark = render_svg_rgba(mark_svg, 256, 256)
    avatar.alpha_composite(inner_mark, ((av_size - 256) // 2, (av_size - 256) // 2))
    avatar.save(logo_dir / "avatar_384.png", format="PNG", optimize=True)

    # 24x24 chrome_logo_dark.svg replacement (rid=51897)
    (logo_dir / "chrome_logo_dark.svg").write_text(
        '<svg width="24" height="24" viewBox="0 0 64 64" fill="none" xmlns="http://www.w3.org/2000/svg">'
        '<polygon points="32,4 56,18 56,46 32,60 8,46 8,18" fill="#1f4e79" stroke="#6ea8de" stroke-width="3"/>'
        '<polygon points="32,12 49,22 49,42 32,52 15,42 15,22" fill="#141922" stroke="#9aa7b8" stroke-width="2"/>'
        '<path d="M21 25h22v4.5h-8.5V43h-5V29.5H21V25z" fill="#eef2f7"/>'
        '<circle cx="43.5" cy="39.5" r="2.5" fill="#4cc38a"/>'
        '</svg>\n',
        encoding="utf-8",
    )

    # 24x24 card_chrome_product replacement (rid=29561)
    (logo_dir / "card_chrome_product.svg").write_text(
        '<svg id="card_chrome_product" xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24">'
        '<polygon points="12,2 21,7 21,17 12,22 3,17 3,7" fill="none" stroke="var(--cros-sys-on_primary_container)" stroke-width="1.8"/>'
        '<path d="M7.5 8.5h9v2h-3.4v6.5h-2.2v-6.5H7.5v-2z" fill="var(--cros-sys-on_primary_container)"/>'
        '<circle cx="16.5" cy="15.5" r="1.2" fill="#4cc38a"/>'
        '</svg>\n',
        encoding="utf-8",
    )

    # Exact-viewBox TitaniumOS mark SVGs for About / Settings / NTP (resources.pak rids 11154, 11155, 11206)
    for dim, out_name in [(256, "product_logo_256.svg"), (160, "product_logo_160.svg"), (528, "product_logo_528.svg")]:
        scale = dim / 64.0
        (logo_dir / out_name).write_text(
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{dim}" height="{dim}" viewBox="0 0 {dim} {dim}" fill="none">'
            f'<g transform="scale({scale:.6g})">'
            f'<polygon points="32,4 56,18 56,46 32,60 8,46 8,18" fill="{PRIMARY_HEX}" stroke="{ACCENT_HEX}" stroke-width="2.5"/>'
            f'<polygon points="32,12 49,22 49,42 32,52 15,42 15,22" fill="{SURFACE_HEX}" stroke="{MUTED_HEX}" stroke-width="1.5"/>'
            f'<path d="M21 25h22v4.5h-8.5V43h-5V29.5H21V25z" fill="{INK_HEX}"/>'
            f'<circle cx="43.5" cy="39.5" r="2.5" fill="{OK_HEX}"/>'
            f'</g></svg>\n',
            encoding="utf-8",
        )

    # 272x92 TitaniumOS NTP wordmark SVG replacement (resources.pak rid=52431)
    (logo_dir / "ntp_logo_272x92.svg").write_text(
        f'<svg xmlns="http://www.w3.org/2000/svg" width="272" height="92" viewBox="0 0 272 92" fill="none">'
        f'<g transform="translate(10, 14)">'
        f'<polygon points="32,4 56,18 56,46 32,60 8,46 8,18" fill="{PRIMARY_HEX}" stroke="{ACCENT_HEX}" stroke-width="2.5"/>'
        f'<polygon points="32,12 49,22 49,42 32,52 15,42 15,22" fill="{SURFACE_HEX}" stroke="{MUTED_HEX}" stroke-width="1.5"/>'
        f'<path d="M21 25h22v4.5h-8.5V43h-5V29.5H21V25z" fill="{INK_HEX}"/>'
        f'<circle cx="43.5" cy="39.5" r="2.5" fill="{OK_HEX}"/>'
        f'</g>'
        f'<text x="84" y="56" fill="{ACCENT_HEX}" font-family="DejaVu Sans, Liberation Sans, sans-serif" '
        f'font-size="30" font-weight="700" letter-spacing="-0.5">TitaniumOS</text>'
        f'</svg>\n',
        encoding="utf-8",
    )

    # 32x32 TitaniumOS hexagonal mark SVG replacement (resources.pak rid=18302)
    (logo_dir / "google_g_32.svg").write_text(
        f'<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 64 64" fill="none">'
        f'<polygon points="32,4 56,18 56,46 32,60 8,46 8,18" fill="{PRIMARY_HEX}" stroke="{ACCENT_HEX}" stroke-width="3"/>'
        f'<polygon points="32,12 49,22 49,42 32,52 15,42 15,22" fill="{SURFACE_HEX}" stroke="{MUTED_HEX}" stroke-width="2"/>'
        f'<path d="M21 25h22v4.5h-8.5V43h-5V29.5H21V25z" fill="{INK_HEX}"/>'
        f'<circle cx="43.5" cy="39.5" r="2.5" fill="{OK_HEX}"/>'
        f'</svg>\n',
        encoding="utf-8",
    )

    # 16x16 neutral cloud-drive SVG replacement (resources.pak rid=52371)
    (logo_dir / "cloud_drive_16.svg").write_text(
        f'<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 16 16" fill="none">'
        f'<path d="M4.5 13h7.25a2.75 2.75 0 0 0 .48-5.46A4 4 0 0 0 4.5 6.2a2.5 2.5 0 0 0 0 6.8z" '
        f'fill="{PRIMARY_HEX}" stroke="{ACCENT_HEX}" stroke-width="1.25" stroke-linejoin="round"/>'
        f'</svg>\n',
        encoding="utf-8",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mark-svg", required=True, type=Path)
    parser.add_argument("--favicon-svg", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    generate_splash_frames(args.out, args.mark_svg)
    generate_wallpapers(args.out, args.mark_svg)
    generate_logos_and_avatar(args.out, args.mark_svg, args.favicon_svg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
