#!/usr/bin/env python3
"""Reproducible multi-surface icon and social-preview generator for TerraTTY.

Zero external Python dependencies: uses headless Chrome (macOS) or rsvg-convert
for vector rasterization, macOS `sips` + `iconutil` for `.icns`, and Python stdlib
`struct` for multi-size Windows `.ico` (PNG-in-ICO, 16..256px).
"""

from __future__ import annotations

import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
MASTER_SVG = ROOT / "assets" / "icons" / "terratty-logo.svg"
SOCIAL_SVG = ROOT / "assets" / "social-preview.svg"
BUNDLE_DIR = ROOT / "assets" / "bundle"
ICONS_DIR = ROOT / "assets" / "icons"

CHROME_CANDIDATES = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    shutil.which("google-chrome") or "",
    shutil.which("chromium") or "",
]


def find_chrome() -> str:
    for candidate in CHROME_CANDIDATES:
        if candidate and pathlib.Path(candidate).exists():
            return candidate
    raise RuntimeError("No Chromium/Chrome binary found for SVG rasterization")


def rasterize_svg_chrome(
    svg_path: pathlib.Path,
    out_png: pathlib.Path,
    width: int,
    height: int,
    transparent: bool,
) -> None:
    chrome = find_chrome()
    svg_text = svg_path.read_text(encoding="utf-8")
    bg = "transparent" if transparent else "#fbfaf8"
    html = (
        "<!doctype html><html><head><meta charset='utf-8'><style>"
        f"html,body{{margin:0;padding:0;width:{width}px;height:{height}px;"
        f"overflow:hidden;background:{bg};}}"
        f"svg{{display:block;width:{width}px;height:{height}px;}}"
        "</style></head><body>"
        f"{svg_text}"
        "</body></html>"
    )
    with tempfile.TemporaryDirectory(prefix="terratty-icon-") as tmp:
        tmp_dir = pathlib.Path(tmp)
        html_path = tmp_dir / "render.html"
        html_path.write_text(html, encoding="utf-8")
        cmd = [
            chrome,
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--hide-scrollbars",
            "--force-device-scale-factor=1",
            f"--window-size={width},{height}",
            f"--screenshot={out_png}",
        ]
        if transparent:
            cmd.append("--default-background-color=00000000")
        cmd.append(html_path.as_uri())
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if not out_png.exists() or out_png.stat().st_size == 0:
        raise RuntimeError(f"Failed to rasterize {svg_path} -> {out_png}")


def resize_png(src: pathlib.Path, dst: pathlib.Path, size: int) -> None:
    subprocess.run(
        ["sips", "-z", str(size), str(size), str(src), "--out", str(dst)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def build_ico(png_by_size: dict[int, bytes], out_ico: pathlib.Path) -> None:
    """Pack PNG images into a Windows multi-size .ico container (Vista-Win11)."""
    sizes = sorted(png_by_size.keys())
    count = len(sizes)
    header = struct.pack("<HHH", 0, 1, count)
    offset = 6 + 16 * count
    entries = []
    blobs = []
    for sz in sizes:
        blob = png_by_size[sz]
        dim = 0 if sz >= 256 else sz
        entries.append(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(blob), offset))
        blobs.append(blob)
        offset += len(blob)
    out_ico.write_bytes(header + b"".join(entries) + b"".join(blobs))


def main() -> int:
    if not MASTER_SVG.exists():
        print(f"ERROR: master SVG not found: {MASTER_SVG}", file=sys.stderr)
        return 1

    BUNDLE_DIR.mkdir(parents=True, exist_ok=True)
    ICONS_DIR.mkdir(parents=True, exist_ok=True)

    app_icon_png = BUNDLE_DIR / "AppIcon.png"
    print(f"[generate-icons] Rasterizing {MASTER_SVG.name} -> {app_icon_png} (1024x1024)...")
    rasterize_svg_chrome(MASTER_SVG, app_icon_png, 1024, 1024, transparent=True)

    # Export in-app Retina icon PNGs (128px for 64pt@2x / 48pt@2x UI emblems, 256px reference)
    for px in (128, 256):
        out = ICONS_DIR / f"terratty-logo-{px}.png"
        resize_png(app_icon_png, out, px)
        print(f"[generate-icons] Wrote {out.relative_to(ROOT)} ({out.stat().st_size} bytes)")

    # Generate macOS AppIcon.icns
    with tempfile.TemporaryDirectory(prefix="terratty-iconset-") as tmp:
        iconset = pathlib.Path(tmp) / "AppIcon.iconset"
        iconset.mkdir()
        for base in (16, 32, 128, 256, 512):
            resize_png(app_icon_png, iconset / f"icon_{base}x{base}.png", base)
            resize_png(app_icon_png, iconset / f"icon_{base}x{base}@2x.png", base * 2)
        icns_path = BUNDLE_DIR / "AppIcon.icns"
        subprocess.run(
            ["iconutil", "-c", "icns", str(iconset), "-o", str(icns_path)],
            check=True,
        )
        print(f"[generate-icons] Wrote {icns_path.relative_to(ROOT)} ({icns_path.stat().st_size} bytes)")

        # Generate Windows multi-size .ico (16, 24, 32, 48, 64, 128, 256)
        ico_pngs: dict[int, bytes] = {}
        for sz in (16, 24, 32, 48, 64, 128, 256):
            p = pathlib.Path(tmp) / f"ico_{sz}.png"
            resize_png(app_icon_png, p, sz)
            ico_pngs[sz] = p.read_bytes()
        ico_path = BUNDLE_DIR / "terratty.ico"
        build_ico(ico_pngs, ico_path)
        print(f"[generate-icons] Wrote {ico_path.relative_to(ROOT)} ({ico_path.stat().st_size} bytes)")

    # Rasterize 1280x640 GitHub Social Preview
    if SOCIAL_SVG.exists():
        social_png = ROOT / "assets" / "social-preview.png"
        print(f"[generate-icons] Rasterizing {SOCIAL_SVG.name} -> {social_png} (1280x640)...")
        rasterize_svg_chrome(SOCIAL_SVG, social_png, 1280, 640, transparent=False)
        print(f"[generate-icons] Wrote {social_png.relative_to(ROOT)} ({social_png.stat().st_size} bytes)")

    print("[generate-icons] Done.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
