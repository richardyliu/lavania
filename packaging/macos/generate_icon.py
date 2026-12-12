"""Generate the macOS AppIcon.icns bundle for Lavania Desktop.

Renders a high-resolution, minimalist geometric Lavania prism/constellation icon
on a deep obsidian-indigo macOS squircle using Pillow and compiles all standard
`.iconset` sizes into an `.icns` archive via `/usr/bin/iconutil`.
"""

from __future__ import annotations

import argparse
import math
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

ICONSET_SPECS: tuple[tuple[int, int], ...] = (
    (16, 1),
    (16, 2),
    (32, 1),
    (32, 2),
    (128, 1),
    (128, 2),
    (256, 1),
    (256, 2),
    (512, 1),
    (512, 2),
)

_CANVAS = 2048  # 2x supersampled master canvas for sharp anti-aliasing


def _lerp(a: float, b: float, t: float) -> float:
    return a + (b - a) * t


def _lerp_color(
    c1: tuple[int, int, int],
    c2: tuple[int, int, int],
    t: float,
) -> tuple[int, int, int]:
    clamped = max(0.0, min(1.0, t))
    return (
        int(round(_lerp(c1[0], c2[0], clamped))),
        int(round(_lerp(c1[1], c2[1], clamped))),
        int(round(_lerp(c1[2], c2[2], clamped))),
    )


def _build_squircle_mask(size: int, margin: int, radius: int) -> Image.Image:
    """Create a smooth macOS-style rounded-square mask."""
    mask = Image.new("L", (size, size), 0)
    draw = ImageDraw.Draw(mask)
    box = (margin, margin, size - margin - 1, size - margin - 1)
    draw.rounded_rectangle(box, radius=radius, fill=255)
    return mask


def _build_background_gradient(size: int) -> Image.Image:
    """Create a deep obsidian-indigo diagonal gradient backdrop."""
    # Render a small gradient image and smoothly resize with bicubic filtering.
    grid = 256
    bg = Image.new("RGBA", (grid, grid))
    pixels = bg.load()
    assert pixels is not None

    top_left = (10, 14, 28)  # Deep obsidian
    mid_indigo = (22, 29, 64)  # Rich midnight indigo
    bottom_right = (14, 18, 42)  # Deep slate-indigo

    for y in range(grid):
        ny = y / (grid - 1)
        for x in range(grid):
            nx = x / (grid - 1)
            diag = 0.55 * ny + 0.45 * nx
            if diag < 0.55:
                r, g, b = _lerp_color(top_left, mid_indigo, diag / 0.55)
            else:
                r, g, b = _lerp_color(mid_indigo, bottom_right, (diag - 0.55) / 0.45)
            pixels[x, y] = (r, g, b, 255)

    return bg.resize((size, size), Image.Resampling.BICUBIC)


def _draw_radial_glow(
    size: int,
    center: tuple[float, float],
    radius: float,
    color: tuple[int, int, int],
    peak_alpha: int,
) -> Image.Image:
    """Render a soft radial luminous glow layer."""
    layer = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(layer)
    cx, cy = center
    steps = 36
    for idx in range(steps, 0, -1):
        frac = idx / steps
        r = radius * frac
        falloff = (1.0 - frac) ** 2.1
        alpha = int(round(peak_alpha * falloff))
        if alpha <= 0:
            continue
        draw.ellipse(
            (cx - r, cy - r, cx + r, cy + r),
            fill=(color[0], color[1], color[2], alpha),
        )
    return layer.filter(ImageFilter.GaussianBlur(radius=size * 0.015))


def _hex_vertices(
    cx: float,
    cy: float,
    radius: float,
    rotation_deg: float = -90.0,
) -> list[tuple[float, float]]:
    vertices: list[tuple[float, float]] = []
    for idx in range(6):
        angle = math.radians(rotation_deg + idx * 60.0)
        vertices.append((cx + radius * math.cos(angle), cy + radius * math.sin(angle)))
    return vertices


def _draw_glowing_segment(
    base: Image.Image,
    p1: tuple[float, float],
    p2: tuple[float, float],
    width: int,
    color: tuple[int, int, int, int],
    glow_color: tuple[int, int, int, int] | None = None,
    glow_blur: float = 18.0,
) -> None:
    if glow_color is not None:
        glow = Image.new("RGBA", base.size, (0, 0, 0, 0))
        gdraw = ImageDraw.Draw(glow)
        gdraw.line([p1, p2], fill=glow_color, width=int(width * 2.2))
        glow = glow.filter(ImageFilter.GaussianBlur(radius=glow_blur))
        base.alpha_composite(glow)

    draw = ImageDraw.Draw(base)
    draw.line([p1, p2], fill=color, width=width)


def _draw_constellation_node(
    base: Image.Image,
    center: tuple[float, float],
    radius: float,
    halo_color: tuple[int, int, int],
    core_color: tuple[int, int, int] = (248, 252, 255),
) -> None:
    cx, cy = center
    glow = Image.new("RGBA", base.size, (0, 0, 0, 0))
    gdraw = ImageDraw.Draw(glow)
    outer_r = radius * 2.7
    gdraw.ellipse(
        (cx - outer_r, cy - outer_r, cx + outer_r, cy + outer_r),
        fill=(halo_color[0], halo_color[1], halo_color[2], 145),
    )
    glow = glow.filter(ImageFilter.GaussianBlur(radius=radius * 0.95))
    base.alpha_composite(glow)

    draw = ImageDraw.Draw(base)
    ring_r = radius * 1.22
    draw.ellipse(
        (cx - ring_r, cy - ring_r, cx + ring_r, cy + ring_r),
        fill=(halo_color[0], halo_color[1], halo_color[2], 235),
    )
    draw.ellipse(
        (cx - radius, cy - radius, cx + radius, cy + radius),
        fill=(core_color[0], core_color[1], core_color[2], 255),
    )


def render_master_icon() -> Image.Image:
    """Render a 1024x1024 RGBA master Lavania macOS app icon."""
    size = _CANVAS
    margin = int(size * 0.097)  # ~100px inset on a 1024px canvas
    corner_radius = int(size * 0.185)  # Apple HIG squircle curvature
    cx = size / 2.0
    cy = size / 2.0

    canvas = Image.new("RGBA", (size, size), (0, 0, 0, 0))

    # Subtle ambient drop shadow beneath the squircle tile.
    shadow_mask = _build_squircle_mask(size, margin=margin, radius=corner_radius)
    shadow = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    shadow_fill = Image.new("RGBA", (size, size), (4, 6, 16, 115))
    shadow.paste(shadow_fill, (0, int(size * 0.016)), shadow_mask)
    shadow = shadow.filter(ImageFilter.GaussianBlur(radius=size * 0.022))
    canvas.alpha_composite(shadow)

    # Clipped obsidian-indigo tile with luminous internal aura.
    tile = _build_background_gradient(size)
    tile.alpha_composite(
        _draw_radial_glow(
            size,
            center=(cx - size * 0.14, cy - size * 0.16),
            radius=size * 0.44,
            color=(79, 70, 229),  # Indigo luminescence
            peak_alpha=115,
        )
    )
    tile.alpha_composite(
        _draw_radial_glow(
            size,
            center=(cx + size * 0.16, cy + size * 0.18),
            radius=size * 0.38,
            color=(56, 189, 248),  # Cyan luminescence
            peak_alpha=88,
        )
    )

    # Subtle glass specular highlight near top edge.
    rim = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    rim_draw = ImageDraw.Draw(rim)
    rim_box = (margin + 6, margin + 6, size - margin - 7, size - margin - 7)
    rim_draw.rounded_rectangle(
        rim_box,
        radius=corner_radius - 4,
        outline=(165, 195, 255, 72),
        width=6,
    )
    tile.alpha_composite(rim)

    # Compose clipped tile onto canvas.
    tile_clipped = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    tile_clipped.paste(tile, (0, 0), shadow_mask)
    canvas.alpha_composite(tile_clipped)

    # Minimalist geometric Lavania prism + constellation mark.
    artwork = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    outer_r = size * 0.285
    outer_hex = _hex_vertices(cx, cy, outer_r, rotation_deg=-90.0)
    # Vertices: 0=top, 1=upper-right, 2=lower-right, 3=bottom, 4=lower-left, 5=upper-left

    # Translucent faceted crystal planes inside the outer hexagon.
    facets = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    fdraw = ImageDraw.Draw(facets)
    core = (cx, cy - size * 0.015)
    fdraw.polygon([outer_hex[0], outer_hex[1], core], fill=(125, 211, 252, 34))
    fdraw.polygon([outer_hex[0], core, outer_hex[5]], fill=(165, 180, 252, 42))
    fdraw.polygon([outer_hex[1], outer_hex[2], core], fill=(99, 102, 241, 26))
    fdraw.polygon([outer_hex[2], outer_hex[3], core], fill=(56, 189, 248, 38))
    fdraw.polygon([outer_hex[3], outer_hex[4], core], fill=(79, 70, 229, 32))
    fdraw.polygon([outer_hex[4], outer_hex[5], core], fill=(56, 189, 248, 22))
    artwork.alpha_composite(facets)

    # Outer prism wireframe edges.
    for idx in range(6):
        p1 = outer_hex[idx]
        p2 = outer_hex[(idx + 1) % 6]
        _draw_glowing_segment(
            artwork,
            p1,
            p2,
            width=14,
            color=(173, 216, 255, 220),
            glow_color=(56, 189, 248, 95),
            glow_blur=18.0,
        )

    # Inner prism structural chords (representing Points -> Lines -> Faces -> Root).
    inner_chords = (
        (outer_hex[0], core),
        (outer_hex[2], core),
        (outer_hex[4], core),
        (outer_hex[5], outer_hex[1]),
        (outer_hex[4], outer_hex[2]),
    )
    for p1, p2 in inner_chords:
        _draw_glowing_segment(
            artwork,
            p1,
            p2,
            width=9,
            color=(196, 214, 255, 165),
            glow_color=(129, 140, 248, 70),
            glow_blur=14.0,
        )

    # Luminous minimalist "L" prism ridge highlighting Lavania identity.
    l_top = (cx - size * 0.088, cy - size * 0.145)
    l_corner = (cx - size * 0.088, cy + size * 0.118)
    l_right = (cx + size * 0.125, cy + size * 0.118)
    _draw_glowing_segment(
        artwork,
        l_top,
        l_corner,
        width=26,
        color=(240, 249, 255, 250),
        glow_color=(56, 189, 248, 175),
        glow_blur=24.0,
    )
    _draw_glowing_segment(
        artwork,
        l_corner,
        l_right,
        width=26,
        color=(240, 249, 255, 250),
        glow_color=(129, 140, 248, 175),
        glow_blur=24.0,
    )
    # Rounded cap join at the L corner.
    adraw = ImageDraw.Draw(artwork)
    cap_r = 13
    for pt in (l_top, l_corner, l_right):
        adraw.ellipse(
            (pt[0] - cap_r, pt[1] - cap_r, pt[0] + cap_r, pt[1] + cap_r),
            fill=(240, 249, 255, 255),
        )

    # Constellation vertices on the outer prism and focal Root star.
    node_colors = (
        (56, 189, 248),  # Top (cyan)
        (129, 140, 248),  # Upper-right (indigo)
        (56, 189, 248),  # Lower-right (cyan)
        (167, 139, 250),  # Bottom (violet)
        (96, 165, 250),  # Lower-left (sky)
        (129, 140, 248),  # Upper-left (indigo)
    )
    for vertex, color in zip(outer_hex, node_colors, strict=True):
        _draw_constellation_node(artwork, vertex, radius=24.0, halo_color=color)

    # Central Root constellation star.
    _draw_constellation_node(
        artwork,
        core,
        radius=34.0,
        halo_color=(56, 189, 248),
        core_color=(255, 255, 255),
    )

    canvas.alpha_composite(artwork)
    return canvas.resize((1024, 1024), Image.Resampling.LANCZOS)


def generate_icns(output_path: Path) -> Path:
    """Render all macOS iconset PNGs and compile them into an `.icns` file."""
    iconutil = shutil.which("iconutil") or "/usr/bin/iconutil"
    if not Path(iconutil).is_file():
        raise FileNotFoundError(
            "macOS iconutil not found at /usr/bin/iconutil; run this script on macOS."
        )

    master = render_master_icon()
    resolved_out = output_path.expanduser().resolve()
    resolved_out.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="lavania-iconset-") as tmpdir:
        iconset_dir = Path(tmpdir) / "AppIcon.iconset"
        iconset_dir.mkdir(parents=True, exist_ok=True)

        for base, scale in ICONSET_SPECS:
            dimension = base * scale
            scale_tag = f"@{scale}x" if scale > 1 else ""
            filename = f"icon_{base}x{base}{scale_tag}.png"
            resized = (
                master
                if dimension == master.width
                else master.resize((dimension, dimension), Image.Resampling.LANCZOS)
            )
            resized.save(iconset_dir / filename, format="PNG")

        subprocess.run(
            [iconutil, "-c", "icns", str(iconset_dir), "-o", str(resolved_out)],
            check=True,
        )

    if not resolved_out.is_file() or resolved_out.stat().st_size == 0:
        raise RuntimeError(f"iconutil did not produce a valid icon file at {resolved_out}")
    return resolved_out


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate the Lavania macOS AppIcon.icns file using Pillow and iconutil.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("build/AppIcon.icns"),
        help="Destination path for the compiled AppIcon.icns file (default: build/AppIcon.icns).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    out = generate_icns(args.out)
    size_kb = out.stat().st_size / 1024.0
    print(f"Generated macOS app icon: {out} ({size_kb:.1f} KiB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
