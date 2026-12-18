#!/usr/bin/env python3
"""
Visual & Backlight Enhancement Script for Card-by-Pics NFC/RFID Inspection.
Enhances backlit PVC/ID cards to expose internal copper/aluminum antenna coils,
chip die silhouettes, contact pads, and faint printed serial numbers.
"""

import argparse
import json
import sys
from pathlib import Path

try:
    import cv2
    import numpy as np
except ImportError as exc:
    print(json.dumps({"error": f"Missing required library (cv2/numpy): {exc}"}))
    sys.exit(1)


CR80_ASPECT = 85.60 / 53.98  # ~1.5858


def enhance_card(input_path: Path, output_dir: Path) -> dict:
    if not input_path.exists():
        raise FileNotFoundError(f"Input image not found: {input_path}")

    img = cv2.imread(str(input_path))
    if img is None:
        raise ValueError(f"Failed to decode image: {input_path}")

    output_dir.mkdir(parents=True, exist_ok=True)
    h, w = img.shape[:2]
    aspect = max(w, h) / max(1, min(w, h))

    # Color channel & brightness diagnostics
    b_mean, g_mean, r_mean = [float(x) for x in cv2.mean(img)[:3]]
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    sharpness = float(cv2.Laplacian(gray, cv2.CV_64F).var())
    mean_luma = float(np.mean(gray))
    red_dominance = float(r_mean / max(1.0, (g_mean + b_mean) / 2.0))

    # 1. Backlight / Coil Enhancement:
    # Flashlight shining through white/opaque PVC shifts strongly toward red/orange,
    # while internal copper coils absorb light cleanly in the Red & LAB Lightness channels.
    lab = cv2.cvtColor(img, cv2.COLOR_BGR2LAB)
    l_ch, a_ch, b_ch = cv2.split(lab)
    clahe = cv2.createCLAHE(clipLimit=4.0, tileGridSize=(8, 8))
    l_enh = clahe.apply(l_ch)

    r_ch = img[:, :, 2]
    r_enh = clahe.apply(r_ch)

    # Blend enhanced Luminance + Red channel and invert subtly where helpful
    blended = cv2.addWeighted(r_enh, 0.6, l_enh, 0.4, 0)
    coil_vis = cv2.applyColorMap(blended, cv2.COLORMAP_BONE)

    coil_out = output_dir / "coil_backlight_clahe.png"
    cv2.imwrite(str(coil_out), coil_vis)

    # 2. High-Pass Structural & Edge View:
    # Exposes subtle coil loops, embossed/printed serial digits, and pad outlines.
    blur = cv2.GaussianBlur(blended, (21, 21), 0)
    high_pass = cv2.addWeighted(blended, 1.8, blur, -0.8, 128)
    sobelx = cv2.Sobel(blended, cv2.CV_16S, 1, 0, ksize=3)
    sobely = cv2.Sobel(blended, cv2.CV_16S, 0, 1, ksize=3)
    grad = cv2.convertScaleAbs(cv2.addWeighted(cv2.absdiff(sobelx, 0), 0.5, cv2.absdiff(sobely, 0), 0.5, 0))
    edges_combined = cv2.addWeighted(high_pass, 0.65, grad, 0.55, 0)

    edges_out = output_dir / "structure_edges.png"
    cv2.imwrite(str(edges_out), edges_combined)

    return {
        "input": str(input_path),
        "dimensions": {"width": w, "height": h},
        "aspect_ratio": round(aspect, 3),
        "cr80_aspect_match": abs(aspect - CR80_ASPECT) <= 0.15,
        "mean_luma": round(mean_luma, 1),
        "red_dominance_ratio": round(red_dominance, 2),
        "likely_backlit_photo": red_dominance >= 1.25,
        "sharpness_laplacian": round(sharpness, 1),
        "outputs": {
            "coil_backlight_clahe": str(coil_out),
            "structure_edges": str(edges_out),
        },
        "visual_guidance": (
            "Open both output PNGs with read_file. Look for thick circular multi-turn loops (125 kHz LF) "
            "vs 3-6 turn rectangular perimeter loops (13.56 MHz HF NFC) vs dual coils."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Enhance NFC/RFID card photo to inspect internal antenna coils and markings.")
    parser.add_argument("--input", required=True, help="Path to input card image")
    parser.add_argument("--output-dir", required=True, help="Directory to save enhanced diagnostic PNGs")
    args = parser.parse_args()

    result = enhance_card(Path(args.input), Path(args.output_dir))
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
