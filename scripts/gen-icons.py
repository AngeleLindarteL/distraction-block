#!/usr/bin/env python3
"""Regenerates app/ui/icons.svg (inline SVG sprite) from local copies of
lucide-static (ISC) and simple-icons (CC0).

Usage: python3 scripts/gen-icons.py <lucide-static/icons dir> <simple-icons/icons dir>
(e.g. after `npm pack lucide-static simple-icons` and extracting both).
"""
import re
import sys
from pathlib import Path

LUCIDE = ["activity", "arrow-right", "ban", "calendar", "chart-column", "chevron-left",
          "circle-check", "clock", "download", "feather", "globe", "hand", "hourglass",
          "house", "layers", "lock", "lock-open", "minus", "monitor", "moon", "plus",
          "power", "rotate-ccw", "settings", "shield", "shield-check", "shield-off", "sun",
          "timer", "undo-2", "x"]
BRANDS = {"instagram": "instagram", "facebook": "facebook", "threads": "threads",
          "tiktok": "tiktok", "x": "x", "reddit": "reddit", "youtube": "youtube",
          "snapchat": "snapchat", "linkedin": "linkedin", "pinterest": "pinterest",
          "twitch": "twitch", "bluesky": "bluesky", "tumblr": "tumblr"}


def inner(svg: str) -> str:
    body = re.search(r"<svg[^>]*>(.*)</svg>", svg, re.S).group(1)
    body = re.sub(r"<title>.*?</title>", "", body, flags=re.S)
    return re.sub(r"\s+", " ", body).strip()


def main() -> None:
    lucide, brands = Path(sys.argv[1]), Path(sys.argv[2])
    out = ['<svg xmlns="http://www.w3.org/2000/svg" style="display:none">',
           "<!-- Lucide icons (ISC) https://lucide.dev · Simple Icons (CC0) https://simpleicons.org -->"]
    for name in LUCIDE:
        body = inner((lucide / f"{name}.svg").read_text())
        out.append(f'<symbol id="i-{name}" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
                   f'stroke-width="2" stroke-linecap="round" stroke-linejoin="round">{body}</symbol>')
    for net, slug in BRANDS.items():
        body = inner((brands / f"{slug}.svg").read_text())
        out.append(f'<symbol id="b-{net}" viewBox="0 0 24 24" fill="currentColor">{body}</symbol>')
    # The custom network uses the globe glyph as its "brand".
    globe = inner((lucide / "globe.svg").read_text())
    out.append(f'<symbol id="b-custom" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
               f'stroke-width="2" stroke-linecap="round" stroke-linejoin="round">{globe}</symbol>')
    out.append("</svg>")
    Path(__file__).resolve().parent.parent.joinpath("app/ui/icons.svg").write_text("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
