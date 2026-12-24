#!/usr/bin/env python3
"""Build world.json, the map outlines, from public-domain Natural Earth files. Run only to change the map.

Usage: python3 make_map.py ne_110m_admin_0_countries.geojson ne_50m_admin_0_countries.geojson
Files: https://github.com/nvkelso/natural-earth-vector/tree/master/geojson
"""

import json
import math
import sys
from pathlib import Path

WIDTH = 2000
SCALE = WIDTH / 5.41326  # width of the Equal Earth projection at radius 1
CENTRE = 11  # degrees east; puts the edge of the map in the Bering Strait


def project(lon, lat):
    """Equal Earth projection (Savric, Patterson, Jenny 2018), so shaded areas compare fairly."""
    a = (1.340264, -0.081106, 0.000893, 0.003796)
    t = math.asin(math.sqrt(3) / 2 * math.sin(math.radians(lat)))
    slope = 9 * a[3] * t**8 + 7 * a[2] * t**6 + 3 * a[1] * t**2 + a[0]
    x = 2 * math.sqrt(3) * math.radians(lon) * math.cos(t) / (3 * slope)
    y = a[3] * t**9 + a[2] * t**7 + a[1] * t**3 + a[0] * t
    return round(x * SCALE), round(-y * SCALE)


def shift(lon):
    return (lon - CENTRE + 180) % 360 - 180


def place(ring):
    """Project a ring, moved as one piece so none is torn across the edge of the map."""
    middle = (min(p[0] for p in ring) + max(p[0] for p in ring)) / 2
    offset = shift(middle) - middle
    return [project(p[0] + offset, p[1]) for p in ring]


def outline(points):
    points = [p for i, p in enumerate(points) if i == 0 or p != points[i - 1]]
    if len(points) < 4:
        return ""
    steps = (f"{b[0] - a[0]} {b[1] - a[1]}" for a, b in zip(points, points[1:-1]))
    return f"M{points[0][0]} {points[0][1]}l" + " ".join(steps).replace(" -", "-") + "z"


def label(feature):
    return project(shift(feature["properties"]["LABEL_X"]), feature["properties"]["LABEL_Y"])


def code(feature):
    iso = feature["properties"]["ISO_A2_EH"]
    return iso if iso != "-99" else ""


def main():
    coarse, fine = (json.loads(Path(p).read_text(encoding="utf-8"))["features"] for p in sys.argv[1:3])
    shapes, xs, ys = [], [], []
    for f in coarse:
        if code(f) == "AQ":
            continue
        g = f["geometry"]
        polygons = [g["coordinates"]] if g["type"] == "Polygon" else g["coordinates"]
        rings = [place(ring) for polygon in polygons for ring in polygon]
        shapes.append([code(f), "".join(outline(ring) for ring in rings), *label(f)])
        for ring in rings:
            xs += [x for x, _ in ring]
            ys += [y for _, y in ring]
    # Places too small for the coarse map are drawn as dots.
    drawn = {s[0] for s in shapes} | {"AQ"}
    dots = [[code(f), *label(f)] for f in fine if code(f) not in drawn]
    box = [min(xs) - 10, min(ys) - 10, max(xs) - min(xs) + 20, max(ys) - min(ys) + 20]
    out = {"box": box, "shapes": shapes, "dots": dots}
    Path(__file__).with_name("world.json").write_text(json.dumps(out, separators=(",", ":")) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
