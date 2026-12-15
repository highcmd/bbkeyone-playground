#!/usr/bin/env python3
"""Pillow replacement for vendor/lineage/bootanimation/generate-bootanimation.sh
(ImageMagick is not installed on this host). Usage: gen-bootanimation.py SRC_TOP WIDTH HEIGHT OUT_ZIP"""
import io, sys, tarfile, zipfile
from PIL import Image
top, w, h, out = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
iw = min(w, h); ih = iw // 3
d = f"{top}/vendor/lineage/bootanimation"
desc = f"{iw} {ih} 60\n" + open(f"{d}/desc.txt").read()
with tarfile.open(f"{d}/bootanimation.tar") as t, zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as z:
    z.writestr("desc.txt", desc)
    for m in sorted(t.getmembers(), key=lambda m: m.name):
        if not m.isfile() or not m.name.endswith(".png"):
            continue
        im = Image.open(io.BytesIO(t.extractfile(m).read())).convert("RGBA")
        im.thumbnail((iw, ih), Image.LANCZOS)   # like mogrify -resize WxH (keep aspect)
        im = im.quantize(250)                   # like -colors 250
        b = io.BytesIO(); im.save(b, "PNG", optimize=True)
        z.writestr(m.name.lstrip("./"), b.getvalue())
