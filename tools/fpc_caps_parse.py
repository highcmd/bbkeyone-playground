#!/usr/bin/env python3
"""Parse fpctzapp real-capture dumps written by qsee_client --fpc-realgrab-loop.

File format (little endian):
  u32 magic 0x31435046 ('FPC1')
  u32 t (poll iteration)
  u32 sum (image checksum)
  u32 nz  (nonzero sampled bytes)
  0x2a00 bytes raw 56x192 8-bit raster
Repeated per capture.

Usage: fpc_caps_parse.py <caps.bin> [outdir]
Writes <outdir>/capNNN.pgm and prints one line per capture.
"""
import struct
import sys
import os

MAGIC = 0x31435046
SIZE = 0x2A00
W, H = 56, 192


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    path = sys.argv[1]
    outdir = sys.argv[2] if len(sys.argv) > 2 else os.path.join(
        os.path.dirname(os.path.abspath(path)), "caps")
    os.makedirs(outdir, exist_ok=True)
    data = open(path, "rb").read()
    off, n = 0, 0
    while off + 16 + SIZE <= len(data):
        magic, t, sm, nz = struct.unpack_from("<IIII", data, off)
        if magic != MAGIC:
            print("bad magic at %#x: %08x" % (off, magic))
            break
        img = data[off + 16: off + 16 + SIZE]
        off += 16 + SIZE
        n += 1
        pgm = os.path.join(outdir, "cap%03d_t%d_s%08x.pgm" % (n, t, sm))
        with open(pgm, "wb") as f:
            f.write(b"P5\n%d %d\n255\n" % (W, H))
            f.write(img)
        lo, hi = min(img), max(img)
        zeros = img.count(0)
        print("cap%03d t=%d sum=%08x nz=%u min=%d max=%d zeros=%d -> %s" %
              (n, t, sm, nz, lo, hi, zeros, pgm))
    print("total captures: %d, trailing bytes: %d" % (n, len(data) - off))
    return 0


if __name__ == "__main__":
    sys.exit(main())
