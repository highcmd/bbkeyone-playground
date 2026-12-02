#!/usr/bin/env python3
"""Token-lean LK static helpers. Reads only the ABT975 LK load segment.

Image: firmware/abt975/extracted/target/product/bbry_qc8953/emmc_appsboot.mbn
LOAD: file 0xa000 -> VA 0x8f600000, filesz 0x1a9b00, memsz 0x1e8320.
The VA -> file offset map is off = 0xa000 + (va - 0x8f600000).

Usage:
  lk_find.py literals LO_VA HI_VA   # unique 32-bit LE literals in range
  lk_find.py ref ADDR               # code VAs holding literal ADDR
  lk_find.py strings MINLEN         # ASCII strings with VAs
"""
import struct
import sys

IMG = "/home/dev/deeps/keyone-re/firmware/abt975/extracted/target/product/bbry_qc8953/emmc_appsboot.mbn"
BASE = 0x8F600000
FOFF = 0xA000
FSZ = 0x1A9B00

img = open(IMG, "rb").read()
seg = img[FOFF:FOFF + FSZ]


def va_of(off):
    return BASE + (off - FOFF)


def lit_scan(lo, hi):
    hits = {}
    for i in range(0, len(seg) - 4, 4):
        v = struct.unpack_from("<I", seg, i)[0]
        if lo <= v <= hi:
            hits.setdefault(v, []).append(va_of(FOFF + i))
    for v in sorted(hits):
        refs = hits[v]
        print(f"{v:08x} n={len(refs)} first={refs[0]:08x}")
    return hits


def refs(addr):
    pat = struct.pack("<I", addr)
    out = []
    start = 0
    while True:
        i = seg.find(pat, start)
        if i < 0:
            break
        out.append(va_of(FOFF + i))
        start = i + 1
    for r in out:
        print(f"{r:08x}")
    print(f"total {len(out)}")


def strings(minlen):
    cur = bytearray()
    start = 0
    for i, b in enumerate(seg):
        if 0x20 <= b < 0x7F:
            if not cur:
                start = i
            cur.append(b)
        else:
            if len(cur) >= minlen:
                print(f"{va_of(FOFF + start):08x} {cur.decode()}")
            cur.clear()
    if len(cur) >= minlen:
        print(f"{va_of(FOFF + start):08x} {cur.decode()}")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "literals":
        lo = int(sys.argv[2], 0)
        hi = int(sys.argv[3], 0)
        lit_scan(lo, hi)
    elif cmd == "ref":
        refs(int(sys.argv[2], 0))
    elif cmd == "strings":
        strings(int(sys.argv[2]) if len(sys.argv) > 2 else 6)
    else:
        print(__doc__)
