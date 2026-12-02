#!/usr/bin/env python3
"""Minimal Android sparse-image to raw converter (untrusted input, data only).

Usage: simg2raw.py <sparse.img> <raw.img>
Handles raw/fill/dont-care chunks; writes the full logical image.
"""
import struct
import sys

MAGIC = 0xED26FF3A


def main(src, dst):
    with open(src, "rb") as f:
        hdr = f.read(28)
        if len(hdr) < 28:
            sys.exit("short header")
        (magic, major, minor, fhs, chs, blk, total_blks, total_chunks,
         csum) = struct.unpack("<IHHHHIIII", hdr)
        if magic != MAGIC:
            sys.exit("not a sparse image: %#x" % magic)
        if fhs < 28 or chs < 12:
            sys.exit("bad header sizes")
        f.seek(fhs)
        out = open(dst, "wb")
        written = 0
        raw_sz = blk * 4
        for i in range(total_chunks):
            ch = f.read(chs)
            if len(ch) < 12:
                sys.exit("short chunk header %d" % i)
            ctype, _res, csz, tsz = struct.unpack("<HHII", ch)
            if tsz < chs:
                sys.exit("bad chunk size")
            payload = tsz - chs
            if ctype == 0xCAC1:  # raw
                need = csz * blk
                if payload < need:
                    sys.exit("short raw chunk")
                data = f.read(need)
                if len(data) < need:
                    sys.exit("truncated raw chunk")
                out.write(data)
                if payload > need:
                    f.seek(payload - need, 1)
                written += need
            elif ctype == 0xCAC2:  # fill
                if payload < 4:
                    sys.exit("short fill chunk")
                val = f.read(4)
                if payload > 4:
                    f.seek(payload - 4, 1)
                out.write(val * csz)
                written += csz * 4
            elif ctype == 0xCAC3:  # dont care
                out.write(b"\0" * (csz * blk))
                written += csz * blk
                if payload:
                    f.seek(payload, 1)
            elif ctype == 0xCAC4:  # crc
                if payload:
                    f.seek(payload, 1)
            else:
                sys.exit("unknown chunk type %#x" % ctype)
        out.close()
        print("wrote %d bytes (%d blocks of %d)" % (written, total_blks, blk))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
