#!/usr/bin/env python3
"""Locate HWI text inside an eMMC boot-LUN dump (KEYone BackupBC/HWI area).

The boot LUN (LUN 1) holds the BackupBC container from sector 0 and the
physical HWI text at sector 8151 (8 sectors). The container is itself a GPT
disk with inner partitions named phyboot0/phyboot0hwi/phyboothwi/phyboot1/
phyboot1hwi; the HWI text may therefore live either in the physical 4 KiB
region or inside a container partition.

This tool:
  * finds every GPT header ("EFI PART" at a 512-byte boundary),
  * lists inner partitions (name, first/last sector, byte range),
  * extracts partitions to <outdir> (optional),
  * finds HWI key text (bbss_insecure / bsis_type / chksum) anywhere in the
    raw image and reports its absolute offset/sector and containing GPT
    partition.

Usage: bootlun_find_hwi.py <lun.bin> [outdir]
Read-only.
"""
import os
import re
import struct
import sys

SECTOR = 512
KEYS = (b"bbss_insecure", b"bsis_type", b"chksum", b"bbss_wp_type")


def gpt_at(d, base):
    """Parse a GPT header at byte offset base. Return list of partitions."""
    if d[base:base + 8] != b"EFI PART":
        return None
    try:
        ent_lba = struct.unpack_from("<Q", d, base + 0x48)[0]
        n = struct.unpack_from("<I", d, base + 0x50)[0]
        esz = struct.unpack_from("<I", d, base + 0x54)[0]
    except struct.error:
        return None
    if esz < 128 or esz > 4096 or n > 256:
        return None
    out = []
    ebase = base - SECTOR + ent_lba * SECTOR  # ent_lba relative to disk base (base-sector)
    for i in range(n):
        off = ebase + i * esz
        if off + 128 > len(d):
            break
        first, last = struct.unpack_from("<QQ", d, off + 0x20)
        try:
            name = d[off + 0x38:off + 0x80].decode("utf-16-le").split("\0")[0]
        except UnicodeDecodeError:
            name = ""
        if name:
            out.append((i, name, first, last))
    return out


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    path = sys.argv[1]
    outdir = sys.argv[2] if len(sys.argv) > 2 else None
    d = open(path, "rb").read()
    print("== %s (%d B, %d sectors)" % (path, len(d), len(d) // SECTOR))

    gpts = []
    off = 0
    while True:
        k = d.find(b"EFI PART", off)
        if k < 0:
            break
        off = k + 1
        if k % SECTOR:
            continue
        ents = gpt_at(d, k)
        if ents is None:
            continue
        disk_base = k - SECTOR  # GPT header is LBA1
        gpts.append((disk_base, ents))
        print("\nGPT at byte 0x%x (disk base sector %d):" % (
            k, disk_base // SECTOR))
        for i, name, first, last in ents:
            b0 = disk_base + first * SECTOR
            b1 = disk_base + (last + 1) * SECTOR
            print("  %2d %-20s sectors %d..%d  bytes 0x%x..0x%x" % (
                i, name, first, last, b0, b1))
            if outdir:
                os.makedirs(outdir, exist_ok=True)
                safe = re.sub(r"[^A-Za-z0-9_.-]", "_", name)
                with open(os.path.join(outdir, "%02d_%s.bin" % (i, safe)), "wb") as f:
                    f.write(d[b0:b1])

    print("\nHWI key occurrences:")
    for key in KEYS:
        start = 0
        while True:
            k = d.find(key, start)
            if k < 0:
                break
            start = k + 1
            where = "physical (outside any GPT partition)"
            for disk_base, ents in gpts:
                for i, name, first, last in ents:
                    b0 = disk_base + first * SECTOR
                    b1 = disk_base + (last + 1) * SECTOR
                    if b0 <= k < b1:
                        where = "partition %s (byte 0x%x in part)" % (name, k - b0)
                        break
            print("  %-14s @ 0x%06x (sector %d)  %s" % (
                key.decode(), k, k // SECTOR, where))
            # show a short text window
            seg = d[max(0, k - 64):k + 96]
            txt = seg.split(b"\0")[0]
            print("      %r" % txt[-120:])
    return 0


if __name__ == "__main__":
    sys.exit(main())
