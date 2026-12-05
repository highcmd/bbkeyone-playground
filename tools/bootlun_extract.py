#!/usr/bin/env python3
"""Extract and identify the backup-bootchain container from an eMMC boot-LUN dump.

Usage: bootlun_extract.py <boot1.img> [outdir]

The AAO/ABT975 rawprogram files describe the backup bootchain as `BCN_IMG`
(label BackupBC) at physical partition 1 sector 0, 8150 sectors (4,172,800 B),
plus `HWI` at sector 8151 (8 sectors). The LK's write_phyboot expects a GPT
payload ("EFI PART"), so BCN_IMG is a raw GPT disk image.

Prints GPT partitions, extracts them under <outdir>, and reports ELF images,
embedded version strings (AAK/AAO/ABT/ABY...) and notable magics.
Read-only.
"""
import os
import re
import struct
import sys

SECTOR = 512
VER_RE = re.compile(rb"AA[A-Z][0-9]{3}|AB[A-Z][0-9]{3}|ABT[0-9]{3}")
STR_RE = re.compile(rb"[ -~]{6,64}")


def gpt_entries(d):
    if len(d) < SECTOR * 2 or d[SECTOR:SECTOR + 8] != b"EFI PART":
        return None
    hdr = d[SECTOR:SECTOR + 0x5C]
    ent_lba = struct.unpack_from("<Q", hdr, 0x48)[0]
    n = struct.unpack_from("<I", hdr, 0x50)[0]
    esz = struct.unpack_from("<I", hdr, 0x54)[0]
    out = []
    base = ent_lba * SECTOR
    for i in range(min(n, 128)):
        e = d[base + i * esz: base + (i + 1) * esz]
        if len(e) < 128:
            break
        first, last = struct.unpack_from("<QQ", e, 0x20)
        name = e[0x38:0x80].decode("utf-16-le", "replace").split("\0")[0]
        if name:
            out.append((i, name, first, last))
    return out


def elf_info(d, off):
    """Return (class, phnum, extent_end, label) for an ELF at off."""
    try:
        cls = d[off + 4]
        end = off
        if cls == 1:
            phoff = struct.unpack_from("<I", d, off + 0x1C)[0]
            phnum = struct.unpack_from("<H", d, off + 0x2C)[0]
            esz = 0x20
        else:
            phoff = struct.unpack_from("<Q", d, off + 0x20)[0]
            phnum = struct.unpack_from("<H", d, off + 0x38)[0]
            esz = 0x38
        for i in range(min(phnum, 16)):
            p = off + phoff + i * esz
            if cls == 1:
                ptype, poff, pva, ppa, pfsz = struct.unpack_from("<IIIII", d, p)
            else:
                ptype = struct.unpack_from("<I", d, p)[0]
                poff, pva, ppa, pfsz = struct.unpack_from("<QQQQ", d, p + 8)
            if ptype == 1:
                end = max(end, off + poff + pfsz)
        return cls, phnum, end
    except Exception:
        return None


def scan_blob(name, d):
    print("  -- %s (%d B, sha256=%s)" % (
        name, len(d), __import__("hashlib").sha256(d).hexdigest()[:16]))
    for magic, label in ((b"\x7fELF", "ELF"), (b"ANDROID!", "Android boot"),
                         (b"BLBN", "BLBN"), (b"EFI PART", "GPT")):
        offs = [m.start() for m in re.finditer(re.escape(magic), d)][:5]
        if offs:
            print("    %-12s @ %s" % (label, [hex(o) for o in offs]))
    for off in [m.start() for m in re.finditer(re.escape(b"\x7fELF"), d)][:4]:
        info = elf_info(d, off)
        print("    ELF @0x%x: class=%s phnum=%s extent_end=%s" % (
            off, info[0], info[1], hex(info[2])) if info else
            "    ELF @0x%x: parse error" % off)
    vers = sorted(set(m.group(0).decode() for m in VER_RE.finditer(d)))
    if vers:
        print("    versions:", vers)
    for off in [m.start() for m in re.finditer(re.escape(b"BLBN"), d)][:2]:
        seg = d[off:off + 160]
        strs = [m.group(0).decode("latin1") for m in STR_RE.finditer(seg)]
        print("    BLBN @0x%x: %s" % (off, " | ".join(strs[:6])))


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    path = sys.argv[1]
    outdir = sys.argv[2] if len(sys.argv) > 2 else path + "_parts"
    d = open(path, "rb").read()
    print("== %s (%d B)" % (path, len(d)))
    ents = gpt_entries(d)
    if ents is None:
        print("  no GPT at sector 1; scanning whole blob")
        scan_blob(os.path.basename(path), d)
        return 0
    print("  GPT partitions:")
    for i, name, first, last in ents:
        print("    %2d %-24s sectors %d..%d (%d B)" % (
            i, name, first, last, (last - first + 1) * SECTOR))
    os.makedirs(outdir, exist_ok=True)
    for i, name, first, last in ents:
        data = d[first * SECTOR:(last + 1) * SECTOR]
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", name)
        out = os.path.join(outdir, "%02d_%s.bin" % (i, safe))
        open(out, "wb").write(data)
        scan_blob(out, data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
