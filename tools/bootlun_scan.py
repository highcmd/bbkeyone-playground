#!/usr/bin/env python3
"""Scan eMMC boot-LUN dumps (boot0.img / boot1.img) for backup-bootchain content.

Usage: bootlun_scan.py <dump> [<dump2> ...]

Reports: BLBN magic, ELF headers, embedded build/version strings, and sha256
of extracted ELF payloads. Read-only; writes nothing.
"""
import hashlib
import re
import struct
import sys

MAGICS = {
    b"BLBN": "BLBN backup-bootchain magic",
    b"\x7fELF": "ELF image",
    b"ANDROID!": "Android boot image",
}
VER_RE = re.compile(rb"AA[A-Z][0-9]{3}|AB[A-Z][0-9]{3}|ABT[0-9]{3}")
STR_RE = re.compile(rb"[ -~]{5,64}")


def scan(path):
    d = open(path, "rb").read()
    print("== %s  size=%d (0x%x)  sha256=%s" %
          (path, len(d), len(d), hashlib.sha256(d).hexdigest()[:16]))
    for magic, name in MAGICS.items():
        off = 0
        idx = []
        while True:
            k = d.find(magic, off)
            if k < 0:
                break
            idx.append(k)
            off = k + 1
            if len(idx) > 12:
                break
        if idx:
            print("  %-24s %s" % (name, [hex(i) for i in idx[:12]]))
    vers = sorted(set(m.group(0).decode() for m in VER_RE.finditer(d)))
    if vers:
        print("  version-like strings:", vers)
    # ELF payload headers: extract size/extent via phdrs where possible
    for k in [m.start() for m in re.finditer(re.escape(b"\x7fELF"), d)][:8]:
        hdr = d[k:k + 52]
        if len(hdr) < 52:
            continue
        cls = hdr[4]
        endian = "<" if hdr[5] == 1 else ">"
        try:
            if cls == 1:
                e_phoff = struct.unpack_from(endian + "I", hdr, 0x1C)[0]
                e_phnum = struct.unpack_from(endian + "H", hdr, 0x2C)[0]
                esz = 0x20
            else:
                e_phoff = struct.unpack_from(endian + "Q", hdr, 0x20)[0]
                e_phnum = struct.unpack_from(endian + "H", hdr, 0x38)[0]
                esz = 0x38
            end = k
            for i in range(min(e_phnum, 10)):
                p = k + e_phoff + i * esz
                if cls == 1:
                    p_type, p_off, p_va, p_pa, p_filesz = struct.unpack_from(
                        endian + "IIIII", d, p)
                else:
                    p_type = struct.unpack_from(endian + "I", d, p)[0]
                    p_off, p_va, p_pa, p_filesz = struct.unpack_from(
                        endian + "QQQQ", d, p + 8)
                if p_type == 1:
                    end = max(end, k + p_off + p_filesz)
            print("  ELF @0x%x: class=%d phnum=%d extent_end=0x%x sha256=%s" %
                  (k, cls, e_phnum, end,
                   hashlib.sha256(d[k:end]).hexdigest()[:16]))
        except Exception as exc:
            print("  ELF @0x%x: parse error %s" % (k, exc))
    # nearby readable strings around BLBN/ELF hits
    anchors = [m.start() for m in re.finditer(re.escape(b"BLBN"), d)]
    anchors += [m.start() for m in re.finditer(re.escape(b"\x7fELF"), d)][:4]
    for a in anchors[:4]:
        seg = d[a:a + 192]
        strs = [m.group(0).decode("latin1") for m in STR_RE.finditer(seg)]
        if strs:
            print("  strings @0x%x: %s" % (a, " | ".join(strs[:6])))


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    for p in sys.argv[1:]:
        scan(p)
    return 0


if __name__ == "__main__":
    sys.exit(main())
