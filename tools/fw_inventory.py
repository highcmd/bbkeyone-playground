#!/usr/bin/env python3
"""Read-only inventory of a firmware/autoloader directory tree (untrusted data).

Usage: python3 -I fw_inventory.py <dir> [--sha]

Scans for partition images by name (aboot, tz, keymaster, cmnlib, blackber,
lksecapp, sbl1, xbl, rpm, hyp, devcfg, ...), reports ELF class/type and
sha256[:16]. Never writes to the tree. Zip members are listed when a .zip is
found (no extraction).
"""
import hashlib
import os
import struct
import sys
import zipfile

NAMES = ("aboot", "emmc_appsboot", "xbl", "sbl1", "tz", "hyp", "rpm", "pmic",
         "devcfg", "keymaster", "cmnlib", "blackber", "lksecapp", "cmnlib64",
         "aop", "blob", "featenabler", "mdtp", "modem", "adsp", "dsp", "sec",
         "devinfo", "persist", "misc", "keystore", "boot")


def elf_info(path):
    try:
        with open(path, "rb") as f:
            head = f.read(0x40)
    except OSError as e:
        return "unreadable (%s)" % e
    if len(head) < 0x34 or head[:4] != b"\x7fELF":
        return None
    cls = {1: "ELF32", 2: "ELF64"}.get(head[4], "?")
    endian = {1: "LE", 2: "BE"}.get(head[5], "?")
    etype = struct.unpack_from("<H", head, 0x10)[0]
    machine = struct.unpack_from("<H", head, 0x12)[0]
    mach = {40: "ARM", 183: "AArch64", 3: "x86", 62: "x86-64"}.get(machine, str(machine))
    t = {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}.get(etype, str(etype))
    return "%s %s %s %s" % (cls, endian, t, mach)


def sha16(path, limit=8 << 20):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while True:
                b = f.read(1 << 20)
                if not b:
                    break
                h.update(b)
    except OSError:
        return "?"
    return h.hexdigest()[:16]


def main():
    args = [a for a in sys.argv[1:] if a != "--sha"]
    if not args:
        sys.exit("usage: fw_inventory.py <dir> [--sha]")
    root = args[0]
    n = 0
    for dirpath, _dirs, files in os.walk(root):
        for fn in sorted(files):
            low = fn.lower()
            if low.endswith(".zip"):
                p = os.path.join(dirpath, fn)
                try:
                    with zipfile.ZipFile(p) as z:
                        print("ZIP %s  (%d entries)" % (p, len(z.namelist())))
                        for name in z.namelist()[:60]:
                            if any(k in name.lower() for k in NAMES):
                                print("   - %s" % name)
                except (zipfile.BadZipFile, OSError) as e:
                    print("ZIP %s  unreadable (%s)" % (p, e))
                continue
            if not any(k in low for k in NAMES):
                continue
            p = os.path.join(dirpath, fn)
            try:
                sz = os.path.getsize(p)
            except OSError:
                continue
            info = elf_info(p)
            extra = " sha256[:16]=%s" % sha16(p) if "--sha" in sys.argv else ""
            print("%-64s %10d  %s%s" % (p, sz, info or "not-ELF", extra))
            n += 1
    print("matched %d image(s)" % n)


if __name__ == "__main__":
    main()
