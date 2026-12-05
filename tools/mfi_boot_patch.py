#!/usr/bin/env python3
"""Patch a KEYone boot image's cmdline marker from SFI to MFI.

The ABT975 LK classifies a boot image by scanning its cmdline:
  - `androidboot.imagetype=mfi`  -> MFI (bootable in factory mode)
  - `androidboot.imagetype=sfi`  -> SFI (refused in factory mode:
    "SFI image booting disabled in factory mode")
  - neither, in factory mode     -> MFI

The stock ABT975 boot.img cmdline contains `androidboot.imagetype=sfi` at
header offset 0x40..0x240. Replacing `sfi` with `mfi` keeps the length, so
the boot header layout is unchanged. The header id field at 0x240 is a
BlackBerry 16-byte hex digest (not AOSP SHA1); the LK boot path does not
check it, and AuthBoot is skipped in factory/insecure mode, so it is left
untouched.

Usage: mfi_boot_patch.py <in.img> [out.img]
"""
import sys

OLD = b"androidboot.imagetype=sfi"
NEW = b"androidboot.imagetype=mfi"


def main():
    src = sys.argv[1]
    dst = sys.argv[2] if len(sys.argv) > 2 else src
    data = bytearray(open(src, "rb").read())
    if data[:8] != b"ANDROID!":
        print("not an Android boot image: %s" % src)
        return 1
    off = data.find(OLD)
    if off < 0:
        print("marker %r not found" % OLD)
        return 1
    if off >= 0x240:
        print("marker at 0x%x is outside the boot header cmdline" % off)
        return 1
    data[off:off + len(OLD)] = NEW
    open(dst, "wb").write(data)
    print("patched %s -> %s (marker at 0x%x)" % (src, dst, off))
    return 0


if __name__ == "__main__":
    sys.exit(main())
