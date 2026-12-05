#!/usr/bin/env python3
"""Patch a BlackBerry LK image so `oem set-product-mode` writes FACTORY_MODE.

The 2017-era LK implements:
    cmd_oem_set_product_mode:  mov r0,#1 ; mov r1,#0 ; bl set_bootmode
    cmd_oem_set_factory_mode:  mov r0,#0 ; mov r1,r0 ; bl set_bootmode

The product handler is AuthBoot type 1 (allowed without a device password),
while the factory handler is type 6 (RTAS 0x1004). Patching the single
`mov r0,#1` in the product handler to `mov r0,#0` makes the allowed command
call set_bootmode(0,0), i.e. RPMB record 2012 = FACTORY_MODE.

Usage: lk_factory_patch.py <lk_in> <lk_out>
Refuses unless exactly one `01 00 a0 e3 00 10 a0 e3` + BL sequence exists.
"""
import sys

PAT = bytes.fromhex("0100a0e30010a0e3")  # mov r0,#1 ; mov r1,#0
NEW_MOV0 = bytes.fromhex("0000a0e3")     # mov r0,#0


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        return 1
    src, dst = sys.argv[1], sys.argv[2]
    d = bytearray(open(src, "rb").read())
    hits = []
    start = 0
    while True:
        i = d.find(PAT, start)
        if i < 0:
            break
        if i + 12 <= len(d) and d[i + 11] == 0xEB:  # followed by ARM BL
            hits.append(i)
        start = i + 1
    if len(hits) != 1:
        print("refusing: expected exactly one product-mode pattern, found %r"
              % [hex(h) for h in hits])
        return 2
    off = hits[0]
    d[off:off + 4] = NEW_MOV0
    open(dst, "wb").write(d)
    print("patched mov r0,#1 -> mov r0,#0 at file offset 0x%x" % off)
    return 0


if __name__ == "__main__":
    sys.exit(main())
