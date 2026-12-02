#!/usr/bin/env python3
"""Scan the carved blackberry TA for cmd-id 0x203 and for the command
dispatcher's string references. Thumb-2 primary, ARM fallback."""
import struct
import sys

import capstone

IMG = sys.argv[1] if len(sys.argv) > 1 else \
    "/home/dev/deeps/keyone-re/firmware/abt975/extracted/target/product/bbry_qc8953/blackberry_abt975.img"
b = open(IMG, "rb").read()
print("image", IMG, "size", len(b))

# file offset, vaddr, filesize for the two loadable segments within the file
SEGS = [
    (0x3000, 0x00000, 0x15FB2),
    (0x18FC0, 0x16000, 0x031B8),
]
# target string vaddrs (invalid cmdlen / invalid command) for abt975
STRS = {0x14376: "Invalid cmdlen", 0x1439E: "Invalid command"}
# for the base image (bbb100-3), file offsets differ by ~0x1116; caller can pass


def vread(va, n=4):
    for off, v, sz in SEGS:
        if v <= va < v + sz:
            p = off + (va - v)
            return b[p:p + n]
    return None


code_off, code_va, code_sz = SEGS[0]
code = b[code_off:code_off + code_sz]

print("code head:", code[:16].hex())

JOBS = [
    ("thumb-from-0x684", capstone.CS_MODE_THUMB, 0x684),
    ("arm-from-0x638", capstone.CS_MODE_ARM, 0x638),
]
for name, mode, start_va in JOBS:
    md = capstone.Cs(capstone.CS_ARCH_ARM,
                     mode | capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    md.skipdata = True
    hits = []
    strrefs = []
    for ins in md.disasm(code[start_va:], start_va):
        try:
            ops = ins.operands
        except capstone.CsError:
            continue
        for o in ops:
            if o.type == capstone.arm.ARM_OP_IMM and o.imm == 0x203:
                hits.append((ins.address, ins.mnemonic, ins.op_str))
            if o.type == capstone.arm.ARM_OP_MEM and o.mem.base == capstone.arm.ARM_REG_PC:
                pc = (ins.address + 4) & ~3
                lit_va = pc + o.mem.disp
                d = vread(lit_va, 4)
                if d and len(d) == 4:
                    val = struct.unpack("<I", d)[0]
                    if val in STRS:
                        strrefs.append((ins.address, ins.mnemonic, ins.op_str,
                                        val, STRS[val]))
    print(f"\n[{name}] imm 0x203 hits: {len(hits)}")
    for a, m, s in hits[:60]:
        print(f"  {a:#08x}: {m} {s}")
    print(f"[{name}] literal refs to dispatcher strings: {len(strrefs)}")
    for a, m, s, val, txt in strrefs[:30]:
        print(f"  {a:#08x}: {m} {s} -> {val:#x} {txt}")
