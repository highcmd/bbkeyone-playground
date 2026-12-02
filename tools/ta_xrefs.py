#!/usr/bin/env python3
"""Find PC-relative references to TA strings (Thumb-2, PIC idiom ldr+add pc)."""
import re
import struct
import sys

import capstone

IMG = "/home/dev/deeps/keyone-re/firmware/bbb100-3-2017/blackberry_base.img"
b = open(IMG, "rb").read()
SEGS = [
    (0x3000, 0x00000, 0x14cef),
    (0x17cf0, 0x15000, 0x031b8),
    (0x1af00, 0x29000, 0x000c4),
    (0x1bf00, 0x2a000, 0x00058),
    (0x1cf00, 0x2b000, 0x001e0),
]


def vread(va, n=4):
    for off, v, sz in SEGS:
        if v <= va < v + sz:
            p = off + (va - v)
            return b[p:p + n]
    return None


def cstr(va, maxlen=80):
    out = b""
    for i in range(maxlen):
        d = vread(va + i, 1)
        if not d or d == b"\x00":
            break
        out += d
    return out.decode("latin1", "replace")


code_off, code_va, code_sz = SEGS[0]
code = b[code_off:code_off + code_sz]
md = capstone.Cs(capstone.CS_ARCH_ARM,
                 capstone.CS_MODE_THUMB | capstone.CS_MODE_LITTLE_ENDIAN)
md.detail = True
md.skipdata = True

insns = list(md.disasm(code[0x684:], 0x684))
by_addr = {i.address: i for i in insns}

# Track last literal load per register within a short window.
last_ldr = {}  # reg -> (insn_addr, literal_value)
refs = []
for ins in insns:
    if ins.id == 0:
        continue
    try:
        ops = ins.operands
    except capstone.CsError:
        continue
    # detect ldr Rt, [pc, #imm]
    if ins.mnemonic.startswith("ldr") and len(ops) >= 2:
        o0, o1 = ops[0], ops[1]
        if o0.type == capstone.arm.ARM_OP_REG and o1.type == capstone.arm.ARM_OP_MEM \
                and o1.mem.base == capstone.arm.ARM_REG_PC:
            pc = (ins.address + 4) & ~3
            lit_va = pc + o1.mem.disp
            data = vread(lit_va, 4)
            if data and len(data) == 4:
                last_ldr[o0.reg] = (ins.address, struct.unpack("<I", data)[0])
    # detect add Rd, pc  (or add.w)
    if ins.mnemonic.startswith("add") and "pc" in ins.op_str:
        # destination register
        dst = None
        if ops and ops[0].type == capstone.arm.ARM_OP_REG:
            dst = ops[0].reg
        pc = (ins.address + 4) & ~3
        # immediate form addw Rd, pc, #imm
        imm = None
        for o in ops[1:]:
            if o.type == capstone.arm.ARM_OP_IMM:
                imm = o.imm
        if imm is not None:
            target = pc + imm
            refs.append((ins.address, target, "add-imm"))
        elif dst in last_ldr:
            src, lit = last_ldr[dst]
            if ins.address - src < 40:
                target = (lit + pc) & 0xFFFFFFFF
                refs.append((ins.address, target, f"ldr@{src:#x}+pc"))

print(f"{len(insns)} instructions, {len(refs)} pc-relative add refs")
seen = set()
for addr, target, how in refs:
    if 0x13000 <= target <= 0x14cef or 0x15000 <= target <= 0x181b8:
        s = cstr(target, 90)
        key = (target, s)
        if key in seen:
            continue
        seen.add(key)
        print(f"insn {addr:#06x} -> {target:#06x} [{how}]  {s[:80]!r}")
