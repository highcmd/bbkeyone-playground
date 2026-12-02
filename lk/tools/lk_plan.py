#!/usr/bin/env python3
"""Pure-arithmetic plan for the C1 LK patch stream (no USB, no device).

Revised plan: stop 8 bytes after the patch, so only LK code bytes
0x8f600000..0x8f63a808 are rewritten (identical to the running image
except the patch).  .data/.bss/DWC state/heap/stack are untouched.

Continuation writes start at physical 0xA0100200 (after the 512-byte
overlong packet at 0xA0100000); offset j -> (0xA0100200 + j) & 0xFFFFFFFF.
"""
import hashlib
import struct

IMG = "/home/dev/deeps/keyone-re/firmware/abt975/extracted/target/product/bbry_qc8953/emmc_appsboot.mbn"
BASE = 0x8F600000
FOFF = 0xA000
FILESZ = 0x1A9B00
MEMSZ = 0x1E8320
CONT0 = 0xA0100200
PATCH_VA = 0x8F63A800
STOP_VA = PATCH_VA + 8
PATCH = bytes.fromhex("0100a0e31eff2fe1")  # mov r0,#1 ; bx lr (ARM)


def plan():
    j_img = (BASE - CONT0) & 0xFFFFFFFF
    stop_off = PATCH_VA - BASE           # offset into the image
    stop = j_img + stop_off + 8          # stream length
    return j_img, stop_off, stop


def selfcheck():
    d = open(IMG, "rb").read()
    fo = FOFF + (PATCH_VA - BASE)
    pro = d[fo:fo + 4]
    assert pro == bytes.fromhex("30402de9"), pro.hex()
    j_img, stop_off, stop = plan()
    assert (CONT0 + j_img) & 0xFFFFFFFF == BASE
    assert (CONT0 + stop - 1) & 0xFFFFFFFF == STOP_VA - 1
    seg_img = d[FOFF:FOFF + stop_off]
    patched = bytearray(seg_img)
    patched[stop_off:stop_off + 8] = PATCH
    print(f"j_img   = {j_img:#x}")
    print(f"stop_va = {STOP_VA:#x}")
    print(f"stream  = {stop:#x} ({stop} bytes)")
    print(f"image   = {stop_off:#x} bytes (patch at {PATCH_VA:#x})")
    print(f"sha256(original code) = {hashlib.sha256(seg_img).hexdigest()[:16]}")
    print(f"sha256(patched  code) = {hashlib.sha256(bytes(patched)).hexdigest()[:16]}")


if __name__ == "__main__":
    selfcheck()
