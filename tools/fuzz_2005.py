#!/usr/bin/env python3
"""Generate a 2005 validate-keypair case file for tools/bide_probe --cases.

Record layout (188 bytes): u32 in_len, u8 public_key[65], u8 padding[3],
u8 priv_key_store[116].  in_len 0 means the well-formed 252.

Input is the device's BIDE key store (116 B), pulled separately; it is read
only to build the "real store" cases and is never printed or stored in the
repository.

Usage: python3 -I tools/fuzz_2005.py /tmp/bide_privstore.bin /tmp/cases.bin
"""
import os
import random
import struct
import sys

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = -3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
G = (GX, GY)


def add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p == q:
        lam = (3 * x1 * x1 + A) * pow(2 * y1, P - 2, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, P - 2, P) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def mul(k, p):
    r = None
    while k:
        if k & 1:
            r = add(r, p)
        p = add(p, p)
        k >>= 1
    return r


def on_curve(p):
    if p is None:
        return False
    x, y = p
    return (y * y - (x * x * x + A * x + B)) % P == 0


def pub(prefix, x, y):
    return bytes([prefix]) + (x % (1 << 256)).to_bytes(32, "big") + \
        (y % (1 << 256)).to_bytes(32, "big")


store = open(sys.argv[1], "rb").read()
if len(store) != 116:
    sys.exit(f"priv store must be 116 bytes, got {len(store)}")

cases = []


def case(pubkey, ks=store, pad=b"\0\0\0", in_len=0, label=""):
    assert len(pubkey) == 65 and len(ks) == 116 and len(pad) == 3
    cases.append((in_len, pubkey, pad, ks, label))


# --- valid curve points (k*G) with the real store: expect status 32 ---
points = [("G", G), ("-G", (GX, P - GY))]
for k in range(2, 9):
    points.append((f"{k}G", mul(k, G)))
for name, pt in points:
    case(pub(4, *pt), label=f"real/{name}")

# --- off-curve and degenerate coordinates with the real store ---
degenerate = [("0,0", 0, 0), ("1,1", 1, 1), ("p-1,p-1", P - 1, P - 1),
              ("p,0", P, 0), ("0,p", 0, P), ("Gx,0", GX, 0),
              ("0,Gy", 0, GY), ("p+1,p+1", P + 1, P + 1)]
for name, x, y in degenerate:
    case(pub(4, x, y), label=f"real/off/{name}")

# --- prefix byte handling with the generator coordinates ---
for pre in [0x00, 0x01, 0x02, 0x03, 0x05, 0x06, 0x40, 0x80, 0xFE, 0xFF]:
    case(pub(pre, GX, GY), label=f"real/prefix/{pre:#x}")

# --- padding bytes (ignored by the fixed struct?) ---
for pad in [b"\xff\xff\xff", b"\xaa\x55\xaa", b"\x01\x02\x03"]:
    case(pub(4, *G), pad=pad, label=f"real/pad/{pad.hex()}")

# --- priv store version / field variants with a valid point ---
versions = [0x00000000, 0x00000100, 0x00000200, 0x00000201, 0xFFFFFFFF]
for v in versions:
    ks = bytearray(store)
    ks[0:4] = struct.pack("<I", v)
    case(pub(4, *G), ks=bytes(ks), label=f"store/ver/{v:#x}")
zero_iv = bytearray(store)
zero_iv[4:20] = b"\0" * 16
case(pub(4, *G), ks=bytes(zero_iv), label="store/iv0")
ff_iv = bytearray(store)
ff_iv[4:20] = b"\xff" * 16
case(pub(4, *G), ks=bytes(ff_iv), label="store/ivff")
zero_kh = bytearray(store)
zero_kh[20:116] = b"\0" * 96
case(pub(4, *G), ks=bytes(zero_kh), label="store/kh0")
# single-byte flips at a few interesting offsets
for off in [0, 4, 8, 20, 21, 52, 84, 115]:
    ks = bytearray(store)
    ks[off] ^= 0xFF
    case(pub(4, *G), ks=bytes(ks), label=f"store/flip{off}")

# --- entirely synthetic stores with a valid point ---
for fill in [0x00, 0xFF, 0x55, 0xAA, 0x7F]:
    case(pub(4, *G), ks=bytes([fill]) * 116, label=f"store/fill{fill:02x}")
for v in [0, 0x100, 0x200]:
    ks = bytearray(b"\0" * 116)
    ks[0:4] = struct.pack("<I", v)
    for i in range(4, 116):
        ks[i] = (i * 37 + v) & 0xFF
    case(pub(4, *G), ks=bytes(ks), label=f"store/pat{v:#x}")

# --- random valid points against the real store ---
rnd = random.Random(0x2005)
for i in range(12):
    pt = mul(rnd.randrange(1, 1 << 32), G)
    case(pub(4, *pt), label=f"real/rand{i}")

# --- random 65-byte public keys against the real store ---
for i in range(16):
    pk = bytes([rnd.choice([0, 1, 2, 3, 4])]) + bytes(
        rnd.randrange(256) for _ in range(64))
    case(pk, label=f"real/randpk{i}")

# --- random stores against the generator ---
for i in range(12):
    ks = bytes(rnd.randrange(256) for _ in range(116))
    case(pub(4, *G), ks=ks, label=f"randstore{i}")

# --- compressed encodings (0x02/0x03 use only x) and non-canonical x >= p ---
for name, x in [("0", 0), ("p", P), ("p+1", P + 1), ("p-1", P - 1),
                ("max", (1 << 256) - 1), ("Gx-1", GX - 1)]:
    for pre in (2, 3):
        case(pub(pre, x, 0), label=f"comp/{pre}/{name}")
# uncompressed with coordinates in [p, 2^256): reduction or reject?
case(pub(4, P, 0), label="uncanon/x=p,y=0")
case(pub(4, P, GY), label="uncanon/x=p,y=Gy")
case(pub(4, (1 << 256) - 1, 0), label="uncanon/x=max,y=0")
case(pub(4, 0, P), label="uncanon/y=p")

# --- input length variants (well-formed content) ---
for ln in [251, 250, 253, 256, 64, 68]:
    case(pub(4, *G), in_len=ln, label=f"len{ln}")

with open(sys.argv[2], "wb") as f:
    for in_len, pk, pad, ks, _ in cases:
        f.write(struct.pack("<I", in_len))
        f.write(pk)
        f.write(pad)
        f.write(ks)

print(f"wrote {len(cases)} cases ({len(cases) * 188} bytes) -> {sys.argv[2]}")
labels = {}
for i, (_, _, _, _, lab) in enumerate(cases):
    labels[i] = lab
if os.environ.get("FUZZ_LABELS"):
    for i, lab in labels.items():
        print(f"{i:3d} {lab}")
