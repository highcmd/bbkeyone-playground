#!/usr/bin/env python3
"""Parse a /dev/bide TLV bundle and check the signed report hash.

Outer TLV 100 (BUNDLE_BIDE) contains:
  110 XML_REPORT   - the kbide report (what got signed)
  111 TZ_REPORT    - the TA's <tzbide> document
  112 TZ_SIGNATURE - 64-byte ECDSA signature
Each TLV is u32 tag, u32 len, value.

Usage: python3 -I tools/parse_bide_report.py /tmp/forged_report.bin
"""
import base64
import hashlib
import re
import struct
import sys

d = open(sys.argv[1], "rb").read()
print(f"file {len(d)} bytes")


def tlv_get(buf, off):
    if off + 8 > len(buf):
        return None
    tag, n = struct.unpack_from("<II", buf, off)
    if off + 8 + n > len(buf):
        return None
    return tag, buf[off + 8:off + 8 + n], 8 + n


outer = tlv_get(d, 0)
if not outer:
    sys.exit("not a TLV")
tag, body, used = outer
print(f"outer tag={tag} len={len(body)} used={used}")

parts = {}
off = 0
while off + 8 <= len(body):
    e = tlv_get(body, off)
    if not e:
        break
    t, v, n = e
    parts[t] = v
    off += n
print("inner tags:", {k: len(v) for k, v in parts.items()})

kb = parts.get(110, b"")
tz = parts.get(111, b"")
sig = parts.get(112, b"")
print("\n--- kbide (TLV 110) ---")
print(kb.decode("utf-8", "replace"))
print("\n--- tzbide (TLV 111) ---")
print(tz.decode("utf-8", "replace"))

m = re.search(rb"<kbidehash>(.*?)</kbidehash>", tz)
expected = base64.b64encode(hashlib.sha256(kb).digest())
print("\nkbidehash in tz:", m.group(1) if m else None)
print("expected hash   :", expected)
print("hash matches    :", bool(m) and m.group(1) == expected)
print(f"signature       : {len(sig)} bytes, nonzero={any(sig)}")
