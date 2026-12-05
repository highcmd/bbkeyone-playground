#!/usr/bin/env python3
"""Parse / edit the KEYone HWI text (4 KiB, eMMC physical partition 1 sector 8151).

The LK/XBL hwi_parse (2017 0x8f63a520) computes an FNV-1a checksum over the
key and value strings of every `key=value` line, in file order, excluding the
`chksum` line itself; the `chksum` value must equal that hash
(fnv1a: h = 0x811c9dc5; h = (h * 0x01000193) & 0xffffffff; h ^= byte).

Usage:
  hwi_tool.py show   <hwi.bin>
  hwi_tool.py check  <hwi.bin>
  hwi_tool.py set    <hwi.bin> <out.bin> key=value [key=value ...]

The tool validates the current chksum before/after edits; lines keep their
order and formatting (only edited lines and the chksum are rewritten).
"""
import sys

FNV0 = 0x811C9DC5
PRIME = 0x01000193


def fnv1a(data, h=FNV0):
    for b in data:
        h = (h * PRIME) & 0xFFFFFFFF
        h ^= b
    return h


def parse(text):
    """Yield (line_no, key, value) for key=value lines, skipping blanks/#."""
    out = []
    for ln, line in enumerate(text.split("\n")):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "=" not in s:
            continue
        k, v = s.split("=", 1)
        out.append((ln, k.strip(), v.strip()))
    return out


def compute(pairs):
    h = FNV0
    for _, k, v in pairs:
        if k == "chksum":
            continue
        h = fnv1a(k.encode("latin1") + v.encode("latin1"), h)
    return h


def stored_chksum(pairs):
    for _, k, v in pairs:
        if k == "chksum":
            s = v
            try:
                return int(s, 0)
            except ValueError:
                try:
                    return int(s, 16)
                except ValueError:
                    return None
    return None


def check(path):
    raw = open(path, "rb").read()
    text = raw.split(b"\0", 1)[0].decode("latin1")
    pairs = parse(text)
    print("keys:")
    for ln, k, v in pairs:
        if k == "chksum":
            continue
        print("  %-28s = %s" % (k, v))
    want = stored_chksum(pairs)
    got = compute(pairs)
    print("stored chksum: %s" % (("0x%08x" % want) if want is not None else "MISSING"))
    print("computed fnv:  0x%08x" % got)
    ok = want is not None and want == got
    print("MATCH" if ok else "MISMATCH")
    return 0 if ok else 1


def set_keys(path, out, assigns):
    raw = open(path, "rb").read()
    nul = raw.find(b"\0")
    body = raw[:nul] if nul >= 0 else raw
    text = body.decode("latin1")
    lines = text.split("\n")
    want = dict(a.split("=", 1) for a in assigns)
    seen = set()
    for i, line in enumerate(lines):
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k = s.split("=", 1)[0].strip()
        if k in want:
            lines[i] = "%s=%s" % (k, want[k])
            seen.add(k)
    # Recompute the checksum from the edited text.
    pairs = parse("\n".join(lines))
    newh = compute(pairs)
    for i, line in enumerate(lines):
        s = line.strip()
        if s.startswith("chksum="):
            lines[i] = "chksum=0x%08x" % newh
            break
    payload = ("\n".join(lines)).encode("latin1")
    outb = payload + b"\0" * (4096 - len(payload))
    open(out, "wb").write(outb)
    print("new fnv: 0x%08x  -> %s" % (newh, out))
    check(out)


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    cmd = sys.argv[1]
    if cmd in ("show", "check"):
        return check(sys.argv[2])
    if cmd == "set":
        if len(sys.argv) < 5:
            print(__doc__)
            return 2
        return set_keys(sys.argv[2], sys.argv[3], sys.argv[4:])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
