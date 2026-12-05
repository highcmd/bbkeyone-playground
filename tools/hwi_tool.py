#!/usr/bin/env python3
"""Parse / edit the KEYone HWI text (4 KiB, eMMC physical partition 1 sector 8151).

Integrity is an FNV-1a checksum (seed 0x811c9dc5, prime 0x01000193) stored
in the `chksum` key. The 2017 LK `hwi_parse` hashes the key and value bytes
of every `key=value` line in file order, skipping the `chksum` line; the
the ABT975 LK parser at 0x8f63d068 hashes the key bytes and then the
value bytes of each line with no separator and no EOL (verified from the
ARM loop at 0x8f63d290/0x8f63d2c0: h = h*0x01000193 ^ byte, seed
0x811c9dc5) - i.e. the `kv` convention below. Because other parser builds
could differ,
`check` reports several candidate conventions and which (if any) matches
the file's stored chksum. `set` auto-detects the matching convention from
the input file and refuses to write if none matches.

Usage:
  hwi_tool.py show   <hwi.bin>
  hwi_tool.py check  <hwi.bin>
  hwi_tool.py set    <hwi.bin> <out.bin> key=value [key=value ...]
  hwi_tool.py set --force ...      (write even if no convention matches)
"""
import re
import sys

FNV0 = 0x811C9DC5
PRIME = 0x01000193
LINE_RE = re.compile(r"[^\n]*\n|[^\n]+$")


def fnv1a(data, h=FNV0):
    for b in data:
        h = (h * PRIME) & 0xFFFFFFFF
        h ^= b
    return h


def split_lines(text):
    """Return [(raw_without_eol, eol)] preserving CRLF/LF endings."""
    out = []
    for m in LINE_RE.finditer(text):
        raw = m.group(0)
        if raw.endswith("\r\n"):
            out.append((raw[:-2], "\r\n"))
        elif raw.endswith("\n"):
            out.append((raw[:-1], "\n"))
        else:
            out.append((raw, ""))
    return out


def is_comment(s):
    return s.startswith("#") or s.startswith("/")


def parse_pairs(lines):
    """Return [(index, key, value)] for data lines (stripped)."""
    out = []
    for i, (raw, _eol) in enumerate(lines):
        s = raw.strip()
        if not s or is_comment(s) or "=" not in s:
            continue
        k, v = s.split("=", 1)
        out.append((i, k.strip(), v.strip()))
    return out


def parse_stored(v):
    s = v.strip()
    try:
        return int(s, 0)
    except ValueError:
        try:
            return int(s, 16)
        except ValueError:
            return None


def stored_chksum(pairs):
    for _i, k, v in pairs:
        if k == "chksum":
            return parse_stored(v), v
    return None, None


# Candidate byte-coverage conventions. Each returns the bytes contributed
# by one data line (index i, key, value).
def _kv(k, v):
    return (k + v).encode("latin1")


def _kv_eq(k, v):
    return (k + "=" + v).encode("latin1")


def _value_only(k, v):
    return v.encode("latin1")


VARIANTS = {}


def _add(name, fn):
    VARIANTS[name] = fn


_add("kv", _kv)
_add("kv_eq", _kv_eq)
_add("value", _value_only)


def _line_variants():
    def make(name, eol):
        def fn(lines, pairs, i, k, v):
            raw, real_eol = lines[i]
            return (raw + eol).encode("latin1")
        return fn
    for name, eol in (("line", ""), ("line_lf", "\n"), ("line_crlf", "\r\n")):
        _add(name, make(name, eol))


_line_variants()


def compute_variant(name, lines, pairs):
    h = FNV0
    fn = VARIANTS[name]
    for i, k, v in pairs:
        if k == "chksum":
            continue
        if name.startswith("line"):
            h = fnv1a(fn(lines, pairs, i, k, v), h)
        else:
            h = fnv1a(fn(k, v), h)
    return h


def load(path):
    raw = open(path, "rb").read()
    nul = raw.find(b"\0")
    body = raw[:nul] if nul >= 0 else raw
    text = body.decode("latin1")
    lines = split_lines(text)
    pairs = parse_pairs(lines)
    return raw, lines, pairs


def check(path):
    raw, lines, pairs = load(path)
    print("keys:")
    for _i, k, v in pairs:
        if k != "chksum":
            print("  %-28s = %s" % (k, v))
    want, want_raw = stored_chksum(pairs)
    print("stored chksum: %s" % (want_raw if want_raw is not None else "MISSING"))
    if want is None:
        print("MISMATCH (unparseable/missing chksum)")
        return 1
    winner = None
    for name in VARIANTS:
        got = compute_variant(name, lines, pairs)
        mark = "  <-- MATCH" if got == want else ""
        print("  %-10s 0x%08x%s" % (name, got, mark))
        if got == want and winner is None:
            winner = name
    if winner:
        print("MATCH (convention: %s)" % winner)
        return 0
    print("MISMATCH (no known convention matches)")
    return 1


def format_chksum(want_raw, value):
    """Keep the stored chksum formatting style (0x hex / plain hex / dec)."""
    s = want_raw.strip()
    if s.lower().startswith("0x"):
        return "0x%08x" % value
    if re.fullmatch(r"[0-9a-fA-F]{8}", s):
        return "%08x" % value
    if s.isdigit():
        return "%d" % value
    return "0x%08x" % value


def set_keys(path, out, assigns, force=False):
    raw, lines, pairs = load(path)
    want, want_raw = stored_chksum(pairs)
    variant = None
    if want is not None:
        for name in VARIANTS:
            if compute_variant(name, lines, pairs) == want:
                variant = name
                break
    if variant is None and not force:
        print("refusing to write: could not determine the FNV convention")
        print("(run `check` on the input; use --force only after analysis)")
        return 1
    if variant is None:
        variant = "kv"

    updates = {}
    for a in assigns:
        if "=" not in a:
            print("bad assignment %r" % a)
            return 2
        k, v = a.split("=", 1)
        updates[k.strip()] = v
    seen = set()
    for i, (rawline, eol) in enumerate(lines):
        s = rawline.strip()
        if not s or is_comment(s) or "=" not in s:
            continue
        k = s.split("=", 1)[0].strip()
        if k in updates:
            lines[i] = ("%s=%s" % (k, updates[k]), eol)
            seen.add(k)
    missing = set(updates) - seen
    if missing:
        print("key(s) not present in HWI: %s" % ", ".join(sorted(missing)))
        print("(refusing to append new lines; the file format is preserved)")
        return 2

    new_pairs = parse_pairs(lines)
    new_hash = compute_variant(variant, lines, new_pairs)
    for i, (rawline, eol) in enumerate(lines):
        if rawline.strip().startswith("chksum="):
            lines[i] = ("chksum=" + format_chksum(want_raw or "", new_hash), eol)
            break
    payload = "".join(r + e for r, e in lines).encode("latin1")
    if len(payload) > 4096:
        print("warning: payload %d B exceeds 4096; padding truncated" % len(payload))
        payload = payload[:4096]
    outb = payload + b"\0" * (4096 - len(payload))
    open(out, "wb").write(outb)
    print("convention: %s" % variant)
    print("new fnv: 0x%08x -> %s" % (new_hash, out))
    return check(out)


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    cmd = sys.argv[1]
    if cmd in ("show", "check"):
        return check(sys.argv[2])
    if cmd == "set":
        args = sys.argv[2:]
        force = False
        if args and args[0] == "--force":
            force = True
            args = args[1:]
        if len(args) < 3:
            print(__doc__)
            return 2
        return set_keys(args[0], args[1], args[2:], force=force)
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
