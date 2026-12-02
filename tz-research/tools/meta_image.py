#!/usr/bin/env python3
"""Crafter / parser for the BlackBerry-QCOM fastboot "meta image" container.

Reverse engineered from:
  - 2017 KEYone aboot: cmd_flash_meta_img @ 0x8f62ccd0,
    cmd_flash_mmc @ 0x8f62d5d4, cmd_flash_mmc_img @ 0x8f62c958.
  - ABT975 aboot: cmd_flash_meta_img @ 0x8f62f3e8,
    cmd_flash_mmc @ ~0x8f62fdd0, cmd_flash_mmc_img @ ~0x8f62f0e4.

Container layout (all offsets relative to the first byte of the image):

  off   size  field
  0     4     u32 magic = 0xCE1AD63C                      (checked by cmd_flash_mmc)
  4     4     unused (0)
  8     64    version string, NUL terminated               (img+8)
  72    2     unused (0)
  74    2     u16 table_bytes = 80 * (1 + N_entry)
  76    80    primary descriptor (flashed to the outer fastboot partition):
                +0   char name[72]      ignored by the parser
                +72  u32 data_off       nonzero
                +76  u32 data_len       nonzero
  156   80*N  secondary descriptors (one per additional partition):
                +0   char name[72]      partition name, NUL terminated
                +72  u32 data_off       nonzero
                +76  u32 data_len       nonzero
  ...        payload blobs, referenced by data_off

Parser behaviour (2017):
  * size > 76, table_bytes != 0, size >= table_bytes, count = table_bytes/80.
  * primary: data_off/len at image+148/+152; requires size >= off+len
    (NO 32-bit overflow check in 2017 -> off+len wrap bypasses the bound).
  * flashes primary to the *outer* fastboot name, then (count-1) entries
    (each entry name is the target partition), then ALWAYS calls
    write_device_info(&device) even if individual flushes failed.
  * if outer name == "bootloader": device+0x60 = "-" + version(img+8)
    else:                         device+0xa0 = "-" + version(img+8)
  * write_device_info sends the 228-byte `device` struct to the keymaster TA
    via command 0x203 when is_secure_boot_enable() != 0, and panics on a
    negative TA result.  Because LK never loads the persisted record, that
    struct is the .data template with +0x10 (is_unlocked) == 1.

ABT975 additionally (a) refuses meta flashing when eMMC and [device+0x10]==0
(gate @0x8f62b690, message "device is in locked state, this command is not
allowed"), and (b) adds mvn/cmp overflow checks around data_off+data_len.

Safety: the `null` subcommand builds an image whose outer name and entry
names are deliberately nonexistent partitions, so no MMC write happens, but
the unconditional write_device_info() is still reached.  On a locked retail
unit with the keymaster software-fuse gate, expect an LK panic
("ASSERT FAILED at (app/aboot/aboot.c:2455)" in 2017, :2636 in ABT975) and a
reset.  Use a sacrificial unit / avoid real partition names unless intended.
"""

import argparse
import struct
import sys

MAGIC = 0xCE1AD63C
DESC_SIZE = 80
VERSION_OFF = 8
VERSION_MAX = 64
TABLE_BYTES_OFF = 74
PRIMARY_DESC_OFF = 76
ENTRY0_OFF = 156
PRIMARY_DATA_OFF_FIELD = PRIMARY_DESC_OFF + 72   # 148
PRIMARY_DATA_LEN_FIELD = PRIMARY_DESC_OFF + 76   # 152
DEV_UNLOCK_OFF = 0x10
BOOTLOADER_STR = b"bootloader"


def _align8(n):
    return (n + 7) & ~7


def build(version, base_payload, entries):
    """Build a meta image.

    version: str/bytes, max 63 chars.
    base_payload: bytes, >=1 byte, flashed to the outer fastboot partition.
    entries: list of (name, payload).  name ASCII, <=71 bytes, no ':'/NUL.
    Returns bytes.
    """
    if isinstance(version, str):
        version = version.encode("ascii")
    if len(version) >= VERSION_MAX:
        raise ValueError("version must be < %d bytes" % VERSION_MAX)
    if not base_payload:
        raise ValueError("base payload must be at least 1 byte (len field is checked != 0)")

    n = len(entries)
    table_bytes = DESC_SIZE * (1 + n)
    if table_bytes > 0xFFFF:
        raise ValueError("too many entries: table_bytes=0x%x > 0xffff" % table_bytes)

    data_start = _align8(ENTRY0_OFF + DESC_SIZE * n)

    blobs = []
    cur = data_start

    base_off = cur
    blobs.append((base_off, base_payload))
    cur = _align8(cur + len(base_payload))

    meta = []
    for name, payload in entries:
        if isinstance(name, str):
            name = name.encode("ascii")
        if not name or len(name) > 71:
            raise ValueError("entry name length must be 1..71: %r" % (name,))
        if b"\x00" in name or b":" in name:
            raise ValueError("entry name must not contain NUL or ':' (lun syntax): %r" % (name,))
        if not payload:
            raise ValueError("entry payload must be at least 1 byte")
        off = cur
        blobs.append((off, payload))
        cur = _align8(cur + len(payload))
        meta.append((name, off, len(payload)))

    buf = bytearray(cur)
    struct.pack_into("<I", buf, 0, MAGIC)
    buf[VERSION_OFF:VERSION_OFF + len(version)] = version
    struct.pack_into("<H", buf, TABLE_BYTES_OFF, table_bytes)

    # primary descriptor (name field intentionally left zero)
    struct.pack_into("<I", buf, PRIMARY_DATA_OFF_FIELD, base_off)
    struct.pack_into("<I", buf, PRIMARY_DATA_LEN_FIELD, len(base_payload))

    for i, (name, off, ln) in enumerate(meta):
        e = ENTRY0_OFF + DESC_SIZE * i
        buf[e:e + len(name)] = name
        struct.pack_into("<I", buf, e + 72, off)
        struct.pack_into("<I", buf, e + 76, ln)

    for off, payload in blobs:
        buf[off:off + len(payload)] = payload

    return bytes(buf)


def parse(data, outer_name="<outer>"):
    """Emulate the parser's acceptance checks.  Returns a dict or raises."""
    size = len(data)
    if size <= 76:
        raise ValueError("size <= 76")
    magic, = struct.unpack_from("<I", data, 0)
    if magic != MAGIC:
        raise ValueError("bad magic 0x%08x" % magic)
    table_bytes, = struct.unpack_from("<H", data, TABLE_BYTES_OFF)
    if table_bytes == 0:
        raise ValueError("table_bytes == 0")
    if size < table_bytes:
        raise ValueError("size < table_bytes (0x%x < 0x%x)" % (size, table_bytes))
    count = table_bytes // DESC_SIZE
    if count == 0:
        raise ValueError("count == 0")

    version = data[VERSION_OFF:VERSION_OFF + VERSION_MAX].split(b"\x00")[0]

    calls = []

    def check_blob(off, ln, what):
        if off == 0 or ln == 0:
            raise ValueError("%s: off/len is zero" % what)
        # 2017: no overflow check.  ABT975: rejects off+len wrap.
        if off + ln > 0xFFFFFFFF:
            raise ValueError("%s: off+len overflows 32-bit (2017 would accept!)" % what)
        if size < off + ln:
            raise ValueError("%s: out of bounds 0x%x+0x%x > 0x%x" % (what, off, ln, size))

    off0, = struct.unpack_from("<I", data, PRIMARY_DATA_OFF_FIELD)
    len0, = struct.unpack_from("<I", data, PRIMARY_DATA_LEN_FIELD)
    check_blob(off0, len0, "primary")
    calls.append(("primary", outer_name, off0, len0))

    for i in range(count - 1):
        e = ENTRY0_OFF + DESC_SIZE * i
        if e + DESC_SIZE > size:
            raise ValueError("entry %d descriptor beyond image (OOB read)" % i)
        name = data[e:e + 72].split(b"\x00")[0]
        off, ln = struct.unpack_from("<II", data, e + 72)
        check_blob(off, ln, "entry[%d] %r" % (i, name))
        calls.append(("entry", name.decode("latin1"), off, ln))

    is_bootloader = outer_name.encode().startswith(BOOTLOADER_STR)
    return {
        "size": size,
        "version": version.decode("latin1"),
        "table_bytes": table_bytes,
        "count": count,
        "entries": count - 1,
        "primary": (off0, len0),
        "calls": calls,
        "devinfo_field": "device+0x60" if is_bootloader else "device+0xa0",
        "devinfo_value": "-" + version.decode("latin1"),
    }


def cmd_build(args):
    base = open(args.base, "rb").read()
    entries = []
    for spec in args.entry or []:
        if "=" not in spec:
            raise SystemExit("--entry must be NAME=FILE")
        name, path = spec.split("=", 1)
        entries.append((name, open(path, "rb").read()))
    img = build(args.version, base, entries)
    with open(args.output, "wb") as f:
        f.write(img)
    info = parse(img, args.outer_name)
    print("wrote %s (%d bytes)" % (args.output, len(img)))
    _print_info(info)


def cmd_null(args):
    base = b"\x00"
    entries = [("__no_meta_part%d" % i, b"\x00") for i in range(args.entries)]
    img = build(args.version, base, entries)
    with open(args.output, "wb") as f:
        f.write(img)
    info = parse(img, args.outer_name)
    print("wrote %s (%d bytes) -- non-destructive trigger image" % (args.output, len(img)))
    _print_info(info)
    print("fastboot command: fastboot flash %s %s" % (args.outer_name, args.output))
    print("expected on locked retail/secure-boot: no partition writes, then")
    print("write_device_info -> keymaster TA 0x203 -> -15 -> LK panic/reset.")


def cmd_inspect(args):
    data = open(args.image, "rb").read()
    info = parse(data, args.outer_name)
    print("file: %s (%d bytes)" % (args.image, len(data)))
    _print_info(info)


def _print_info(info):
    print("  magic ok, version=%r, table_bytes=%d, descriptors=%d (1 primary + %d entries)"
          % (info["version"], info["table_bytes"], info["count"], info["entries"]))
    print("  primary blob: off=0x%x len=0x%x" % info["primary"])
    for kind, name, off, ln in info["calls"]:
        print("    %-7s target=%-20s off=0x%08x len=0x%08x" % (kind, name, off, ln))
    print("  devinfo update: %s = %r" % (info["devinfo_field"], info["devinfo_value"]))
    print("  then write_device_info() unconditionally")


def cmd_selftest(_args):
    # 1) minimal: no secondary entries
    img = build("TEST-1", b"\xAA" * 4, [])
    info = parse(img, "bootloader")
    assert info["count"] == 1 and info["devinfo_field"] == "device+0x60"
    # 2) two entries, non-bootloader outer name
    img = build("AAM286", b"\x11" * 8,
                [("boot", b"B" * 16), ("system", b"S" * 32)])
    info = parse(img, "anything")
    assert info["count"] == 3 and info["entries"] == 2
    assert info["devinfo_field"] == "device+0xa0"
    assert info["calls"][1][1] == "boot" and info["calls"][2][1] == "system"
    # 3) non-destructive trigger
    img = build("X", b"\x00", [("__no_meta_part0", b"\x00")])
    parse(img, "__no_meta_test")
    # 4) rejections
    for bad in (b"", b"short"):
        try:
            parse(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("parser accepted malformed input")
    # 5) max entry count
    n_max = (0xFFFF // DESC_SIZE) - 1
    img = build("M", b"\x00", [("p%d" % i, b"\x00") for i in range(n_max)])
    assert parse(img, "x")["entries"] == n_max
    print("selftest OK (max entries=%d, image=%d bytes)" % (n_max, len(img)))


def main(argv=None):
    ap = argparse.ArgumentParser(description="BlackBerry/QCOM meta-image crafter (0xCE1AD63C)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build", help="build a meta image from files")
    b.add_argument("-o", "--output", required=True)
    b.add_argument("--version", required=True)
    b.add_argument("--base", required=True, help="payload flashed to the outer fastboot partition")
    b.add_argument("--entry", action="append", metavar="NAME=FILE",
                   help="additional partition payload (repeatable)")
    b.add_argument("--outer-name", default="<outer>", help="informational only: fastboot flash <name>")
    b.set_defaults(func=cmd_build)

    n = sub.add_parser("null", help="build a non-destructive trigger image (bogus partition names)")
    n.add_argument("-o", "--output", required=True)
    n.add_argument("--version", default="META-TEST")
    n.add_argument("--entries", type=int, default=2)
    n.add_argument("--outer-name", default="__no_meta_test")
    n.set_defaults(func=cmd_null)

    i = sub.add_parser("inspect", help="parse and print an existing image")
    i.add_argument("image")
    i.add_argument("--outer-name", default="<outer>")
    i.set_defaults(func=cmd_inspect)

    s = sub.add_parser("selftest", help="run internal round-trip tests")
    s.set_defaults(func=cmd_selftest)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
