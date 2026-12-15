#!/usr/bin/env bash
# Apply the vendor blobs patches needed by the warm-boot LineageOS 15.1 port.
#
# The same three binary patches are applied either to the source vendor tree
# (before building vendor.img) or to an existing vendor.raw.img at the raw
# offsets known for this build.
#
# Usage:
#   warmboot/patch-vendor.sh --sources [VENDOR_TREE]
#   warmboot/patch-vendor.sh --raw /path/to/vendor.raw.img
#
# Source tree default: $LINEAGE_DIR/src/vendor/blackberry/bbb100/proprietary/vendor
set -euo pipefail
WB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=env.sh
source "$WB_DIR/env.sh"

mode=""
target=""
while [ $# -gt 0 ]; do
    case "$1" in
        --sources) mode="sources"; shift; if [ $# -gt 0 ] && [ "${1#-}" = "$1" ]; then target="$1"; shift; fi ;;
        --raw)     mode="raw"; shift; target="${1:-}"; shift || true ;;
        -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
        *) echo "patch-vendor: unknown argument: $1" >&2; exit 2 ;;
    esac
done

if [ -z "$mode" ]; then
    echo "patch-vendor: choose --sources or --raw <vendor.raw.img>" >&2
    exit 2
fi

python3 - "$mode" "$target" "$LINEAGE_DIR" <<'PYEOF'
import os, sys

mode, target, lineage = sys.argv[1], sys.argv[2], sys.argv[3]

# File-relative patches: (relative path, offset, old bytes, new bytes)
FILE_PATCHES = [
    ("bin/qseecomd", 0x1238, "c0000034", "06000014"),  # skip RPMB fatal exit
    ("bin/qseecomd", 0x125c, "c0000034", "06000014"),  # skip SSD fatal exit
    ("lib64/hw/android.hardware.health@1.0-impl.so", 0x4f30, "cc020054", "16000014"),
    ("lib64/libwifi-hal.so", 0x30704, "530000f0", "18000014"),
]

# Raw ext4 offsets in the vendor.raw.img produced by the 15.1 build.
RAW_PATCHES = [
    ("qseecomd (RPMB)", 0x1b7b238, "c0000034", "06000014"),
    ("qseecomd (SSD)",  0x1b7b25c, "c0000034", "06000014"),
    ("health HAL",      0x2b5a3f30, "cc020054", "16000014"),
    ("libwifi-hal",     0x3c41a704, "530000f0", "18000014"),
]

def patch_bytes(data, off, old, new, label):
    oldb, newb = bytes.fromhex(old), bytes.fromhex(new)
    cur = data[off:off + 4]
    if cur == newb:
        print(f"  {label}: already patched")
        return data, 0
    if cur != oldb:
        print(f"  {label}: WARNING unexpected bytes at 0x{off:x}: {cur.hex()} (expected {old} or {new})")
        return data, -1
    data = data[:off] + newb + data[off + 4:]
    print(f"  {label}: patched @0x{off:x} {old} -> {new}")
    return data, 1

if mode == "sources":
    tree = target or os.path.join(lineage, "src/vendor/blackberry/bbb100/proprietary/vendor")
    if not os.path.isdir(tree):
        sys.exit(f"patch-vendor: vendor source tree not found: {tree}\n"
                 "  (build/regenerate the vendor tree first; see lineage/NOTES-15.1.md)")
    changed = 0
    bad = 0
    per_file = {}
    for rel, off, old, new in FILE_PATCHES:
        per_file.setdefault(rel, []).append((off, old, new))
    for rel, plist in per_file.items():
        path = os.path.join(tree, rel)
        if not os.path.isfile(path):
            print(f"  {rel}: WARNING missing")
            bad += 1
            continue
        data = open(path, "rb").read()
        print(f"{rel}:")
        file_changed = 0
        for off, old, new in plist:
            data, rc = patch_bytes(data, off, old, new, f"file @0x{off:x}")
            if rc < 0: bad += 1
            changed += max(rc, 0)
            file_changed += max(rc, 0)
        if file_changed:
            with open(path, "wb") as f:
                f.write(data)
    print(f"patch-vendor: sources done ({changed} patched, {bad} problems) in {tree}")
    sys.exit(0 if bad == 0 else 1)

if mode == "raw":
    path = target
    if not path or not os.path.isfile(path):
        sys.exit(f"patch-vendor: raw image not found: {path}\n"
                 "  Usage: warmboot/patch-vendor.sh --raw /path/to/vendor.raw.img")
    with open(path, "r+b") as f:
        newbytes = 0
        bad = 0
        for label, off, old, new in RAW_PATCHES:
            f.seek(off)
            cur = f.read(4)
            if cur == bytes.fromhex(new):
                print(f"  {label}: already patched")
                continue
            if cur != bytes.fromhex(old):
                print(f"  {label}: WARNING unexpected bytes at raw offset 0x{off:x}: {cur.hex()}")
                bad += 1
                continue
            f.seek(off)
            f.write(bytes.fromhex(new))
            print(f"  {label}: patched raw @0x{off:x} {old} -> {new}")
            newbytes += 1
    print(f"patch-vendor: raw done ({newbytes} patched, {bad} problems) in {path}")
    if bad:
        print("patch-vendor: if raw offsets do not match, patch the vendor source tree with")
        print("  warmboot/patch-vendor.sh --sources")
        print("and rebuild vendor.img (lineage/scripts/build.sh).")
        sys.exit(1)
    sys.exit(0)
PYEOF
