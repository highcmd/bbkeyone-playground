#!/usr/bin/env bash
# Optional full LineageOS 15.1 system + vendor image build for the SD card.
#
# This requires a prepared LineageOS 15.1 source tree in $LINEAGE_DIR (see
# lineage/NOTES-15.1.md) and the stock ABT975 vendor dump already imported by
# lineage/scripts/gen-vendor-15.1.py. It patches the vendor blobs, runs the
# Lineage build, and converts system.img/vendor.img (sparse) to raw ext4 images
# in warmboot/out/.
#
# Usage: warmboot/build-images.sh [lineage m targets...]   (default: bacon)
# Env:   TARGETS="systemimage vendorimage" warmboot/build-images.sh
set -euo pipefail
WB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=env.sh
source "$WB_DIR/env.sh"

log() { printf '[warmboot-images] %s\n' "$*"; }

if [ ! -f "$LINEAGE_DIR/env.sh" ] || [ ! -f "$LINEAGE_DIR/scripts/build.sh" ] || [ ! -d "$LINEAGE_DIR/src/build" ]; then
    echo "build-images.sh: LineageOS 15.1 tree not found in $LINEAGE_DIR" >&2
    echo "  Prepare it as described in lineage/NOTES-15.1.md (repo sync + fix-host.sh),"
    echo "  or copy prebuilt system.raw.img / vendor.raw.img to warmboot/out/ and skip this script." >&2
    exit 1
fi

VENDOR_TREE="$LINEAGE_DIR/src/vendor/blackberry/bbb100/proprietary/vendor"
if [ ! -d "$VENDOR_TREE" ]; then
    if [ -x "$LINEAGE_DIR/scripts/regen-vendor.sh" ] && [ -d "$LINEAGE_DIR/work/stock/vendor" ]; then
        log "vendor tree missing; regenerating from lineage/work/stock/vendor"
        "$LINEAGE_DIR/scripts/regen-vendor.sh"
    else
        echo "build-images.sh: vendor tree missing: $VENDOR_TREE" >&2
        echo "  Copy the stock ABT975 /vendor dump to lineage/work/stock/vendor and run" >&2
        echo "  lineage/scripts/regen-vendor.sh (see lineage/NOTES-15.1.md)." >&2
        exit 1
    fi
fi

log "patching vendor blobs in $VENDOR_TREE"
"$WB_DIR/patch-vendor.sh" --sources "$VENDOR_TREE"

if [ $# -gt 0 ]; then
    TARGETS=("$@")
else
    TARGETS=(bacon)
fi
log "running lineage/scripts/build.sh warmboot-images ${TARGETS[*]}"
"$LINEAGE_DIR/scripts/build.sh" warmboot-images "${TARGETS[@]}"

PROD="$LINEAGE_DIR/out/src/target/product/bbb100"
if [ ! -d "$PROD" ]; then
    echo "build-images.sh: product output directory not found: $PROD" >&2
    exit 1
fi
mkdir -p "$WB_OUT"

SIMG2IMG="$LINEAGE_DIR/out/src/host/linux-x86/bin/simg2img"
if [ ! -x "$SIMG2IMG" ] && [ -x "$LINEAGE_DIR/src/out/host/linux-x86/bin/simg2img" ]; then
    SIMG2IMG="$LINEAGE_DIR/src/out/host/linux-x86/bin/simg2img"
fi

convert_one() {
    name="$1"
    src="$PROD/$name.img"
    dst="$WB_OUT/$name.raw.img"
    if [ ! -f "$src" ]; then
        echo "build-images.sh: missing $src" >&2
        return 1
    fi
    # Detect Android sparse magic 0xed26ff3a (little endian).
    if [ "$(head -c 4 "$src" | od -An -tx1 | tr -d ' \n')" = "3aff26ed" ]; then
        if [ -x "$SIMG2IMG" ]; then
            log "simg2img $name.img -> $dst"
            "$SIMG2IMG" "$src" "$dst"
        else
            log "python simg2raw.py $name.img -> $dst"
            python3 -I "$REPO_ROOT/tools/simg2raw.py" "$src" "$dst"
        fi
    else
        log "copying raw $name.img -> $dst"
        cp -f "$src" "$dst"
    fi
    log "$name.raw.img: $(stat -c%s "$dst") bytes"
}

convert_one system
convert_one vendor

# Verify/repair the vendor patches on the raw image if the known raw offsets
# still match. If the ext4 layout shifted, the source-tree patch above already
# ensured the build contains them; the warning is informational.
if [ -x "$WB_DIR/patch-vendor.sh" ]; then
    "$WB_DIR/patch-vendor.sh" --raw "$WB_OUT/vendor.raw.img" || \
        log "note: vendor raw offset check did not match (source tree was patched before build)"
fi

log "images ready in $WB_OUT (system.raw.img, vendor.raw.img)"
log "next: warmboot/prepare-sd.sh /path/to/sd-mount"
