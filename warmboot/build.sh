#!/usr/bin/env bash
# Build the KEYone warm-boot artifacts into warmboot/out/.
#
# Outputs:
#   Image              uncompressed aarch64 kernel Image (st3 copies it to 0x40080000)
#   initrd.gz          custom LineageOS 15.1 ramdisk (loop-mount wrapper + haret services)
#   t2.dtb             device tree with linux,initrd-end patched to initrd.gz size
#   kgsl-a64-rootscan  32-bit ARM root window binary (from tools/kgsl-a64-rootscan.c)
#   st3.ko/prd.ko/prw.ko  signed stock-kernel modules (prebuilt; sources in src/)
#
# Usage: warmboot/build.sh [options]
#   --skip-kernel      reuse an existing Image (warmboot/out/Image or $KERNEL_IMAGE)
#   --skip-ramdisk     reuse existing warmboot/out/initrd.gz
#   --skip-dtb         reuse existing warmboot/out/t2.dtb
#   --skip-tools       do not compile rootscan, use warmboot/prebuilt/kgsl-a64-rootscan
#   --kernel-log NAME  log name for lineage/scripts/build-kernel.sh (default warmboot-kernel)
#   --clean            remove warmboot/out/ before building (not the kernel tree)
#
# Prerequisites:
#   - LineageOS 15.1 workspace in $LINEAGE_DIR (or source lineage/env.sh paths manually)
#   - kernel source at $KERNEL_SRC (or use --skip-kernel with a prebuilt Image)
#   - a built product ramdisk at lineage/out/src/target/product/bbb100/ramdisk.img,
#     or lineage/artifacts/boot.img (used as the base for the ramdisk overlay).
#     Alternatively pass RAMDISK_BASE=/path/to/ramdisk.img (or boot.img or root dir).
set -euo pipefail
WB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=env.sh
source "$WB_DIR/env.sh"

SKIP_KERNEL=0
SKIP_RAMDISK=0
SKIP_DTB=0
SKIP_TOOLS=0
CLEAN=0
KERNEL_LOG="warmboot-kernel"

while [ $# -gt 0 ]; do
    case "$1" in
        --skip-kernel) SKIP_KERNEL=1; shift ;;
        --skip-ramdisk) SKIP_RAMDISK=1; shift ;;
        --skip-dtb) SKIP_DTB=1; shift ;;
        --skip-tools) SKIP_TOOLS=1; shift ;;
        --kernel-log) KERNEL_LOG="${2:?--kernel-log needs a value}"; shift 2 ;;
        --clean) CLEAN=1; shift ;;
        -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
        *) echo "build.sh: unknown argument: $1" >&2; exit 2 ;;
    esac
done

if [ "$CLEAN" = 1 ]; then
    rm -rf "$WB_OUT"
fi
mkdir -p "$WB_OUT"

log() { printf '[warmboot] %s\n' "$*"; }

# ---------------------------------------------------------------------------
# 0. Optional kernel patch (for a fresh kernel tree based on 346d6e70)
# ---------------------------------------------------------------------------
PATCH="$WB_DIR/patches/kernel-warmboot.patch"
if [ -d "$KERNEL_SRC" ] && [ -f "$PATCH" ]; then
    if git -C "$KERNEL_SRC" rev-parse --git-dir >/dev/null 2>&1; then
        if git -C "$KERNEL_SRC" apply --reverse --check "$PATCH" >/dev/null 2>&1; then
            log "kernel patch already applied"
        elif git -C "$KERNEL_SRC" apply --check "$PATCH" >/dev/null 2>&1; then
            log "applying kernel-warmboot.patch to $KERNEL_SRC"
            git -C "$KERNEL_SRC" apply "$PATCH"
        else
            log "WARNING: kernel tree differs from both baseline and warmboot patch; using it as-is"
        fi
    fi
fi

# ---------------------------------------------------------------------------
# 1. Kernel Image
# ---------------------------------------------------------------------------
if [ "$SKIP_KERNEL" = 0 ]; then
    if [ ! -d "$KERNEL_SRC" ]; then
        echo "build.sh: kernel source not found: $KERNEL_SRC" >&2
        echo "  Put the LineageOS 15.1 tree in $LINEAGE_DIR (see lineage/NOTES-15.1.md)" >&2
        echo "  or pass --skip-kernel with an already-built Image (set KERNEL_IMAGE=...)." >&2
        exit 1
    fi
    if [ ! -x "$LINEAGE_DIR/scripts/build-kernel.sh" ]; then
        echo "build.sh: $LINEAGE_DIR/scripts/build-kernel.sh missing" >&2
        exit 1
    fi
    log "building kernel (log: lineage/logs/$KERNEL_LOG.log)"
    "$LINEAGE_DIR/scripts/build-kernel.sh" "$KERNEL_LOG"
    if [ ! -f "$KERNEL_IMAGE" ]; then
        echo "build.sh: kernel build produced no Image at $KERNEL_IMAGE" >&2
        echo "  see $LINEAGE_DIR/logs/$KERNEL_LOG.log" >&2
        exit 1
    fi
    cp -f "$KERNEL_IMAGE" "$WB_OUT/Image"
elif [ ! -f "$WB_OUT/Image" ]; then
    if [ -f "$KERNEL_IMAGE" ]; then
        cp -f "$KERNEL_IMAGE" "$WB_OUT/Image"
    else
        echo "build.sh: --skip-kernel but no Image in $WB_OUT or $KERNEL_IMAGE" >&2
        exit 1
    fi
fi
log "Image: $(stat -c%s "$WB_OUT/Image") bytes $(md5sum "$WB_OUT/Image" | awk '{print $1}')"

# ---------------------------------------------------------------------------
# 2. Ramdisk
# ---------------------------------------------------------------------------
if [ "$SKIP_RAMDISK" = 0 ]; then
    STAGE="$WB_OUT/ramdisk-stage"
    rm -rf "$STAGE"
    mkdir -p "$STAGE"

    base_file=""
    base_dir=""
    if [ -n "${RAMDISK_BASE:-}" ]; then
        if [ -d "$RAMDISK_BASE" ]; then
            base_dir="$RAMDISK_BASE"
        else
            base_file="$RAMDISK_BASE"
        fi
    elif [ -f "$LINEAGE_DIR/out/src/target/product/bbb100/ramdisk.img" ]; then
        base_file="$LINEAGE_DIR/out/src/target/product/bbb100/ramdisk.img"
    elif [ -d "$LINEAGE_DIR/out/src/target/product/bbb100/root" ]; then
        base_dir="$LINEAGE_DIR/out/src/target/product/bbb100/root"
    elif [ -f "$LINEAGE_DIR/artifacts/boot.img" ]; then
        base_file="$LINEAGE_DIR/artifacts/boot.img"
    elif [ -f "$WB_DIR/prebuilt/ramdisk-base.cpio.gz" ]; then
        base_file="$WB_DIR/prebuilt/ramdisk-base.cpio.gz"
    fi

    if [ -n "$base_dir" ]; then
        log "using ramdisk base directory: $base_dir"
        cp -a "$base_dir/." "$STAGE/"
        rmdir "$STAGE/root" 2>/dev/null || true
    elif [ -n "$base_file" ]; then
        log "using ramdisk base image: $base_file"
        tmp_rd="$WB_OUT/.base-ramdisk.$$"
        if head -c 8 "$base_file" 2>/dev/null | grep -q '^ANDROID!'; then
            python3 - "$base_file" "$tmp_rd" <<'PYEOF'
import struct, sys
p, out = sys.argv[1], sys.argv[2]
d = open(p, 'rb').read()
magic, ksize, kaddr, rsize, raddr = struct.unpack_from('<8sIIII', d, 0)
if magic != b'ANDROID!':
    sys.exit('not an Android boot image')
psize = struct.unpack_from('<I', d, 36)[0]
if not psize or psize & (psize - 1):
    sys.exit('bad boot image page size')
kpages = (psize + ksize + psize - 1) // psize
roff = kpages * psize
open(out, 'wb').write(d[roff:roff + rsize])
PYEOF
            if gzip -t "$tmp_rd" >/dev/null 2>&1; then
                gzip -dc "$tmp_rd" | (cd "$STAGE" && cpio -id --quiet)
            else
                (cd "$STAGE" && cpio -id --quiet < "$tmp_rd")
            fi
            rm -f "$tmp_rd"
        else
            # ramdisk.img is normally gzip(cpio); accept plain cpio too.
            if gzip -t "$base_file" >/dev/null 2>&1; then
                gzip -dc "$base_file" | (cd "$STAGE" && cpio -id --quiet)
            else
                (cd "$STAGE" && cpio -id --quiet < "$base_file")
            fi
        fi
    else
        echo "build.sh: no LineageOS ramdisk found." >&2
        echo "  Expected $LINEAGE_DIR/out/src/target/product/bbb100/ramdisk.img or root/." >&2
        echo "  Build the Lineage image first (lineage/scripts/build.sh) or set RAMDISK_BASE." >&2
        exit 1
    fi

    if [ ! -f "$STAGE/init" ]; then
        echo "build.sh: base ramdisk has no /init (bad RAMDISK_BASE?)" >&2
        exit 1
    fi

    # Overlay the warm-boot files.
    cp -a "$WB_DIR/files/ramdisk/." "$STAGE/"
    cp -a "$WB_DIR/prebuilt/ramdisk/." "$STAGE/"
    chmod 755 "$STAGE/init" "$STAGE/init.wrapper" "$STAGE/haret_ctl" "$STAGE/haret_input"

    (cd "$STAGE" && find . ! -name '*.bak*' -print0 | cpio --null -o -H newc 2>/dev/null | gzip -9) > "$WB_OUT/initrd.gz"
    rm -rf "$STAGE"
fi
log "initrd.gz: $(stat -c%s "$WB_OUT/initrd.gz") bytes $(md5sum "$WB_OUT/initrd.gz" | awk '{print $1}')"

# ---------------------------------------------------------------------------
# 3. DTB (patch linux,initrd-end to 0x43080000 + initrd size)
# ---------------------------------------------------------------------------
if [ "$SKIP_DTB" = 0 ]; then
    rdsz=$(stat -c%s "$WB_OUT/initrd.gz")
    end=$(printf '0x%x' $((0x43080000 + rdsz)))
    dts_out="$WB_OUT/warmboot.dts"
    cp -f "$WB_DIR/files/dts/warmboot.dts" "$dts_out"
    python3 - "$dts_out" "$end" <<'PYEOF'
import re, sys
p, end = sys.argv[1], sys.argv[2]
s = open(p).read()
s2, n = re.subn(r'linux,initrd-end\s*=\s*<[^>]*>;',
                f'linux,initrd-end = <{end}>;', s)
if n != 1:
    sys.exit(f'expected exactly one linux,initrd-end in {p}, found {n}')
open(p, 'w').write(s2)
PYEOF

    DTC=""
    for c in \
        "$LINEAGE_DIR/out/src/prebuilts/misc/linux-x86/dtc/dtc" \
        "$LINEAGE_DIR/src/prebuilts/misc/linux-x86/dtc/dtc" \
        "$KERNEL_OUT/scripts/dtc/dtc" \
        "$KERNEL_SRC/scripts/dtc/dtc"; do
        if [ -x "$c" ]; then DTC="$c"; break; fi
    done
    if [ -z "$DTC" ] && command -v dtc >/dev/null 2>&1; then DTC="$(command -v dtc)"; fi
    if [ -z "$DTC" ]; then
        echo "build.sh: dtc not found (build the kernel first or install device-tree-compiler)" >&2
        exit 1
    fi
    "$DTC" -I dts -O dtb -o "$WB_OUT/t2.dtb" "$dts_out" 2>/dev/null
    log "t2.dtb: initrd-end=$end size=$(stat -c%s "$WB_OUT/t2.dtb") $(md5sum "$WB_OUT/t2.dtb" | awk '{print $1}')"
fi

# ---------------------------------------------------------------------------
# 4. Root exploit / helper binaries
# ---------------------------------------------------------------------------
if [ "$SKIP_TOOLS" = 0 ]; then
    CC=""
    if [ -n "${NDK_BIN:-}" ] && [ -x "$NDK_BIN/armv7a-linux-androideabi27-clang" ]; then
        CC="$NDK_BIN/armv7a-linux-androideabi27-clang"
    else
        for d in "$REPO_ROOT"/tools/ndk/android-ndk-*/toolchains/llvm/prebuilt/linux-x86_64/bin; do
            if [ -x "$d/armv7a-linux-androideabi27-clang" ]; then
                CC="$d/armv7a-linux-androideabi27-clang"
                break
            fi
        done
    fi
    if [ -z "$CC" ] && [ -n "${ANDROID_NDK_HOME:-}" ]; then
        c="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/armv7a-linux-androideabi27-clang"
        [ -x "$c" ] && CC="$c"
    fi
    RS_SRC="$WB_DIR/src/kgsl-a64-rootscan.c"
    [ -f "$RS_SRC" ] || RS_SRC="$REPO_ROOT/tools/kgsl-a64-rootscan.c"
    if [ -n "$CC" ] && [ -f "$RS_SRC" ]; then
        log "compiling rootscan with $CC"
        if "$CC" -static -O2 -w -o "$WB_OUT/kgsl-a64-rootscan" "$RS_SRC"; then
            :
        else
            log "WARNING: rootscan compile failed; using prebuilt"
            cp -f "$WB_DIR/prebuilt/kgsl-a64-rootscan" "$WB_OUT/kgsl-a64-rootscan"
        fi
    else
        log "NDK not found; using prebuilt rootscan"
        cp -f "$WB_DIR/prebuilt/kgsl-a64-rootscan" "$WB_OUT/kgsl-a64-rootscan"
    fi
    chmod 755 "$WB_OUT/kgsl-a64-rootscan"
else
    cp -f "$WB_DIR/prebuilt/kgsl-a64-rootscan" "$WB_OUT/kgsl-a64-rootscan"
fi
cp -f "$WB_DIR/prebuilt/st3.ko" "$WB_OUT/st3.ko"
cp -f "$WB_DIR/prebuilt/prd.ko" "$WB_OUT/prd.ko"
cp -f "$WB_DIR/prebuilt/prw.ko" "$WB_OUT/prw.ko"

log "artifacts in $WB_OUT:"
for f in Image initrd.gz t2.dtb kgsl-a64-rootscan st3.ko prd.ko prw.ko; do
    if [ -f "$WB_OUT/$f" ]; then
        printf '  %-20s %10s bytes  %s\n' "$f" "$(stat -c%s "$WB_OUT/$f")" "$(md5sum "$WB_OUT/$f" | awk '{print $1}')"
    else
        printf '  %-20s MISSING\n' "$f"
    fi
done
log "next: warmboot/prepare-sd.sh /path/to/sd-mount, then warmboot/run.sh"
