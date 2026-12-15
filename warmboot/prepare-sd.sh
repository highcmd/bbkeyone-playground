#!/usr/bin/env bash
# Populate a mounted exFAT/FAT32 microSD card with the warm-boot LineageOS files.
#
# The card gets a single directory:
#   haret-lineage/system.raw.img   raw ext4 LineageOS /system (3 GiB)
#   haret-lineage/vendor.raw.img   raw ext4 LineageOS /vendor (1 GiB, patched)
#   haret-lineage/data.img         raw ext4 /data (4 GiB, kept across runs)
#   haret-lineage/firmware/image/  stock /firmware/image copy (bound on /firmware)
#   haret-lineage/persist/         WCNSS NV/dictionary files
#   haret-lineage/*.sh,*.txt       init/haret helper scripts and stop lists
#
# Usage: warmboot/prepare-sd.sh [options] /path/to/mounted-sd
#   --images-dir DIR   where system.raw.img/vendor.raw.img (or sparse .img) live
#                      (default: warmboot/out if populated, else lineage/artifacts)
#   --data-size SIZE   size for a newly created data.img (default 4G)
#   --force-data       recreate data.img even if one already exists on the card
#   --force            overwrite existing persist/firmware files too
#
# Nothing is written to eMMC; this only prepares files on the SD card.
set -euo pipefail
WB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=env.sh
source "$WB_DIR/env.sh"

IMAGES_DIR="${IMAGES_DIR:-}"
DATA_SIZE="${DATA_SIZE:-4G}"
FORCE_DATA=0
FORCE=0
SD=""

while [ $# -gt 0 ]; do
    case "$1" in
        --images-dir) IMAGES_DIR="${2:?}"; shift 2 ;;
        --data-size) DATA_SIZE="${2:?}"; shift 2 ;;
        --force-data) FORCE_DATA=1; shift ;;
        --force) FORCE=1; shift ;;
        -h|--help) sed -n '2,22p' "$0"; exit 0 ;;
        --*) echo "prepare-sd.sh: unknown option: $1" >&2; exit 2 ;;
        *) SD="$1"; shift ;;
    esac
done

if [ -z "$SD" ]; then
    echo "Usage: $0 [--images-dir DIR] [--force-data] /path/to/mounted-sd" >&2
    exit 2
fi
if [ ! -d "$SD" ] || [ ! -w "$SD" ]; then
    echo "prepare-sd.sh: not a writable directory: $SD" >&2
    exit 1
fi
SD="$(cd "$SD" && pwd)"
if [ "$SD" = "$REPO_ROOT" ] || [ "$SD" = "$WB_DIR" ]; then
    echo "prepare-sd.sh: refusing to write into the repository directory" >&2
    exit 1
fi

if [ -z "$IMAGES_DIR" ]; then
    if [ -f "$WB_OUT/system.raw.img" ] && [ -f "$WB_OUT/vendor.raw.img" ]; then
        IMAGES_DIR="$WB_OUT"
    else
        IMAGES_DIR="$LINEAGE_DIR/artifacts"
    fi
fi
if [ ! -d "$IMAGES_DIR" ]; then
    echo "prepare-sd.sh: images directory not found: $IMAGES_DIR" >&2
    echo "  Run warmboot/build-images.sh, or copy system.raw.img/vendor.raw.img" >&2
    echo "  into warmboot/out/ (or pass --images-dir)." >&2
    exit 1
fi

log() { printf '[prepare-sd] %s\n' "$*"; }
DEST="$SD/haret-lineage"
mkdir -p "$DEST" "$DEST/persist" "$DEST/firmware/image"

install_image() {
    name="$1"
    raw="$IMAGES_DIR/$name.raw.img"
    sparse="$IMAGES_DIR/$name.img"
    dst="$DEST/$name.raw.img"
    if [ -f "$raw" ]; then
        log "copying $raw -> $dst"
        cp -f "$raw" "$dst"
    elif [ -f "$sparse" ]; then
        log "converting sparse $sparse -> $dst"
        python3 -I "$REPO_ROOT/tools/simg2raw.py" "$sparse" "$dst"
    else
        echo "prepare-sd.sh: neither $raw nor $sparse exists" >&2
        echo "  Build/obtain LineageOS $name.raw.img first (see warmboot/README.md)." >&2
        exit 1
    fi
    chmod 644 "$dst" 2>/dev/null || true
}

install_image system
install_image vendor

# If the vendor image came from an unpatched build, apply the known raw patches
# when the layout matches; otherwise tell the user to patch the source tree.
if [ -x "$WB_DIR/patch-vendor.sh" ]; then
    "$WB_DIR/patch-vendor.sh" --raw "$DEST/vendor.raw.img" || \
        log "WARNING: vendor.raw.img raw-offset check failed; patch source tree and rebuild with build-images.sh"
fi

# data.img: preserve an existing one (user data/SetupWizard state) unless asked.
DATA="$DEST/data.img"
if [ ! -f "$DATA" ] || [ "$FORCE_DATA" = 1 ]; then
    if [ -f "$IMAGES_DIR/data.img" ]; then
        log "copying $IMAGES_DIR/data.img -> $DATA"
        cp -f "$IMAGES_DIR/data.img" "$DATA"
    else
        log "creating fresh $DATA_SIZE ext4 data.img"
        tmp_data="$DEST/.data.img.tmp.$$"
        rm -f "$tmp_data"
        MAKE_EXT4FS=""
        for c in \
            "$LINEAGE_DIR/out/src/host/linux-x86/bin/make_ext4fs" \
            "$LINEAGE_DIR/src/out/host/linux-x86/bin/make_ext4fs"; do
            if [ -x "$c" ]; then MAKE_EXT4FS="$c"; break; fi
        done
        if [ -z "$MAKE_EXT4FS" ] && command -v make_ext4fs >/dev/null 2>&1; then
            MAKE_EXT4FS="$(command -v make_ext4fs)"
        fi
        if [ -n "$MAKE_EXT4FS" ]; then
            empty="$DEST/.empty-data.$$"
            mkdir -p "$empty"
            "$MAKE_EXT4FS" -T -1 -L data -l "$DATA_SIZE" -a data "$tmp_data" "$empty"
            rmdir "$empty"
        elif command -v mke2fs >/dev/null 2>&1; then
            case "$DATA_SIZE" in
                *G|*g) bytes=$(( ${DATA_SIZE%[Gg]} * 1024 * 1024 * 1024 )) ;;
                *M|*m) bytes=$(( ${DATA_SIZE%[Mm]} * 1024 * 1024 )) ;;
                *) bytes="$DATA_SIZE" ;;
            esac
            truncate -s "$bytes" "$tmp_data"
            mke2fs -t ext4 -L data -F "$tmp_data"
        elif command -v mkfs.ext4 >/dev/null 2>&1; then
            case "$DATA_SIZE" in
                *G|*g) bytes=$(( ${DATA_SIZE%[Gg]} * 1024 * 1024 * 1024 )) ;;
                *M|*m) bytes=$(( ${DATA_SIZE%[Mm]} * 1024 * 1024 )) ;;
                *) bytes="$DATA_SIZE" ;;
            esac
            truncate -s "$bytes" "$tmp_data"
            mkfs.ext4 -F -L data "$tmp_data"
        else
            echo "prepare-sd.sh: no make_ext4fs/mke2fs/mkfs.ext4 found to create data.img" >&2
            echo "  Install e2fsprogs or copy a prepared data.img into $IMAGES_DIR/data.img." >&2
            exit 1
        fi
        mv -f "$tmp_data" "$DATA"
    fi
else
    log "keeping existing $DATA"
fi

# Helper scripts/config on the SD card.
log "installing SD helper scripts into $DEST"
for f in diag.sh syncd.sh kmsgd.sh stackd.sh wifiload.sh wifiboot.sh ctlstop.txt stoplist.txt; do
    if [ -f "$WB_DIR/files/sd/$f" ]; then
        cp -f "$WB_DIR/files/sd/$f" "$DEST/$f"
        chmod 755 "$DEST/$f" 2>/dev/null || true
    fi
done

# WLAN NV/dictionary files copied by init.rc into /persist.
for f in WCNSS_qcom_wlan_nv.bin WCNSS_wlan_dictionary.dat WCNSS_wlan_country_info.dat; do
    if [ -f "$DEST/persist/$f" ] && [ "$FORCE" != 1 ]; then
        log "keeping existing persist/$f"
    elif [ -f "$WB_DIR/files/sd/persist/$f" ]; then
        cp -f "$WB_DIR/files/sd/persist/$f" "$DEST/persist/$f"
    fi
done

# /firmware/image: bind-mounted on /firmware by init.wrapper. Use an explicit
# stock dump if provided; otherwise copy the TAs available in the Lineage
# stock-system dump (best effort; warm boots reuse stock TZ state).
if [ -n "${STOCK_FIRMWARE_DIR:-}" ] && [ -d "$STOCK_FIRMWARE_DIR" ]; then
    src="$STOCK_FIRMWARE_DIR"
    [ -d "$src/image" ] && src="$src/image"
    log "copying stock firmware from $src -> $DEST/firmware/image"
    cp -a "$src/." "$DEST/firmware/image/" 2>/dev/null || true
elif [ -d "$LINEAGE_DIR/work/stock-system/etc/firmware" ]; then
    log "populating $DEST/firmware/image from lineage/work/stock-system/etc/firmware"
    (cd "$LINEAGE_DIR/work/stock-system/etc/firmware" && \
        find . -maxdepth 2 -type f -print0 | \
        while IFS= read -r -d '' f; do
            mkdir -p "$DEST/firmware/image/$(dirname "$f")"
            cp -f "$f" "$DEST/firmware/image/$f"
        done)
else
    log "note: no stock /firmware dump provided; created empty $DEST/firmware/image"
fi

log "SD card prepared at: $DEST"
du -sh "$DEST" 2>/dev/null || true
ls -la "$DEST" | sed -n '1,40p'
log "unmount the card cleanly (sync; umount) before inserting it into the KEYone."
