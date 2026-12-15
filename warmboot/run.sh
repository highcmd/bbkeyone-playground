#!/usr/bin/env bash
# Push the built artifacts to a stock KEYone, acquire the transient root shell,
# zero the pstore marker/trampoline pages, and execute the warm JUMP (st3.ko).
#
# Usage: warmboot/run.sh [options]
#   --skip-root        reuse an already-running root shell on 127.0.0.1:$PORT
#   --clear-logs       truncate SD log files in /storage/*/haret-lineage first
#   --settle SEC       passed to root-window.sh (default 45)
#   --root-timeout SEC passed to root-window.sh (default 240)
#   --no-wall          do not print the 20x30 '@' wall before the JUMP
#
# Safety: this only works with the stock ABT975 kernel targeted by
# tools/kgsl-a64-rootscan.c. It does not write to eMMC; the booted LineageOS
# mounts loop images from the SD card. A reboot returns to stock Android.
set -euo pipefail
WB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=env.sh
source "$WB_DIR/env.sh"

SKIP_ROOT=0
CLEAR_LOGS=0
SETTLE=45
ROOT_TIMEOUT=240
NO_WALL=0

while [ $# -gt 0 ]; do
    case "$1" in
        --skip-root) SKIP_ROOT=1; shift ;;
        --clear-logs) CLEAR_LOGS=1; shift ;;
        --settle) SETTLE="${2:?}"; shift 2 ;;
        --root-timeout) ROOT_TIMEOUT="${2:?}"; shift 2 ;;
        --no-wall) NO_WALL=1; shift ;;
        -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
        *) echo "run.sh: unknown argument: $1" >&2; exit 2 ;;
    esac
done

KONE="$REPO_ROOT/tools/kone.py"
[ -f "$KONE" ] || { echo "run.sh: missing $KONE" >&2; exit 1; }

for f in Image initrd.gz t2.dtb st3.ko prd.ko prw.ko; do
    if [ ! -f "$WB_OUT/$f" ]; then
        echo "run.sh: missing $WB_OUT/$f — run warmboot/build.sh first" >&2
        exit 1
    fi
done

if ! $ADB get-state 2>/dev/null | tr -d '\r' | grep -qx device; then
    echo "run.sh: no adb device (connect the phone running stock Android and enable USB debugging)" >&2
    exit 1
fi
bc="$($ADB shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' || true)"
if [ "$bc" != "1" ]; then
    echo "run.sh: phone is not in stock Android with sys.boot_completed=1 (got: '$bc')" >&2
    exit 1
fi

if [ "$SKIP_ROOT" = 0 ]; then
    "$WB_DIR/root-window.sh" --settle "$SETTLE" --timeout "$ROOT_TIMEOUT"
else
    if ! timeout 5 python3 "$KONE" --port "$PORT" --check >/dev/null 2>&1; then
        echo "run.sh: --skip-root given but no root shell on 127.0.0.1:$PORT" >&2
        exit 1
    fi
fi

echo "[run] pushing artifacts to /data/local/tmp"
$ADB shell "mkdir -p /data/local/tmp/haret" >/dev/null
$ADB push "$WB_OUT/Image"   /data/local/tmp/haret/Image >/dev/null
$ADB push "$WB_OUT/initrd.gz" /data/local/tmp/haret/initrd.gz >/dev/null
$ADB push "$WB_OUT/t2.dtb"  /data/local/tmp/haret/t2.dtb >/dev/null
$ADB push "$WB_OUT/st3.ko"  /data/local/tmp/st3.ko >/dev/null
$ADB push "$WB_OUT/prd.ko"  /data/local/tmp/prd.ko >/dev/null
$ADB push "$WB_OUT/prw.ko"  /data/local/tmp/prw.ko >/dev/null

kone() {
    local t="$1"; shift
    timeout $((t + 8)) python3 "$KONE" --port "$PORT" --timeout "$t" "$@"
}

if [ "$CLEAR_LOGS" = 1 ]; then
    echo "[run] clearing SD logs"
    kone 15 'for d in /storage/*/haret-lineage /haret_sd/haret-lineage; do [ -d "$d" ] && rm -f "$d"/{logcat.txt,kmsg.txt,input.log,hb.log,dmesg.txt,diag.txt,ledtest.txt}; done; sync; echo cleared' || true
fi

echo "[run] zeroing marker/trampoline pages"
kone 15 'rmmod prw 2>/dev/null; /system/bin/insmod /data/local/tmp/prw.ko pa=0x9FF00000 len=4096; rmmod prw 2>/dev/null; /system/bin/insmod /data/local/tmp/prw.ko pa=0xA00F0000 len=688' || true

echo "[run] dropping caches and offlining secondary CPUs"
kone 30 'sync; echo 3 > /proc/sys/vm/drop_caches; for i in 1 2 3 4 5 6 7; do echo 0 > /sys/devices/system/cpu/cpu$i/online 2>/dev/null; done; echo ready' || true

if [ "$NO_WALL" = 0 ]; then
    line="$(printf '%*s' 30 '' | tr ' ' '@')"
    for _ in $(seq 1 20); do printf '%s\n' "$line"; done
fi

echo "JUMP $(date +%T)"
kone 25 'rmmod st3 2>/dev/null; /system/bin/insmod /data/local/tmp/st3.ko dry=0 2>&1; echo rc=$?; dmesg | grep -iE "st3|module" | tail -3' 2>&1 | tail -6 || true
echo "END $(date +%T)"
echo "[run] JUMP sent; the phone should leave stock Android and boot LineageOS from SD."
echo "      If it resets to stock early, simply rerun this script after it has settled."
