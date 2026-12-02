#!/usr/bin/env bash
# Run the arm64 KGSL kread stage in the FOREGROUND over adb, capturing output
# on the host before any panic can lose it.
# Usage: bash tools/kgsl_run_fg.sh
set -u
cd "$(dirname "$0")/.." || exit 1
NDK_BIN=/home/dev/cdda-bb/tc/android-ndk-r19c/toolchains/llvm/prebuilt/linux-x86_64/bin
CC="$NDK_BIN/armv7a-linux-androideabi27-clang"
SRC=tools/kgsl-a64-kread3.c
BIN=/tmp/kgsl-a64-kread3
OUT=/tmp/kread3.console

if [ ! -x "$BIN" ]; then
    [ -f "$SRC" ] || { echo "[-] missing $SRC"; exit 1; }
    echo "[*] building $BIN"
    "$CC" -static -O2 -w -o "$BIN" "$SRC" || exit 1
fi

echo "[*] wait for device"
adb wait-for-device || { echo "[-] no device (hung? hold Power ~10 s)"; exit 1; }
adb shell 'i=0; while [ "$(getprop sys.boot_completed)" != 1 ] && [ $i -lt 60 ]; do sleep 2; i=$((i+1)); done; echo booted' || true

echo "[*] reboot for clean KGSL state"
adb reboot || true
adb wait-for-device || { echo "[-] device did not return"; exit 1; }
adb shell 'i=0; while [ "$(getprop sys.boot_completed)" != 1 ] && [ $i -lt 60 ]; do sleep 2; i=$((i+1)); done; echo booted2' || true

echo "[*] push"
adb push "$BIN" /data/local/tmp/ >/dev/null || { echo "[-] push failed"; exit 1; }

echo "[*] run (foreground, 30 s cap; adb will drop on panic -- output is kept)"
: > "$OUT"
timeout 30 adb shell "chmod 755 /data/local/tmp/kgsl-a64-kread3; env ALIAS=1 /data/local/tmp/kgsl-a64-kread3" 2>&1 | tee "$OUT"

echo
echo "[*] captured output:"
tail -40 "$OUT"
echo
echo "[i] if the last line is [5] or [6], paste it back; KREAD-OK means kernel read works."
