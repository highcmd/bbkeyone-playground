#!/usr/bin/env bash
# Disassemble an ABT975 LK VA range. Thumb by default; pass --arm for ARM.
# Usage: lk/tools/lk.sh START END [--arm]
set -u
IMG=/home/dev/deeps/keyone-re/firmware/abt975/extracted/target/product/bbry_qc8953/emmc_appsboot.mbn
OBJ=/home/dev/deeps/keyone-re/tools/ndk/android-ndk-r21e/toolchains/arm-linux-androideabi-4.9/prebuilt/linux-x86_64/bin/arm-linux-androideabi-objdump
BASE=$((0x8f600000))
FOFF=$((0xa000))
S=$(( $1 )); E=$(( $2 )); MODE=${3:-thumb}
OFF=$(( FOFF + S - BASE ))
CNT=$(( E - S ))
[ "$MODE" = "--arm" ] && M="" || M="-M force-thumb"
TMP=$(mktemp /tmp/lk.XXXXXX)
dd if="$IMG" bs=1 skip="$OFF" count="$CNT" status=none of="$TMP"
"$OBJ" -D -b binary -m arm $M --adjust-vma="$S" "$TMP" 2>/dev/null
rm -f "$TMP"
